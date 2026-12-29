package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql/parser"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// The viewer side: a person's Grafana, reading every tenant the Viewer's pattern names, instead of a tenant's own pod
// reading its own. It has its own ports, open to Grafana's pod only, and more endpoints (what Explore's builders,
// completion and log volume ask for), each narrowed like the queries are.

// Viewer is the tenants a viewer may read.
type Viewer struct {
	// tenants matches a tenant's whole name; pattern is the same regexp for the backends (which anchor it themselves).
	tenants *regexp.Regexp
	pattern string
	scopes  map[string]viewScope
}

// viewScope is one way telemetry says it is a tenant's. A Loki or Prometheus URL starts with the scope's name
// (/<scope>/api/v1/...): which label carries the tenant depends on how the data was collected, no query can ask for
// "either label" in one selector, and a selector narrowed by the wrong one silently matches nothing.
type viewScope struct {
	// matchers are added to every PromQL selector.
	matchers []*labels.Matcher
	// selector is put first in every LogQL stream selector, and stage (a pipeline stage, or none) right after it.
	selector, stage string
}

// newViewer reads the tenants' pattern. One that matches the empty string is refused: a missing label reads as empty,
// so it would match everything that has no tenant.
func newViewer(pattern string) (*Viewer, error) {
	// Its own anchors are dropped: every use below anchors it, and one puts it inside a longer regexp.
	pattern = strings.TrimPrefix(pattern, "^")
	if !strings.HasSuffix(pattern, `\$`) {
		pattern = strings.TrimSuffix(pattern, "$")
	}
	tenants, err := regexp.Compile("^(?:" + pattern + ")$")
	if err != nil {
		return nil, err
	}
	if parsed, err := syntax.Parse(pattern, syntax.Perl); err != nil || anchored(parsed) {
		return nil, errors.New("the tenants' pattern has an anchor inside: write it without any")
	}
	if tenants.MatchString("") {
		return nil, errors.New("the tenants' pattern matches the empty string, so everything without a tenant")
	}
	v := &Viewer{tenants: tenants, pattern: pattern, scopes: map[string]viewScope{}}
	// app: what the tenants' pods send over OTLP. cluster: what is collected about them (their pods' output, scraped
	// metrics, the cluster's own about their namespace).
	for scope, label := range map[string]string{"app": "k8s_namespace_name", "cluster": "namespace"} {
		matcher, err := labels.NewMatcher(labels.MatchRegexp, label, pattern)
		if err != nil {
			return nil, err
		}
		v.scopes[scope] = viewScope{matchers: []*labels.Matcher{matcher}, selector: label + "=~" + quote(pattern)}
	}
	// edge: Traefik's requests to the tenants' IngressRoutes. Its access log names the route's namespace; its metrics
	// name the service <namespace>-<route>-<hash>@kubernetescrd, which doesn't say where the namespace ends: one named
	// like a tenant and more (<tenant>-x) would be taken for the tenant's (README).
	service, err := labels.NewMatcher(labels.MatchRegexp, "service", "(?:"+pattern+")-.+@kubernetescrd")
	if err != nil {
		return nil, err
	}
	v.scopes["edge"] = viewScope{
		matchers: []*labels.Matcher{service},
		selector: `service_name="traefik"`,
		// Anchored: Loki may turn a label filter's alternation into plain "contains" checks. The line filter after it
		// matches every line, and ends it: "| a=~b or c=d" is one label filter, so an "or" would widen it.
		stage: " | KubernetesIngressRouteNamespace=~" + quote("^(?:"+pattern+")$") + ` |= ""`,
	}
	return v, nil
}

// anchored says whether a regexp has an anchor (or a word boundary) anywhere.
func anchored(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	return slices.ContainsFunc(re.Sub, anchored)
}

// scope splits /<scope>/<path>; a 404 for no such scope.
func (v *Viewer) scope(w http.ResponseWriter, r *http.Request) (viewScope, string, bool) {
	name, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	scope, ok := v.scopes[name]
	if !ok {
		http.NotFound(w, r)
	}
	return scope, "/" + path, ok
}

// labelPath reads the label's name from <prefix><name>/values; "" when the path isn't one.
func labelPath(path, prefix string) string {
	rest, ok := strings.CutPrefix(path, prefix)
	name, isValues := strings.CutSuffix(rest, "/values")
	if !ok || !isValues || !labelName.MatchString(name) {
		return ""
	}
	return name
}

var labelName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ViewerPrometheus allows queries, exemplars and the label and series lookups, each selector in them narrowed to the
// scope.
type ViewerPrometheus struct {
	Gate
	*Viewer
}

func (p *ViewerPrometheus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scope, path, ok := p.scope(w, r)
	if !ok {
		return
	}
	isQuery := path == "/api/v1/query" || path == "/api/v1/query_range" || path == "/api/v1/query_exemplars"
	isLookup := path == "/api/v1/labels" || path == "/api/v1/series" || labelPath(path, "/api/v1/label/") != ""
	isMetadata, isBuildInfo := path == "/api/v1/metadata", path == "/api/v1/status/buildinfo"
	if !isQuery && !isLookup && !isMetadata && !isBuildInfo {
		http.NotFound(w, r)
		return
	}
	caller := p.tenant(w, r)
	if caller == "" {
		return
	}
	values, ok := form(w, r)
	if !ok {
		return
	}
	switch {
	case isMetadata:
		p.metadata(w, r, caller, scope, only(values, "metric"))
	case isBuildInfo:
		p.pass(w, r, caller, path, nil)
	case isQuery:
		query, err := enforcePromQL(values.Get("query"), scope.matchers...)
		if err != nil {
			p.refuse(w, r, caller, err.Error())
			return
		}
		kept := only(values, "time", "start", "end", "step", "timeout")
		kept.Set("query", query)
		p.pass(w, r, caller, path, kept)
	default:
		// The lookups answer for the series any match[] matches; without one, for all.
		selectors := values["match[]"]
		if len(selectors) == 0 {
			selectors = []string{""}
		}
		kept := only(values, "start", "end", "limit")
		for _, s := range selectors {
			narrowed, err := enforceSelector(s, scope.matchers)
			if err != nil {
				p.refuse(w, r, caller, err.Error())
				return
			}
			kept.Add("match[]", narrowed)
		}
		p.pass(w, r, caller, path, kept)
	}
}

// metadata answers the types and help of the metrics the scope has. Prometheus tells every metric's, whoever has it, so
// they are kept by the scope's metric names.
func (p *ViewerPrometheus) metadata(w http.ResponseWriter, r *http.Request, caller string, scope viewScope, query url.Values) {
	const path = "/api/v1/metadata"
	read := func(path string, query url.Values, into any) bool {
		resp, err := p.fetch(r, path, query)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = errors.New(resp.Status)
			} else {
				err = json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(into)
			}
		}
		if err != nil {
			p.Log.Error("upstream", "tenant", caller, "path", path, "error", err)
			http.Error(w, "unreadable upstream answer", http.StatusBadGateway)
		}
		return err == nil
	}
	selector, err := enforceSelector("", scope.matchers)
	if err != nil {
		p.refuse(w, r, caller, err.Error())
		return
	}
	// What the scope has now: not a search of all Prometheus keeps
	recent := strconv.FormatInt(time.Now().Add(-6*time.Hour).Unix(), 10)
	var names struct{ Data []string }
	var all struct{ Data map[string]any }
	if !read("/api/v1/label/__name__/values", url.Values{"match[]": {selector}, "start": {recent}}, &names) || !read(path, query, &all) {
		return
	}
	keepDescribed(all.Data, names.Data)
	if all.Data == nil {
		all.Data = map[string]any{}
	}
	p.Log.Info("passed", "tenant", caller, "path", path, "status", http.StatusOK)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": all.Data})
}

// familySuffixes: the endings of a family's series, which its metadata's name doesn't have, and its types.
var familySuffixes = map[string][]string{
	"_bucket": {"histogram", "gaugehistogram"}, "_count": {"histogram", "summary"}, "_sum": {"histogram", "summary"},
	"_total": {"counter"}, "_created": {"counter", "histogram", "summary"}, "_info": {"info"},
}

// keepDescribed keeps of the metadata what describes the named metrics: by their name, or as a series of a family. Not
// a family their name only looks like (a gauge queue_count beside another app's gauge queue).
func keepDescribed(all map[string]any, names []string) {
	kind := func(name string) string {
		entries, _ := all[name].([]any)
		if len(entries) == 0 {
			return ""
		}
		entry, _ := entries[0].(map[string]any)
		kind, _ := entry["type"].(string)
		return kind
	}
	mine := map[string]bool{}
	for _, name := range names {
		if _, own := all[name]; own {
			mine[name] = true
			continue
		}
		for suffix, kinds := range familySuffixes {
			if family, ok := strings.CutSuffix(name, suffix); ok && slices.Contains(kinds, kind(family)) {
				mine[family] = true
			}
		}
	}
	maps.DeleteFunc(all, func(name string, _ any) bool { return !mine[name] })
}

// enforceSelector adds the matchers to one series selector; "" and {} select all of the scope.
func enforceSelector(selector string, matchers []*labels.Matcher) (string, error) {
	var own []*labels.Matcher
	if s := strings.TrimSpace(selector); s != "" && s != "{}" {
		var err error
		if own, err = promQL.ParseMetricSelector(s); err != nil {
			return "", err
		}
	}
	return (&parser.VectorSelector{LabelMatchers: append(own, matchers...)}).String(), nil
}

// ViewerLoki allows queries (metric queries too) and the lookups about streams, every stream selector in them narrowed
// to the scope.
type ViewerLoki struct {
	Gate
	*Viewer
	// Traces tells whose a trace's spans are, for the trace scope; without it there is none.
	Traces *ViewerTempo
}

const lokiAPI = "/loki/api/v1/"

func (l *ViewerLoki) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if path, ok := strings.CutPrefix(r.URL.Path, "/trace"+lokiAPI); ok && l.Traces != nil {
		l.traceLogs(w, r, path)
		return
	}
	scope, path, ok := l.scope(w, r)
	if !ok {
		return
	}
	endpoint, isLoki := strings.CutPrefix(path, lokiAPI)
	isQuery, isLabels, isStreams, isFields := false, false, false, false
	isTail := endpoint == "tail"
	switch endpoint {
	case "tail":
	case "query", "query_range":
		isQuery = true
	case "labels", "series":
		isLabels = true
	case "index/stats", "index/volume", "index/volume_range":
		// Counted per stream, before any pipeline: with a stage to filter by (edge) they would count what isn't the
		// tenants'
		isStreams = scope.stage == ""
	case "detected_fields":
		isFields = true
	default:
		isLabels = labelPath(path, lokiAPI+"label/") != ""
		isFields = labelPath(path, lokiAPI+"detected_field/") != ""
	}
	if !isLoki || !isQuery && !isLabels && !isStreams && !isFields && !isTail {
		http.NotFound(w, r)
		return
	}
	caller := l.tenant(w, r)
	if caller == "" {
		return
	}
	values, ok := form(w, r)
	if !ok {
		return
	}

	stage := scope.stage
	if isLabels {
		// These take a stream selector alone. For edge they tell Traefik's own streams' labels (its pods and nodes).
		stage = ""
	}
	name := "query"
	if endpoint == "series" {
		name = "match[]"
	}
	queries := values[name]
	if len(queries) == 0 || len(queries) == 1 && strings.TrimSpace(queries[0]) == "" && !isQuery {
		queries = []string{"{}"}
		if isQuery {
			queries = []string{""}
		}
	}
	if name == "query" {
		// Which of several Loki would read is its business: only the first is sent.
		queries = queries[:1]
	}
	kept := only(values, "start", "end", "since", "time", "limit", "line_limit", "direction", "step", "interval", "targetLabels", "aggregateBy", "delay_for")
	for _, q := range queries {
		narrowed, selectors, err := enforceSelectors(q, scope.selector, stage)
		if err == nil && selectors == 0 && !isQuery {
			err = errSelector
		}
		if err != nil {
			l.refuse(w, r, caller, err.Error())
			return
		}
		kept.Add(name, narrowed)
	}
	if isTail {
		l.tail(w, r, caller, path, kept)
		return
	}
	l.pass(w, r, caller, path, kept)
}

// tail passes a WebSocket on: Loki sends the lines of the query as they come, for as long as the caller listens. The
// query is the URL's and Loki reads nothing the caller sends after it.
func (l *ViewerLoki) tail(w http.ResponseWriter, r *http.Request, caller, path string, query url.Values) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		l.refuse(w, r, caller, "tail is a WebSocket")
		return
	}
	l.Log.Info("tailing", "tenant", caller, "path", path)
	proxy := httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			u := *l.Upstream
			u.Path = strings.TrimSuffix(u.Path, "/") + path
			u.RawQuery = query.Encode()
			p.Out.URL, p.Out.Host = &u, u.Host
			// The handshake's headers alone: no cookie, credentials or Loki tenant of the caller's
			maps.DeleteFunc(p.Out.Header, func(name string, _ []string) bool {
				if name == http.CanonicalHeaderKey(lokiEncoding) && r.Header.Get(name) == "categorize-labels" {
					return false
				}
				return name != "Connection" && name != "Upgrade" && !strings.HasPrefix(name, "Sec-Websocket-")
			})
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			l.Log.Error("upstream", "tenant", caller, "path", path, "error", err)
			http.Error(w, "upstream unreachable", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r)
}

// traceLogs answers queries for one trace's logs, other services' included: the query names it (| trace_id="..."), and
// what the trace shows a viewer (filterTrace) says which. The tenants' lines are theirs; a related service's line must
// carry the id of one of its spans that are shown, so another caller's in the same trace isn't.
func (l *ViewerLoki) traceLogs(w http.ResponseWriter, r *http.Request, endpoint string) {
	isLookup := endpoint == "labels" || endpoint == "series" || labelPath(lokiAPI+endpoint, lokiAPI+"label/") != ""
	if !isLookup && endpoint != "query" && endpoint != "query_range" {
		http.NotFound(w, r)
		return
	}
	caller := l.tenant(w, r)
	if caller == "" {
		return
	}
	values, ok := form(w, r)
	if !ok {
		return
	}
	if isLookup {
		// They name no trace: nothing to tell
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"success","data":[]}`)
		return
	}
	query, id := values.Get("query"), ""
	_, selectors, err := enforceSelectors(query, "", "")
	for _, m := range traceFilter.FindAllStringSubmatch(query, -1) {
		if found := fullTraceID(m[1] + m[2]); id != "" && found != id {
			err = errTraceFilter
		} else {
			id = found
		}
	}
	if err == nil && selectors > 0 && id == "" {
		err = errTraceFilter
	}
	if err != nil {
		l.refuse(w, r, caller, err.Error())
		return
	}
	selector, stage := "", ""
	if selectors > 0 {
		if stage, ok = l.traceStage(w, r, caller, id, selectors); !ok {
			return
		}
		services := []string{l.pattern}
		for _, set := range []map[string]bool{l.Traces.Edge, l.Traces.Downstream} {
			for name := range set {
				services = append(services, regexp.QuoteMeta(name))
			}
		}
		slices.Sort(services[1:])
		selector = "service_name=~" + quote(strings.Join(services, "|"))
		// The filter's id in full, as the lines have it. Hex digits in place of others: the query reads the same.
		query = traceFilter.ReplaceAllString(query, `| trace_id="`+id+`"`)
	}
	query, _, err = enforceSelectors(query, selector, stage)
	if err != nil {
		l.refuse(w, r, caller, err.Error())
		return
	}
	kept := only(values, "start", "end", "since", "time", "limit", "direction", "step", "interval")
	kept.Set("query", query)
	// By POST: a long list of spans is more than a proxy in front of Loki takes in a URL
	l.passAs(w, r, caller, http.MethodPost, lokiAPI+endpoint, kept)
}

// traceFilter is how a query names its trace. Found anywhere in the text, a string's too: it only says which trace to
// check, and the stage holds every line to that one.
var traceFilter = regexp.MustCompile(`\|\s*trace_id\s*=\s*(?:"([0-9a-fA-F]{1,32})"|` + "`([0-9a-fA-F]{1,32})`)")

// fullTraceID is an id as log lines have it: lower case, with the leading zeros Tempo's search leaves out.
func fullTraceID(id string) string {
	return strings.Repeat("0", 32-len(id)) + strings.ToLower(id)
}

// maxTraceLogSpans caps the spans a query's stages list (one after each selector): Loki refuses a query over 128 KiB.
const maxTraceLogSpans = 4000

// traceStage reads the trace and answers the pipeline stage that keeps the lines a viewer may read of it, or writes
// the refusal.
func (l *ViewerLoki) traceStage(w http.ResponseWriter, r *http.Request, caller, id string, selectors int) (string, bool) {
	fail := func(status int, why string, err error) (string, bool) {
		l.Log.Warn("refused", "tenant", caller, "path", r.URL.Path, "reason", why, "error", err)
		http.Error(w, why, status)
		return "", false
	}
	resp, err := l.Traces.fetch(r, tracePath+id, nil)
	if err != nil {
		return fail(http.StatusBadGateway, "Tempo unreachable", err)
	}
	defer resp.Body.Close()
	const none = "no trace with this id that you can read"
	if resp.StatusCode == http.StatusNotFound {
		return fail(http.StatusNotFound, none, nil)
	}
	var body map[string]any
	if resp.StatusCode != http.StatusOK {
		return fail(http.StatusBadGateway, "Tempo: "+resp.Status, nil)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&body); err != nil {
		return fail(http.StatusBadGateway, "unreadable upstream answer", err)
	}
	if !l.Traces.filterTrace(r, body) {
		return fail(http.StatusNotFound, none, nil)
	}
	shown, count := map[string][]string{}, 0
	trace, _ := body["trace"].(map[string]any)
	resources, _ := trace["resourceSpans"].([]any)
	for _, rs := range resources {
		service := serviceName(rs)
		if l.tenants.MatchString(service) {
			continue
		}
		for _, span := range spansOf(rs) {
			encoded, _ := span["spanId"].(string)
			if spanID, err := base64.StdEncoding.DecodeString(encoded); err == nil && len(spanID) == 8 {
				shown[service] = append(shown[service], hex.EncodeToString(spanID))
				count++
			}
		}
	}
	if count*selectors > maxTraceLogSpans {
		return fail(http.StatusBadRequest, "too large a trace for its logs", nil)
	}
	// Ends in a line filter that matches all, as the edge scope's does
	stage := ` | trace_id="` + id + `" | (service_name=~` + quote("^(?:"+l.pattern+")$")
	for _, service := range slices.Sorted(maps.Keys(shown)) {
		stage += " or (service_name=" + quote(service) + ` and span_id=~"^(?:` + strings.Join(shown[service], "|") + `)$")`
	}
	return stage + `) |= ""`, true
}

var (
	errTraceFilter = errors.New(`name one trace: {...} | trace_id="..."`)
	errSelector    = errors.New("needs a stream selector {...}")
	errLogQL       = errors.New("a brace, quote or comment (#) out of place")
)

// enforceSelectors puts matcher first in every stream selector of a LogQL query, log or metric, and stage right after
// each, and counts them. All that a query reads comes from its stream selectors, and in LogQL a brace outside a string
// is always one's: so each such brace is a selector's, and a query without any reads no logs (vector(1), Grafana's
// health check). Comments are refused, and what else skipText does.
func enforceSelectors(query, matcher, stage string) (string, int, error) {
	query = strings.TrimSpace(query)
	var out strings.Builder
	selectors := 0
	for i := 0; i < len(query); i++ {
		switch query[i] {
		case '{':
			n, ok := scanBraces(query[i:])
			if !ok {
				return "", 0, errLogQL
			}
			out.WriteString("{" + matcher)
			if own := strings.TrimSpace(query[i+1 : i+n]); own != "" {
				out.WriteString(", " + own)
			}
			out.WriteString("}" + stage)
			selectors++
			i += n
		case '}', '#':
			return "", 0, errLogQL
		default:
			end, ok := skipText(query, i)
			if !ok {
				return "", 0, errLogQL
			}
			out.WriteString(query[i : end+1])
			i = end
		}
	}
	return out.String(), selectors, nil
}

// ViewerTempo allows what Tempo does, for every tenant the Viewer names, and looking up attributes and their values.
type ViewerTempo struct {
	Tempo
	*Viewer
}

const tagValuesPath = "/api/v2/search/tag/"

// outsideTag: a tag that is not of the tenants' own spans (a trace's root may be another service's).
var outsideTag = regexp.MustCompile(`(?i)^(trace[:.]|parent[:.]|root)`)

// tagName: a scoped attribute or an intrinsic. A name goes into the upstream's path, so no '/', '?' or '%'.
var tagName = regexp.MustCompile(`^[A-Za-z0-9_.:\-]+$`)

func (t *ViewerTempo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/echo" {
		// Grafana's health check: Tempo's own answer, for a caller that may query
		if t.tenant(w, r) != "" {
			io.WriteString(w, "echo")
		}
		return
	}
	id, isTrace := strings.CutPrefix(r.URL.Path, tracePath)
	isTrace = isTrace && traceID.MatchString(id)
	tag, isValues := strings.CutPrefix(r.URL.Path, tagValuesPath)
	tag, isValuesEnd := strings.CutSuffix(tag, "/values")
	isTags := r.URL.Path == "/api/v2/search/tags" || isValues && isValuesEnd && tagName.MatchString(tag) && strings.Trim(tag, ".") != ""
	isMetrics := r.URL.Path == "/api/metrics/query_range" || r.URL.Path == "/api/metrics/query"
	if r.URL.Path != "/api/search" && !isTrace && !isTags && !isMetrics {
		http.NotFound(w, r)
		return
	}
	caller := t.tenant(w, r)
	if caller == "" {
		return
	}
	values, ok := form(w, r)
	if !ok {
		return
	}
	condition := "resource.service.name =~ " + quote(t.pattern)
	switch {
	case isTags:
		if outsideTag.MatchString(tag) {
			t.refuse(w, r, caller, "only the tenants' own spans' attributes")
			return
		}
		// Tempo reads this filter leniently (what it can't use of a query it leaves out, and answers for more), so the
		// person's own filter isn't sent: the values are all the tenants', not just those their other filters leave.
		kept := only(values, "start", "end", "limit", "scope", "maxStaleValues")
		kept.Set("q", "{"+condition+"}")
		t.pass(w, r, caller, r.URL.Path, kept)
	case isMetrics:
		q, err := enforceTraceQLMetrics(values.Get("q"), condition)
		if err != nil {
			t.refuse(w, r, caller, err.Error())
			return
		}
		kept := only(values, "start", "end", "since", "step", "exemplars")
		kept.Set("q", q)
		t.pass(w, r, caller, r.URL.Path, kept)
	case isTrace:
		write := func(w http.ResponseWriter, body map[string]any) error {
			w.Header().Set("Content-Type", "application/json")
			return json.NewEncoder(w).Encode(body)
		}
		if strings.Contains(r.Header.Get("Accept"), "application/protobuf") {
			write = writeTraceProto
		}
		t.filterAs(w, r, caller, r.URL.Path, only(values, "start", "end"), func(body map[string]any) bool { return t.filterTrace(r, body) }, write)
	default:
		q, err := enforceTraceQL(values.Get("q"), condition)
		if err != nil {
			t.refuse(w, r, caller, err.Error())
			return
		}
		kept := only(values, "start", "end", "limit", "spss", "minDuration", "maxDuration")
		kept.Set("q", q)
		t.filter(w, r, caller, r.URL.Path, kept, func(body map[string]any) bool {
			return filterSearch(body, t.tenants.MatchString)
		})
	}
}

// metricsStage is what may follow the spanset filter of a TraceQL metrics query: one function of its spans, grouped,
// cut to the largest or smallest, compared to a number, with hints. Not compare(), which takes a filter of its own, nor
// arithmetic between queries.
var metricsStage = func() *regexp.Regexp {
	const attr, number = `[A-Za-z0-9_.:\-]+`, `-?(?:[0-9.]+(?:[a-z]+|µs)?)+`
	const hint = `(?:exemplars|sample|most_recent)\s*=\s*(?:true|false|[0-9.]+)`
	const function = `(?:(?:rate|count_over_time)\s*\(\s*\)` +
		`|(?:min|max|avg|sum|histogram)_over_time\s*\(\s*` + attr + `\s*\)` +
		`|quantile_over_time\s*\(\s*` + attr + `(?:\s*,\s*` + number + `)+\s*\))`
	return regexp.MustCompile(`^\s*\|\s*` + function +
		`(?:\s*by\s*\(\s*` + attr + `(?:\s*,\s*` + attr + `)*\s*\))?` +
		`(?:\s*\|\s*(?:topk|bottomk)\s*\(\s*[0-9]+\s*\))?` +
		`(?:\s*(?:>=|<=|!=|=|>|<)\s*` + number + `)?` +
		`(?:\s*with\s*\(\s*` + hint + `(?:\s*,\s*` + hint + `)*\s*\))?\s*$`)
}()

var errMetrics = errors.New("only {...} | rate(), count_over_time() or <function>_over_time(attribute), then by (...), topk or bottomk")

// enforceTraceQLMetrics is enforceTraceQL for a metrics query. Its answer doesn't say whose spans it counted, so
// nothing but the query's own narrowing holds it.
func enforceTraceQLMetrics(query, condition string) (string, error) {
	spanset, rest, err := enforceSpanset(query, condition)
	if err != nil {
		return "", err
	}
	rest = strings.TrimSpace(rest)
	if !metricsStage.MatchString(rest) || outsideSpan.MatchString(rest) {
		return "", errMetrics
	}
	return spanset + " " + rest, nil
}

// filterTrace keeps every tenant's spans, and of the related services' spans those each of them would see by itself.
func (t *ViewerTempo) filterTrace(r *http.Request, body map[string]any) bool {
	trace, ok := body["trace"].(map[string]any)
	if !ok {
		return false
	}
	resources, _ := trace["resourceSpans"].([]any)
	var tenants []string
	for _, rs := range resources {
		if name := serviceName(rs); t.tenants.MatchString(name) && !slices.Contains(tenants, name) {
			tenants = append(tenants, name)
		}
	}
	shown := map[string]bool{}
	graph := indexSpans(resources, t.Related)
	for _, tenant := range tenants {
		graph.showRelated(shown, tenant, t.Related, t.tenantHosts(r.Context(), tenant, body))
	}
	return keepResources(trace, resources, t.tenants.MatchString, t.Related, shown)
}

// writeTraceProto answers a trace as Tempo's TraceByIDResponse message, the only form Grafana's Tempo datasource reads:
// field 1 the trace (whose field 1 is its ResourceSpans, as OTLP's TracesData's), 3 whether it is partial, 4 a message.
func writeTraceProto(w http.ResponseWriter, body map[string]any) error {
	fail := func(err error) error {
		http.Error(w, "unreadable upstream answer", http.StatusBadGateway)
		return err
	}
	text, err := json.Marshal(body["trace"])
	if err != nil {
		return fail(err)
	}
	var data tracepb.TracesData
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(text, &data); err != nil {
		return fail(fmt.Errorf("trace as protobuf: %w", err))
	}
	trace, err := proto.Marshal(&data)
	if err != nil {
		return fail(err)
	}
	out := protowire.AppendTag(nil, 1, protowire.BytesType)
	out = protowire.AppendBytes(out, trace)
	if body["status"] == "PARTIAL" {
		out = protowire.AppendTag(out, 3, protowire.VarintType)
		out = protowire.AppendVarint(out, 1)
	}
	if message, _ := body["message"].(string); message != "" {
		out = protowire.AppendTag(out, 4, protowire.BytesType)
		out = protowire.AppendString(out, message)
	}
	w.Header().Set("Content-Type", "application/protobuf")
	_, err = w.Write(out)
	return err
}
