package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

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
		// Every metric's name and help, which can't be narrowed: none.
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"success","data":{}}`)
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
}

const lokiAPI = "/loki/api/v1/"

func (l *ViewerLoki) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	scope, path, ok := l.scope(w, r)
	if !ok {
		return
	}
	endpoint, isLoki := strings.CutPrefix(path, lokiAPI)
	isQuery, isLabels, isStreams, isFields := false, false, false, false
	switch endpoint {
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
	if !isLoki || !isQuery && !isLabels && !isStreams && !isFields {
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
	kept := only(values, "start", "end", "since", "time", "limit", "line_limit", "direction", "step", "interval", "targetLabels", "aggregateBy")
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
	l.pass(w, r, caller, path, kept)
}

var (
	errSelector = errors.New("needs a stream selector {...}")
	errLogQL    = errors.New("a brace, quote or comment (#) out of place")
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
	if r.URL.Path != "/api/search" && !isTrace && !isTags {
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
