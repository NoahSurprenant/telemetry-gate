package main

import (
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const grifPattern = "grif-(prod|staging|test|pr-[0-9]+)"

const grafanaIP = "10.0.0.9"

func testViewer(t *testing.T) *Viewer {
	t.Helper()
	v, err := newViewer(grifPattern)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func viewerGate(u *url.URL) Gate { return gate(u, fixedTenants{grafanaIP: "monitoring"}) }

func TestNewViewerRefusesAPatternThatMatchesNoTenant(t *testing.T) {
	for _, pattern := range []string{"", ".*", "(grif-prod)?", "grif-prod|", "("} {
		if _, err := newViewer(pattern); err == nil {
			t.Errorf("%q: want refused", pattern)
		}
	}
}

func TestViewerMatchesWholeTenantNames(t *testing.T) {
	v := testViewer(t)
	for name, want := range map[string]bool{"grif-prod": true, "grif-pr-12": true, "xgrif-prod": false, "grif-prod-evil": false, "eros": false, "": false} {
		if v.tenants.MatchString(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}

func TestEnforceSelectorsNarrowsEveryStreamSelector(t *testing.T) {
	for in, want := range map[string]string{
		`{a="b"}`: `{M, a="b"}S`,
		`{}`:      `{M}S`,
		` { } `:   `{M}S`,
		`sum by (level) (count_over_time({a="b"} |= "x" [1s]))`: `sum by (level) (count_over_time({M, a="b"}S |= "x" [1s]))`,
		`rate({a="b"}[1m]) / rate({c="d"}[1m])`:                 `rate({M, a="b"}S[1m]) / rate({M, c="d"}S[1m])`,
		`{a="}"} | line_format "{{.x}} \" {"`:                   `{M, a="}"}S | line_format "{{.x}} \" {"`,
		"{a=`}{`} |= `\"{` | json":                              "{M, a=`}{`}S |= `\"{` | json",
		`vector(1)+vector(1)`:                                   `vector(1)+vector(1)`,
	} {
		got, _, err := enforceSelectors(in, "M", "S")
		if err != nil {
			t.Errorf("%s: %v", in, err)
		} else if got != want {
			t.Errorf("%s:\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestEnforceSelectorsRefusesWhatCouldHideASelector(t *testing.T) {
	for _, q := range []string{
		`{a="b"`, `{a="b}`, `}{a="b"}`, `{a={}}`, `{a="b"} # {`, "{a=\"b\" # }\n}", `{a="b"} |= "open`, "{a=\"b\"} |= `open",
		"{a=\"b\"} |= \"x\n\" or {c=\"d\"}", "{a=\"x\ny\"}",
	} {
		if got, _, err := enforceSelectors(q, "M", ""); err == nil {
			t.Errorf("%q: want refused, got %s", q, got)
		}
	}
}

func TestViewerLoki(t *testing.T) {
	const in = `k8s_namespace_name=~"` + grifPattern + `"`
	const cluster = `namespace=~"` + grifPattern + `"`
	const edge = `{service_name="traefik"} | KubernetesIngressRouteNamespace=~"^(?:` + grifPattern + `)$" |= ""`
	for _, c := range []struct {
		path, param, value, wantPath, want string
	}{
		{"/app/loki/api/v1/query_range", "query", `{a="b"}`, "/loki/api/v1/query_range", `{` + in + `, a="b"}`},
		{"/cluster/loki/api/v1/query", "query", `rate({a="b"}[1m])`, "/loki/api/v1/query", `rate({` + cluster + `, a="b"}[1m])`},
		{"/edge/loki/api/v1/query_range", "query", `{}`, "/loki/api/v1/query_range", edge},
		{"/app/loki/api/v1/query", "query", `vector(1)+vector(1)`, "/loki/api/v1/query", `vector(1)+vector(1)`},
		{"/app/loki/api/v1/labels", "", "", "/loki/api/v1/labels", `{` + in + `}`},
		{"/app/loki/api/v1/labels", "query", "", "/loki/api/v1/labels", `{` + in + `}`},
		{"/cluster/loki/api/v1/label/pod/values", "query", `{app="x"}`, "/loki/api/v1/label/pod/values", `{` + cluster + `, app="x"}`},
		{"/edge/loki/api/v1/label/pod/values", "", "", "/loki/api/v1/label/pod/values", `{service_name="traefik"}`},
		{"/app/loki/api/v1/index/stats", "query", `{a="b"}`, "/loki/api/v1/index/stats", `{` + in + `, a="b"}`},
		{"/app/loki/api/v1/index/volume_range", "", "", "/loki/api/v1/index/volume_range", `{` + in + `}`},
		{"/edge/loki/api/v1/detected_fields", "query", `{}`, "/loki/api/v1/detected_fields", edge},
	} {
		u, requests := upstream(t, 200, `{}`)
		values := url.Values{"start": {"1"}, "evil": {"1"}}
		if c.param != "" {
			values.Set(c.param, c.value)
		}
		w := get(&ViewerLoki{Gate: viewerGate(u), Viewer: testViewer(t)}, c.path, grafanaIP, values)
		if w.Code != 200 || len(*requests) != 1 {
			t.Errorf("%s: %d %s", c.path, w.Code, w.Body)
			continue
		}
		got := (*requests)[0]
		if got.URL.Path != c.wantPath || got.URL.Query().Get("query") != c.want || got.URL.Query().Has("evil") {
			t.Errorf("%s: upstream got %s\n%s\nwant %s", c.path, got.URL.Path, got.URL.Query().Get("query"), c.want)
		}
	}
}

func TestViewerLokiNarrowsEveryMatch(t *testing.T) {
	u, requests := upstream(t, 200, `{}`)
	get(&ViewerLoki{Gate: viewerGate(u), Viewer: testViewer(t)}, "/app/loki/api/v1/series", grafanaIP,
		url.Values{"match[]": {`{a="b"}`, `{c="d"}`}, "match": {`{x="y"}`}})
	got := (*requests)[0].URL.Query()
	if len(got["match[]"]) != 2 || got.Has("match") {
		t.Fatalf("got %v", got)
	}
	for _, m := range got["match[]"] {
		if !strings.HasPrefix(m, `{k8s_namespace_name=~"`+grifPattern+`", `) {
			t.Errorf("not narrowed: %s", m)
		}
	}
}

func TestViewerRefuses(t *testing.T) {
	u, requests := upstream(t, 200, `{}`)
	g, v := viewerGate(u), testViewer(t)
	loki, prom, tempo := &ViewerLoki{Gate: g, Viewer: v}, &ViewerPrometheus{g, v}, &ViewerTempo{Tempo{Gate: g}, v}
	for _, c := range []struct {
		h      http.Handler
		path   string
		values url.Values
		remote string
		want   int
	}{
		{loki, "/loki/api/v1/query", url.Values{"query": {`{a="b"}`}}, grafanaIP, 404},
		{loki, "/other/loki/api/v1/query", url.Values{"query": {`{a="b"}`}}, grafanaIP, 404},
		{loki, "/app/loki/api/v1/tail", url.Values{"query": {`{a="b"}`}}, grafanaIP, 404},
		{loki, "/app/config", nil, grafanaIP, 404},
		{loki, "/app/loki/api/v1/label/../values", nil, grafanaIP, 404},
		{loki, "/edge/loki/api/v1/index/volume", url.Values{"query": {`{a="b"}`}}, grafanaIP, 404},
		{loki, "/app/loki/api/v1/labels", url.Values{"query": {`vector(1)`}}, grafanaIP, 400},
		{loki, "/app/loki/api/v1/query", url.Values{"query": {`{a="b"} # {`}}, grafanaIP, 400},
		{loki, "/app/loki/api/v1/query", url.Values{"query": {`{a="b"}`}}, "10.0.0.1", 403},
		{prom, "/app/api/v1/rules", nil, grafanaIP, 404},
		{prom, "/app/api/v1/admin/tsdb/snapshot", nil, grafanaIP, 404},
		{prom, "/app/federate", nil, grafanaIP, 404},
		{prom, "/app/api/v1/query", url.Values{"query": {`up{`}}, grafanaIP, 400},
		{prom, "/app/api/v1/series", url.Values{"match[]": {`rate(up[5m])`}}, grafanaIP, 400},
		{prom, "/app/api/v1/query", url.Values{"query": {`up`}}, "10.0.0.1", 403},
		{tempo, "/api/metrics/query_range", url.Values{"q": {`{} | rate()`}}, grafanaIP, 404},
		{tempo, "/api/v2/search/tag/a/b/values", nil, grafanaIP, 404},
		{tempo, "/api/v2/search/tag/../values", nil, grafanaIP, 404},
		{tempo, "/api/v2/search/tag/trace:rootService/values", nil, grafanaIP, 400},
		{tempo, "/api/v2/search/tag/rootServiceName/values", nil, grafanaIP, 400},
		{tempo, "/api/search", url.Values{"q": {`{} && {}`}}, grafanaIP, 400},
		{tempo, "/api/search", url.Values{"q": {`{}`}}, "10.0.0.1", 403},
		{tempo, "/api/echo", nil, "10.0.0.1", 403},
	} {
		if w := get(c.h, c.path, c.remote, c.values); w.Code != c.want {
			t.Errorf("%s from %s: %d, want %d", c.path, c.remote, w.Code, c.want)
		}
	}
	if len(*requests) != 0 {
		t.Errorf("%d requests reached the backend", len(*requests))
	}
}

func TestViewerPrometheus(t *testing.T) {
	v := testViewer(t)
	u, requests := upstream(t, 200, `{}`)
	h := &ViewerPrometheus{viewerGate(u), v}
	for _, c := range []struct{ scope, label, value string }{
		{"app", "k8s_namespace_name", grifPattern},
		{"cluster", "namespace", grifPattern},
		{"edge", "service", "(?:" + grifPattern + ")-.+@kubernetescrd"},
	} {
		for path, values := range map[string]url.Values{
			"query":            {"query": {`sum(rate(x[5m])) / y{service="z"} or {__name__=~".+"}`}},
			"query_exemplars":  {"query": {`rate(x_bucket[5m])`}},
			"labels":           {},
			"label/pod/values": {"match[]": {"", "{}", `x{a="b"}`, `{"utf8.name"}`}},
			"series":           {"match[]": {`x`, `{__name__=~"a.*"}`}},
		} {
			*requests = nil
			w := call(h, "POST", "/"+c.scope+"/api/v1/"+path, grafanaIP, values)
			if w.Code != 200 || len(*requests) != 1 {
				t.Errorf("%s %s: %d %s", c.scope, path, w.Code, w.Body)
				continue
			}
			got := (*requests)[0]
			sent := append(got.URL.Query()["query"], got.URL.Query()["match[]"]...)
			if got.URL.Path != "/api/v1/"+path || len(sent) < 1 || len(sent) < len(values["match[]"]) {
				t.Errorf("%s: upstream got %s", path, got.URL)
			}
			for _, q := range sent {
				for _, matchers := range selectorsOf(t, q) {
					found := false
					for _, m := range matchers {
						found = found || m.Name == c.label && m.Type.String() == "=~" && m.Value == c.value
					}
					if !found {
						t.Errorf("%s %s: a selector isn't narrowed: %s", c.scope, path, q)
					}
				}
			}
		}
	}
}

func TestViewerPrometheusTellsNoMetadata(t *testing.T) {
	u, requests := upstream(t, 200, `{"data":{"secret_metric":[]}}`)
	w := get(&ViewerPrometheus{viewerGate(u), testViewer(t)}, "/app/api/v1/metadata", grafanaIP, nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "secret") || len(*requests) != 0 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestViewerTempoSearchAndTags(t *testing.T) {
	const condition = `resource.service.name =~ "` + grifPattern + `"`
	u, requests := upstream(t, 200, `{"traces":[{"traceID":"1","rootServiceName":"grif-test"},{"traceID":"2","rootServiceName":"eros","rootTraceName":"x"}]}`)
	h := &ViewerTempo{Tempo{Gate: viewerGate(u)}, testViewer(t)}
	w := get(h, "/api/search", grafanaIP, url.Values{"q": {`{status=error}`}})
	if got := (*requests)[0].URL.Query().Get("q"); got != `{`+condition+` && (status=error)}` {
		t.Errorf("search: %s", got)
	}
	if body := w.Body.String(); !strings.Contains(body, "grif-test") || strings.Contains(body, "eros") {
		t.Errorf("search: %s", body)
	}
	for _, path := range []string{"/api/v2/search/tags", "/api/v2/search/tag/resource.service.name/values", "/api/v2/search/tag/span.http.route/values"} {
		*requests = nil
		get(h, path, grafanaIP, url.Values{"q": {`{resource.service.name="eros"} || {}`}})
		if len(*requests) != 1 || (*requests)[0].URL.Path != path || (*requests)[0].URL.Query().Get("q") != `{`+condition+`}` {
			t.Errorf("%s: upstream got %v", path, *requests)
		}
	}
	if w := get(h, "/api/echo", grafanaIP, nil); w.Code != 200 {
		t.Errorf("echo: %d", w.Code)
	}
}

// twoTenantsTrace: a browser request through Traefik to grif-test, which calls grif-staging and another app.
const twoTenantsTrace = `{"status":"PARTIAL","message":"cut","trace":{"resourceSpans":[
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"grif-test"}}]},"scopeSpans":[{"spans":[{"traceId":"AAAAAAAAAAAAAAAAAAAAAQ==","spanId":"AAAAAAAAAAE=","name":"mine","kind":"SPAN_KIND_SERVER","startTimeUnixNano":"5"}]}]},
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"grif-staging"}}]},"scopeSpans":[{"spans":[{"spanId":"AAAAAAAAAAI=","parentSpanId":"AAAAAAAAAAE=","name":"mine too"}]}]},
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"halo-gateway"}}]},"scopeSpans":[{"spans":[
   {"spanId":"AAAAAAAAAAM=","parentSpanId":"AAAAAAAAAAI=","name":"staging's call","attributes":[{"key":"grunt.api_key","value":{"stringValue":"grif-staging"}}]},
   {"spanId":"AAAAAAAAAAQ=","parentSpanId":"AAAAAAAAAAE=","name":"someone's call","attributes":[{"key":"grunt.api_key","value":{"stringValue":"eros"}}]}]}]},
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"eros"}}]},"scopeSpans":[{"spans":[{"spanId":"AAAAAAAAAAU=","parentSpanId":"AAAAAAAAAAE=","name":"not mine"}]}]}]}}`

func spanNames(data *tracepb.TracesData) string {
	var names []string
	for _, rs := range data.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			for _, s := range ss.Spans {
				names = append(names, s.Name)
			}
		}
	}
	return strings.Join(names, ",")
}

func TestViewerTempoTraceIsWhatEachTenantWouldSeeInTheFormAsked(t *testing.T) {
	u, requests := upstream(t, 200, twoTenantsTrace)
	h := &ViewerTempo{Tempo{Gate: viewerGate(u), Related: Related{Downstream: map[string]bool{"halo-gateway": true}, Caller: "grunt.api_key"}}, testViewer(t)}

	w := get(h, "/api/v2/traces/1", grafanaIP, url.Values{"q": {"{}"}})
	var body struct{ Trace json.RawMessage }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"mine": true, "mine too": true, "staging's call": true, "someone's call": false, "not mine": false} {
		if strings.Contains(string(body.Trace), `"`+name+`"`) != want {
			t.Errorf("%s: want kept %v", name, want)
		}
	}
	if (*requests)[0].URL.Query().Has("q") {
		t.Error("the trace's filter was passed on")
	}

	w = get(h, "/api/v2/traces/1", grafanaIP, nil, "Accept", "application/protobuf")
	if ct := w.Header().Get("Content-Type"); w.Code != 200 || ct != "application/protobuf" {
		t.Fatalf("%d %s %s", w.Code, ct, w.Body)
	}
	fields := map[protowire.Number][]byte{}
	for b := w.Body.Bytes(); len(b) > 0; {
		number, kind, n := protowire.ConsumeTag(b)
		m := protowire.ConsumeFieldValue(number, kind, b[n:])
		if n < 0 || m < 0 {
			t.Fatal("not protobuf")
		}
		fields[number] = b[n : n+m]
		b = b[n+m:]
	}
	trace, _ := protowire.ConsumeBytes(fields[1])
	var data tracepb.TracesData
	if err := proto.Unmarshal(trace, &data); err != nil {
		t.Fatal(err)
	}
	if got := spanNames(&data); got != "mine,mine too,staging's call" {
		t.Errorf("spans: %s", got)
	}
	first := data.ResourceSpans[0].ScopeSpans[0].Spans[0]
	if len(first.TraceId) != 16 || len(first.SpanId) != 8 || first.Kind != tracepb.Span_SPAN_KIND_SERVER || first.StartTimeUnixNano != 5 {
		t.Errorf("span: %v", first)
	}
	if len(fields[3]) != 1 || fields[3][0] != 1 || string(fields[4]) != "\x03cut" {
		t.Errorf("status %v, message %q", fields[3], fields[4])
	}
}

func TestViewerTempoHasNoTraceOfOthers(t *testing.T) {
	u, _ := upstream(t, 200, strings.NewReplacer("grif-test", "a", "grif-staging", "b").Replace(twoTenantsTrace))
	h := &ViewerTempo{Tempo{Gate: viewerGate(u)}, testViewer(t)}
	if w := get(h, "/api/v2/traces/1", grafanaIP, nil); w.Code != 404 || strings.Contains(w.Body.String(), "mine") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestLokiEncodingFlagIsPassedOnAlone(t *testing.T) {
	u, requests := upstream(t, 200, `{}`)
	h := &ViewerLoki{Gate: viewerGate(u), Viewer: testViewer(t)}
	for value, want := range map[string]string{"categorize-labels": "categorize-labels", "other": "", "": ""} {
		*requests = nil
		get(h, "/app/loki/api/v1/query?query=%7B%7D", grafanaIP, nil, lokiEncoding, value, "X-Scope-OrgID", "evil")
		got := (*requests)[0].Header
		if got.Get(lokiEncoding) != want || got.Get("X-Scope-OrgID") != "" {
			t.Errorf("%q: upstream got %v", value, got)
		}
	}
}

func TestCheckRelatedRefusesAServiceNamedLikeAViewersTenant(t *testing.T) {
	if err := checkRelated(Related{Edge: map[string]bool{"grif-prod": true}}, testViewer(t).tenants); err == nil {
		t.Error("want refused")
	}
	if err := checkRelated(Related{Edge: map[string]bool{"traefik": true}}, regexp.MustCompile("x")); err != nil {
		t.Error(err)
	}
}

// get GETs target with the values as its query and the headers (name, value, ...).
func get(h http.Handler, target, remote string, values url.Values, headers ...string) *httptest.ResponseRecorder {
	if values != nil {
		target += "?" + values.Encode()
	}
	req := httptest.NewRequest("GET", target, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	req.RemoteAddr = remote + ":5555"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// What the backends read as a comment, or as part of a name, but a scan for quotes reads as a string: it could hide a
// brace from the gate. Each of these read other services' data before it was refused.
func TestNothingHidesABrace(t *testing.T) {
	for _, q := range []string{
		"/* ` */ {namespace=\"other\"} /* ` */",
		`{a="b" /* " */ } /* " */`,
		`{a="b"} // " {c="d"}`,
		"{a=\"b\"} |= \"x\" /* ` */ or {c=\"d\"} /* ` */",
	} {
		if got, _, err := enforceSelectors(q, "M", ""); err == nil {
			t.Errorf("viewer LogQL %q: want refused, got %s", q, got)
		}
		if got, err := EnforceLogQL(q, "service_name", "grif-test"); err == nil {
			t.Errorf("LogQL %q: want refused, got %s", q, got)
		}
	}
	for _, q := range []string{
		`{ true /* " */ ) } || { ( true /* " */ }`,
		"{ true // \"\n) } || { (true // \"\n}",
		"{ true /* ` */ ) } || { ( true /* ` */ }",
		"{ span.a`b != nil ) } || { (true || span.a`b != nil }",
		"{ name = \"a\n) } || { (name = \"b }",
	} {
		if got, err := EnforceTraceQL(q, "grif-test"); err == nil {
			t.Errorf("TraceQL %q: want refused, got %s", q, got)
		}
	}
}

func TestCommentMarksInStringsAreText(t *testing.T) {
	if _, _, err := enforceSelectors("{a=\"b\"} |= \"http://x/*\" |= `//`", "M", ""); err != nil {
		t.Error(err)
	}
	if _, err := EnforceLogQL("{a=\"b\"} |= \"http://x/*\" |= `//`", "service_name", "x"); err != nil {
		t.Error(err)
	}
	if _, err := EnforceTraceQL("{span.url = \"http://x/*\" && name = `//` && span.\"a b\" = 1}", "x"); err != nil {
		t.Error(err)
	}
}

func TestEnforceTraceQLRefusesTheRootsNames(t *testing.T) {
	for _, q := range []string{`{rootServiceName != ""}`, `{rootName="x"}`, `{} | select(rootServiceName)`, `{true && rootName = "x"}`} {
		if got, err := EnforceTraceQL(q, "grif-test"); err == nil {
			t.Errorf("%s: want refused, got %s", q, got)
		}
	}
	for _, q := range []string{`{span.rootName = "x"}`, `{name = "rootName"}`} {
		if _, err := EnforceTraceQL(q, "grif-test"); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestViewersPatternMayHaveItsOwnAnchors(t *testing.T) {
	v, err := newViewer("^grif-(prod|test)$")
	if err != nil {
		t.Fatal(err)
	}
	edge := v.scopes["edge"]
	if !edge.matchers[0].Matches("grif-prod-web-0a1b@kubernetescrd") || edge.matchers[0].Matches("eros-web-0a1b@kubernetescrd") {
		t.Errorf("edge metrics: %s", edge.matchers[0])
	}
	// Loki matches a label filter's alternation anywhere in the value unless it is anchored
	if !strings.HasSuffix(edge.stage, `=~"^(?:grif-(prod|test))$" |= ""`) {
		t.Errorf("edge stage: %s", edge.stage)
	}
}

func TestViewerTempoLooksUpAttributesNamedLikeAScope(t *testing.T) {
	u, requests := upstream(t, 200, `{}`)
	h := &ViewerTempo{Tempo{Gate: viewerGate(u)}, testViewer(t)}
	for _, tag := range []string{"span.trace.id", "resource.parent.name"} {
		if w := get(h, "/api/v2/search/tag/"+tag+"/values", grafanaIP, nil); w.Code != 200 {
			t.Errorf("%s: %d", tag, w.Code)
		}
	}
	for _, tag := range []string{"trace:rootService", "parent.service.name"} {
		*requests = nil
		if w := get(h, "/api/v2/search/tag/"+tag+"/values", grafanaIP, nil); w.Code != 400 || len(*requests) != 0 {
			t.Errorf("%s: %d", tag, w.Code)
		}
	}
}

func TestEnforceTraceQLRefusesWhatItDoesntKnow(t *testing.T) {
	for _, q := range []string{
		`{ true) || (true }`, `{ (true }`, `{ true) }`, `{ )( }`,
		"{ span.a[` != nil ) } || { (true || span.a[` != nil }",
		"{ span.a]` != nil ) } || { (true || span.a]` != nil }",
		"{ span.a@` = 1 }", `{ span.a"b" = 1 }`, `{ span."a\" = 1 ) } || { (true || span."a\"" = 1 }`, "{ span.`a` = 1 }", "{ span.é` = 1 }",
	} {
		if got, err := EnforceTraceQL(q, "grif-test"); err == nil {
			t.Errorf("%q: want refused, got %s", q, got)
		}
	}
	for _, q := range []string{
		`{(span.http.route != nil || span.grif.request-kind != nil) && status=error && duration>=250ms} | select(span.http.route, name)`,
		"{name=~\"GET .*\\\\d\\\"\" && .http.status_code >= 500 && !(kind = server) && span:id != `x`}",
		`{resource.service.name="a" && span."a b"=-1.5 && nestedSetParent<0 && duration > 1.5s && name !~ "x"}`,
	} {
		if _, err := EnforceTraceQL(q, "grif-test"); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestFilterSearchDropsSpansOfOtherServices(t *testing.T) {
	const service = `"attributes":[{"key":"service.name","value":{"stringValue":"%"}}]`
	mine, other := strings.Replace(service, "%", "grif-test", 1), strings.Replace(service, "%", "eros", 1)
	var body map[string]any
	if err := json.Unmarshal([]byte(`{"traces":[
		{"traceID":"1","spanSet":{"matched":3,"spans":[{"spanID":"keep",`+mine+`},{"spanID":"other",`+other+`},{"spanID":"unsaid"}]},
		 "spanSets":[{"matched":1,"spans":[{"spanID":"other",`+other+`}]},{"matched":1,"spans":[{"spanID":"keep",`+mine+`}]}]},
		{"traceID":"2","spanSets":[{"spans":[{"spanID":"other",`+other+`}]}]}]}`), &body); err != nil {
		t.Fatal(err)
	}
	FilterSearch(body, "grif-test")
	out, _ := json.Marshal(body)
	if s := string(out); strings.Contains(s, "eros") || strings.Contains(s, "unsaid") || strings.Contains(s, `"2"`) || strings.Count(s, "keep") != 2 {
		t.Errorf("%s", s)
	}
}

func TestTheEdgesStageCantBeWidened(t *testing.T) {
	// "| label=~x or other=y" is one filter in LogQL; after a line filter an "or" takes only another string to match
	scope := testViewer(t).scopes["edge"]
	got, _, err := enforceSelectors(`{} or service_name="traefik"`, scope.selector, scope.stage)
	if err != nil || !strings.Contains(got, `)$" |= "" or service_name`) {
		t.Errorf("%s %v", got, err)
	}
}

func TestNewViewerRefusesAnchorsInside(t *testing.T) {
	for _, pattern := range []string{"^grif-prod$|^grif-test$", "grif-(prod$|test)", `grif-\bprod`} {
		if _, err := newViewer(pattern); err == nil {
			t.Errorf("%s: want refused", pattern)
		}
	}
	for _, pattern := range []string{"^grif-(prod|test)$", "grif-[^x]+"} {
		if _, err := newViewer(pattern); err != nil {
			t.Errorf("%s: %v", pattern, err)
		}
	}
}

// A trace id's logs: the tenants', and the related services' of the spans the trace shows.
func traceLogs(t *testing.T, trace string, status int) (*ViewerLoki, *[]*http.Request) {
	t.Helper()
	tempo, _ := upstream(t, status, trace)
	loki, requests := upstream(t, 200, `{}`)
	v := testViewer(t)
	related := Related{Edge: map[string]bool{"traefik": true}, Downstream: map[string]bool{"halo-gateway": true}, Caller: "grunt.api_key"}
	return &ViewerLoki{Gate: viewerGate(loki), Viewer: v, Traces: &ViewerTempo{Tempo{Gate: viewerGate(tempo), Related: related}, v}}, requests
}

func TestViewerLokiReadsATracesLogs(t *testing.T) {
	const id = "0000000000000000000000000000000a"
	const selector = `{service_name=~"` + grifPattern + `|halo-gateway|traefik"`
	// Span 3 is grif-staging's call; 4 is another app's, and 5 another app's own
	const stage = ` | trace_id="` + id + `" | (service_name=~"^(?:` + grifPattern + `)$" or (service_name="halo-gateway" and span_id=~"^(?:0000000000000003)$")) |= ""`
	for in, want := range map[string]string{
		`{} | trace_id="` + id + `"`: selector + `}` + stage + ` | trace_id="` + id + `"`,
		// Tempo and Grafana write an id without its leading zeros
		`{a="b"} | trace_id = "A" |= "x"`:                   selector + `, a="b"}` + stage + ` | trace_id="` + id + `" |= "x"`,
		`sum(count_over_time({a="b"} | trace_id="a" [1m]))`: `sum(count_over_time(` + selector + `, a="b"}` + stage + ` | trace_id="` + id + `" [1m]))`,
	} {
		h, requests := traceLogs(t, twoTenantsTrace, 200)
		w := get(h, "/trace/loki/api/v1/query_range", grafanaIP, url.Values{"query": {in}})
		if w.Code != 200 || len(*requests) != 1 {
			t.Errorf("%s: %d %s", in, w.Code, w.Body)
			continue
		}
		if got := (*requests)[0].FormValue("query"); got != want {
			t.Errorf("%s:\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestViewerLokiRefusesATracesLogsItCantCheck(t *testing.T) {
	others := strings.NewReplacer("grif-test", "a", "grif-staging", "b").Replace(twoTenantsTrace)
	for _, c := range []struct {
		trace  string
		status int
		query  string
		want   int
	}{
		{twoTenantsTrace, 200, `{a="b"}`, 400},
		{twoTenantsTrace, 200, `{a="b"} | trace_id="a" or {a="b"} | trace_id="b"`, 400},
		{twoTenantsTrace, 200, `{a="b"} | trace_id=~"a.*"`, 400},
		{twoTenantsTrace, 200, `{a="b"} | trace_id!="a"`, 400},
		{others, 200, `{a="b"} | trace_id="a"`, 404},
		{`not found`, 404, `{a="b"} | trace_id="a"`, 404},
		{`broken`, 500, `{a="b"} | trace_id="a"`, 502},
		{`broken`, 200, `{a="b"} | trace_id="a"`, 502},
	} {
		h, requests := traceLogs(t, c.trace, c.status)
		if w := get(h, "/trace/loki/api/v1/query", grafanaIP, url.Values{"query": {c.query}}); w.Code != c.want || len(*requests) != 0 {
			t.Errorf("%s: %d (want %d), %d requests", c.query, w.Code, c.want, len(*requests))
		}
	}
}

func TestViewerLokiTraceScopesOtherEndpoints(t *testing.T) {
	h, requests := traceLogs(t, twoTenantsTrace, 200)
	if w := get(h, "/trace/loki/api/v1/query", grafanaIP, url.Values{"query": {"vector(1)+vector(1)"}}); w.Code != 200 || len(*requests) != 1 {
		t.Errorf("health check: %d", w.Code)
	}
	*requests = nil
	for path, want := range map[string]int{"labels": 200, "label/pod/values": 200, "series": 200, "index/stats": 404, "index/volume": 404, "detected_fields": 404} {
		w := get(h, "/trace/loki/api/v1/"+path, grafanaIP, nil)
		if w.Code != want || want == 200 && w.Body.String() != `{"status":"success","data":[]}` {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if len(*requests) != 0 {
		t.Error("a lookup reached Loki")
	}
	if w := get(h, "/trace/loki/api/v1/labels", "10.0.0.1", nil); w.Code != 403 {
		t.Errorf("unknown caller: %d", w.Code)
	}
	if w := get(&ViewerLoki{h.Gate, h.Viewer, nil}, "/trace/loki/api/v1/query", grafanaIP, url.Values{"query": {`{} | trace_id="a"`}}); w.Code != 404 {
		t.Errorf("without Tempo: %d", w.Code)
	}
}

func TestViewerLokiAsksForNoLogsOfATooLargeTrace(t *testing.T) {
	var spans []string
	for i := 0; i <= maxTraceLogSpans; i++ {
		id := base64.StdEncoding.EncodeToString([]byte{1, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
		spans = append(spans, `{"spanId":"`+id+`","parentSpanId":"AAAAAAAAAAE=","attributes":[{"key":"grunt.api_key","value":{"stringValue":"grif-test"}}]}`)
	}
	body := `{"trace":{"resourceSpans":[
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"grif-test"}}]},"scopeSpans":[{"spans":[{"spanId":"AAAAAAAAAAE="}]}]},
 {"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"halo-gateway"}}]},"scopeSpans":[{"spans":[` + strings.Join(spans, ",") + `]}]}]}}`
	h, requests := traceLogs(t, body, 200)
	if w := get(h, "/trace/loki/api/v1/query", grafanaIP, url.Values{"query": {`{} | trace_id="a"`}}); w.Code != 400 || len(*requests) != 0 {
		t.Errorf("%d", w.Code)
	}
}

func TestOnlyATracesLogsAreEverPosted(t *testing.T) {
	long := strings.Repeat("9", 9000)
	u, requests := upstream(t, 200, `{}`)
	g, v := viewerGate(u), testViewer(t)
	for _, c := range []struct {
		h    http.Handler
		path string
	}{
		{&ViewerTempo{Tempo{Gate: g}, v}, "/api/v2/search/tags"},
		{&ViewerTempo{Tempo{Gate: g}, v}, "/api/v2/search/tag/span.x/values"},
		{&ViewerTempo{Tempo{Gate: g}, v}, "/api/search"},
		{&ViewerPrometheus{g, v}, "/app/api/v1/label/pod/values"},
		{&ViewerLoki{Gate: g, Viewer: v}, "/app/loki/api/v1/labels"},
	} {
		*requests = nil
		get(c.h, c.path, grafanaIP, url.Values{"q": {"{}"}, "limit": {long}})
		if len(*requests) != 1 || (*requests)[0].Method != "GET" || !strings.Contains((*requests)[0].URL.RawQuery, "grif-") {
			t.Errorf("%s: the filter isn't in a GET's query", c.path)
		}
	}
	h, posted := traceLogs(t, twoTenantsTrace, 200)
	get(h, "/trace/loki/api/v1/query_range", grafanaIP, url.Values{"query": {`{} | trace_id="a"`}})
	if r := (*posted)[0]; r.Method != "POST" || r.URL.RawQuery != "" {
		t.Errorf("a trace's logs: %s %s", r.Method, r.URL)
	}
}

func TestEnforceTraceQLRefusesAServiceNameThatIsntTheResources(t *testing.T) {
	// A search's answer says "service.name" for either, and the resource's decides whose a span is
	for _, q := range []string{`{span.service.name = "x"}`, `{} | select(span.service.name)`} {
		if _, err := EnforceTraceQL(q, "grif-test"); err == nil {
			t.Errorf("%s: want refused", q)
		}
	}
	for _, q := range []string{`{resource.service.name = "x"}`, `{} | select(resource.service.name)`, `{span.service.name.x = 1}`} {
		if _, err := EnforceTraceQL(q, "grif-test"); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestViewerLokiReadsATraceIDInBackticks(t *testing.T) {
	h, requests := traceLogs(t, twoTenantsTrace, 200)
	if w := get(h, "/trace/loki/api/v1/query", grafanaIP, url.Values{"query": {"{a=\"b\"} | trace_id = `a` | x=\"y\""}}); w.Code != 200 || len(*requests) != 1 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestAnAnswerThatFailsIsntLoggedAsPassed(t *testing.T) {
	u, _ := upstream(t, 200, strings.Replace(twoTenantsTrace, `"startTimeUnixNano":"5"`, `"startTimeUnixNano":"nonsense"`, 1))
	g := viewerGate(u)
	var log strings.Builder
	g.Log = slog.New(slog.NewTextHandler(&log, nil))
	w := get(&ViewerTempo{Tempo{Gate: g}, testViewer(t)}, "/api/v2/traces/1", grafanaIP, nil, "Accept", "application/protobuf")
	if w.Code != 502 || strings.Contains(log.String(), "passed") {
		t.Errorf("%d %s", w.Code, log.String())
	}
}
