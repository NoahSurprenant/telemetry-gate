package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestReadCallers(t *testing.T) {
	got, err := readCallers("render, gateway:api.key=shared,gateway:api.key=other , claude:workspace.id=w1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got["render"][0] != (callerRule{}) || len(got["gateway"]) != 2 || got["claude"][0] != (callerRule{"workspace.id", "w1"}) {
		t.Errorf("%v", got)
	}
	if got, err := readCallers(""); err != nil || len(got) != 0 {
		t.Errorf("%v %v", got, err)
	}
	for _, bad := range []string{"a:", "a:b", "a:=c", "a:b=", ":b=c"} {
		if _, err := readCallers(bad); err == nil {
			t.Errorf("%s: want refused", bad)
		}
	}
}

func svc(name, spans string) string {
	return `{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"` + name + `"}}]},"scopeSpans":[{"spans":[` + spans + `]}]}`
}

func sp(id, parent, attribute, value string) string {
	s := `{"spanId":"` + id + `","name":"n-` + id + `"`
	if parent != "" {
		s += `,"parentSpanId":"` + parent + `"`
	}
	if attribute != "" {
		s += `,"attributes":[{"key":"` + attribute + `","value":{"stringValue":"` + value + `"}}]`
	}
	return s + "}"
}

// A preview's request: the gateway by the previews' shared key, the render service that names no one, and Claude.
func previewTrace() map[string]any {
	var body map[string]any
	json.Unmarshal([]byte(`{"trace":{"resourceSpans":[`+strings.Join([]string{
		svc("grif-pr-7", sp("g1", "", "", "")+","+sp("g2", "g1", "", "")),
		svc("gateway", sp("h1", "g1", "api.key", "shared")+","+sp("h2", "h1", "", "")+","+sp("h3", "g1", "api.key", "eros")+","+sp("h4", "g1", "", "")+","+sp("h5", "h1", "api.key", "eros")),
		svc("render", sp("r1", "g2", "", "")+","+sp("r2", "o1", "", "")),
		svc("claude", sp("c1", "g2", "workspace.id", "w1")+","+sp("c2", "c1", "workspace.id", "w1")+","+sp("c3", "g2", "workspace.id", "w2")+","+sp("c4", "g2", "", "")+","+sp("c5", "c1", "workspace.id", "w2")),
		svc("eros", sp("o1", "g1", "", "")),
	}, ",")+`]}}`), &body)
	return body
}

func namesIn(body map[string]any) []string {
	var names []string
	trace, _ := body["trace"].(map[string]any)
	resources, _ := trace["resourceSpans"].([]any)
	for _, rs := range resources {
		for _, s := range spansOf(rs) {
			names = append(names, strings.TrimPrefix(s["name"].(string), "n-"))
		}
	}
	slices.Sort(names)
	return names
}

func TestViewerSeesTheCallsThatProveATenantMadeThem(t *testing.T) {
	callers, _ := readCallers("render,gateway:api.key=shared,claude:workspace.id=w1")
	related := Related{Downstream: map[string]bool{"gateway": true}, Caller: "api.key"}
	h := &ViewerTempo{Tempo{Gate: viewerGate(&url.URL{}), Related: related.forViewer(callers)}, testViewer(t)}
	body := previewTrace()
	if !h.filterTrace(httptest.NewRequest("GET", "/", nil), body) {
		t.Fatal("want kept")
	}
	if got := strings.Join(namesIn(body), " "); got != "c1 c2 g1 g2 h1 h2 r1" {
		t.Errorf("viewer: %s", got)
	}

	// The tenant itself sees none of them: a shared proof doesn't say which tenant's they are
	body = previewTrace()
	FilterTrace(body, "grif-pr-7", related, nil)
	if got := strings.Join(namesIn(body), " "); got != "g1 g2" {
		t.Errorf("tenant: %s", got)
	}
}

func TestForViewerLeavesTheTenantsRulesAlone(t *testing.T) {
	related := Related{Downstream: map[string]bool{"gateway": true}, Caller: "api.key"}
	callers, _ := readCallers("render")
	if v := related.forViewer(callers); !v.Downstream["render"] || !v.Downstream["gateway"] || related.Downstream["render"] || related.Callers != nil {
		t.Errorf("%v %v", v, related)
	}
}

func TestEnforceTraceQLMetrics(t *testing.T) {
	const c = `resource.service.name = "x"`
	for in, want := range map[string]string{
		`{} | rate()`: `{` + c + `} | rate()`,
		`{ status = error } | rate() by (span.http.route, resource.service.name) | topk(10)`: `{` + c + ` && (status = error)} | rate() by (span.http.route, resource.service.name) | topk(10)`,
		`{}|quantile_over_time(duration, .5, 0.95) by(name)`:                                 `{` + c + `} |quantile_over_time(duration, .5, 0.95) by(name)`,
		`{} | histogram_over_time(span.x) with (exemplars=true, sample=0.1)`:                 `{` + c + `} | histogram_over_time(span.x) with (exemplars=true, sample=0.1)`,
		`{} | count_over_time() > 5`:                                                         `{` + c + `} | count_over_time() > 5`,
	} {
		if got, err := enforceTraceQLMetrics(in, c); err != nil || got != want {
			t.Errorf("%s: %v\n got %s\nwant %s", in, err, got, want)
		}
	}
	for _, q := range []string{
		``, `{}`, `{} | select(name)`, `{} | rate() by (trace:rootService)`, `{} | rate() by (rootServiceName)`, `{} | rate() by (parent.x)`,
		`{} | compare({status=error})`, `{} | rate() || {} | rate()`, `{} | rate() + ({} | rate())`, `{} | avg_over_time(trace:duration)`, `({} | rate()) / ({} | rate())`,
		`{} && {} | rate()`, `{ true) || (true } | rate()`, `{} | rate() /* " */`, "{} | rate() by (span.a`b)", `{} | rate() with (unknown=true)`, `{} >> {} | rate()`,
	} {
		if got, err := enforceTraceQLMetrics(q, c); err == nil {
			t.Errorf("%s: want refused, got %s", q, got)
		}
	}
}

func TestViewerTempoMetrics(t *testing.T) {
	u, requests := upstream(t, 200, `{"series":[]}`)
	h := &ViewerTempo{Tempo{Gate: viewerGate(u)}, testViewer(t)}
	for _, path := range []string{"/api/metrics/query_range", "/api/metrics/query"} {
		*requests = nil
		if w := get(h, path, grafanaIP, url.Values{"q": {`{} | rate()`}, "step": {"1m"}, "evil": {"1"}}); w.Code != 200 || len(*requests) != 1 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		got := (*requests)[0].URL
		if got.Path != path || got.Query().Get("q") != `{resource.service.name =~ "`+grifPattern+`"} | rate()` || got.Query().Get("step") != "1m" || got.Query().Has("evil") {
			t.Errorf("upstream got %s", got)
		}
		if w := get(h, path, grafanaIP, url.Values{"q": {`{}`}}); w.Code != 400 {
			t.Errorf("%s without a metric: %d", path, w.Code)
		}
	}
	if w := get(&Tempo{Gate: gate(u, tenants)}, "/api/metrics/query", "10.0.1.5", url.Values{"q": {`{} | rate()`}}); w.Code != 404 {
		t.Errorf("a tenant's port: %d", w.Code)
	}
}

func TestViewerPrometheusDescribesOnlyMetricsOfTheScope(t *testing.T) {
	var match string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/metadata" {
			io.WriteString(w, `{"status":"success","data":{"mine":[{"type":"gauge","help":"a"}],"lat":[{"type":"histogram","help":"b"}],"eros_secret":[{"type":"gauge","help":"c"}],"min":[{"help":"d"}]}}`)
			return
		}
		match = r.URL.Path + " " + r.URL.Query().Get("match[]")
		if r.URL.Query().Get("start") == "" {
			t.Error("names of all time")
		}
		io.WriteString(w, `{"status":"success","data":["mine","lat_bucket","lat_count"]}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	w := get(&ViewerPrometheus{viewerGate(u), testViewer(t)}, "/cluster/api/v1/metadata", grafanaIP, nil)
	if want := `{"data":{"lat":[{"help":"b","type":"histogram"}],"mine":[{"help":"a","type":"gauge"}]},"status":"success"}`; strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if match != `/api/v1/label/__name__/values {namespace=~"`+grifPattern+`"}` {
		t.Errorf("names: %s", match)
	}
	broken, _ := upstream(t, 500, `x`)
	if w := get(&ViewerPrometheus{viewerGate(broken), testViewer(t)}, "/cluster/api/v1/metadata", grafanaIP, nil); w.Code != 502 {
		t.Errorf("upstream down: %d", w.Code)
	}
}

func TestViewerLokiTails(t *testing.T) {
	var seen *http.Request
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		conn, rw, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nline")
		rw.Flush()
	}))
	defer loki.Close()
	u, _ := url.Parse(loki.URL)
	front := httptest.NewServer(&ViewerLoki{Gate: gate(u, fixedTenants{"127.0.0.1": "monitoring"}), Viewer: testViewer(t)})
	defer front.Close()
	dial := func(path, query, upgrade string) (*http.Response, *bufio.Reader) {
		conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		io.WriteString(conn, "GET "+path+"?"+url.Values{"query": {query}, "limit": {"5"}, "evil": {"1"}}.Encode()+" HTTP/1.1\r\nHost: x\r\nCookie: secret\r\nX-Scope-OrgID: evil\r\nSec-WebSocket-Key: k\r\nX-Loki-Response-Encoding-Flags: categorize-labels\r\n"+upgrade+"\r\n")
		r := bufio.NewReader(conn)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp, r
	}
	const ws = "Connection: Upgrade\r\nUpgrade: websocket\r\n"
	resp, r := dial("/edge/loki/api/v1/tail", `{} |= "x"`, ws)
	line := make([]byte, 4)
	io.ReadFull(r, line)
	if resp.StatusCode != 101 || string(line) != "line" {
		t.Fatalf("%d %q", resp.StatusCode, line)
	}
	q := seen.URL.Query()
	if seen.URL.Path != "/loki/api/v1/tail" || !strings.HasPrefix(q.Get("query"), `{service_name="traefik"} | KubernetesIngressRouteNamespace=~`) || q.Get("limit") != "5" || q.Has("evil") {
		t.Errorf("upstream got %s", seen.URL)
	}
	if seen.Header.Get("Cookie") != "" || seen.Header.Get("X-Scope-OrgID") != "" || seen.Header.Get("Sec-WebSocket-Key") != "k" || seen.Header.Get(lokiEncoding) != "categorize-labels" {
		t.Errorf("headers %v", seen.Header)
	}
	seen = nil
	for _, c := range []struct{ path, query, upgrade string }{
		{"/app/loki/api/v1/tail", `{a="b"}`, ""},
		{"/app/loki/api/v1/tail", `vector(1)`, ws},
		{"/app/loki/api/v1/tail", `{a="b"} # {`, ws},
	} {
		if resp, _ := dial(c.path, c.query, c.upgrade); resp.StatusCode != 400 || seen != nil {
			t.Errorf("%s %s: %d", c.path, c.query, resp.StatusCode)
		}
	}
}

func TestARuleForSharedCallsLeavesTheTenantsOwnNamedOnes(t *testing.T) {
	callers, _ := readCallers("gateway:api.key=shared")
	related := Related{Downstream: map[string]bool{"gateway": true}, Caller: "api.key"}.forViewer(callers)
	var body map[string]any
	json.Unmarshal([]byte(`{"trace":{"resourceSpans":[`+svc("grif-prod", sp("g1", "", "", ""))+","+
		svc("gateway", sp("h1", "g1", "api.key", "grif-prod")+","+sp("h2", "h1", "api.key", "grif-prod")+","+sp("h3", "g1", "api.key", "grif-test"))+`]}}`), &body)
	h := &ViewerTempo{Tempo{Gate: viewerGate(&url.URL{}), Related: related}, testViewer(t)}
	h.filterTrace(httptest.NewRequest("GET", "/", nil), body)
	// h3 names another tenant than the one it is under: no call of that one's
	if got := strings.Join(namesIn(body), " "); got != "g1 h1 h2" {
		t.Errorf("%s", got)
	}
}

func TestCheckRelatedTakesServicesKnownByARuleAlone(t *testing.T) {
	callers, _ := readCallers("render")
	if err := checkRelated(Related{}.forViewer(callers), testViewer(t).tenants); err != nil {
		t.Error(err)
	}
	if err := checkRelated(Related{Downstream: map[string]bool{"gateway": true}}.forViewer(callers), testViewer(t).tenants); err == nil {
		t.Error("a service without a rule needs the caller attribute")
	}
}

func TestAnInnerHopToAnotherServiceNeedsItsOwnProof(t *testing.T) {
	callers, _ := readCallers("render,claude:workspace.id=w1")
	var body map[string]any
	json.Unmarshal([]byte(`{"trace":{"resourceSpans":[`+svc("grif-pr-7", sp("g1", "", "", ""))+","+svc("render", sp("r1", "g1", "", ""))+","+
		svc("claude", sp("c1", "r1", "", "")+","+sp("c2", "r1", "workspace.id", "w1")+","+sp("c3", "c2", "", ""))+`]}}`), &body)
	h := &ViewerTempo{Tempo{Gate: viewerGate(&url.URL{}), Related: Related{}.forViewer(callers)}, testViewer(t)}
	h.filterTrace(httptest.NewRequest("GET", "/", nil), body)
	if got := strings.Join(namesIn(body), " "); got != "c2 c3 g1 r1" {
		t.Errorf("%s", got)
	}
}

func TestTraceQLRefusesWholeTracesIntrinsics(t *testing.T) {
	for _, q := range []string{`{} | max_over_time(traceDuration) by (name)`, `{traceDuration > 1s} | rate()`, `{} | rate() by (childCount)`} {
		if got, err := enforceTraceQLMetrics(q, "x"); err == nil {
			t.Errorf("%s: want refused, got %s", q, got)
		}
	}
	for _, q := range []string{`{} | avg_over_time(duration) > 1m30s`, `{} | max_over_time(duration) > 500µs`, `{span.traceDuration = 1} | rate()`} {
		if _, err := enforceTraceQLMetrics(q, "x"); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestMetadataKeepsAFamilyOnlyByASeriesOfIt(t *testing.T) {
	all := map[string]any{}
	json.Unmarshal([]byte(`{"queue":[{"type":"gauge"}],"queue_count":[{"type":"gauge"}],"lat":[{"type":"histogram"}],"hits":[{"type":"counter"}],"jobs":[{"type":"gauge"}],"build":[{"type":"info"}]}`), &all)
	keepDescribed(all, []string{"queue_count", "lat_bucket", "hits_total", "jobs_total", "build_info"})
	var got []string
	for name := range all {
		got = append(got, name)
	}
	slices.Sort(got)
	if strings.Join(got, " ") != "build hits lat queue_count" {
		t.Errorf("%v", got)
	}
}
