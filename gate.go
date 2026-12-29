package main

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// maxBody bounds what is read back from a backend to filter it (a trace by id, a search), and a request's form.
const maxBody = 64 << 20

// Gate is what the three sides share: the upstream, who the caller is, and passing a rewritten request on.
type Gate struct {
	Upstream *url.URL
	Client   *http.Client
	Tenants  Tenants
	Log      *slog.Logger
}

// tenant answers the caller's tenant, or writes the refusal and answers "".
func (g *Gate) tenant(w http.ResponseWriter, r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	tenant, err := g.Tenants.Tenant(r.Context(), host)
	if err != nil {
		if errors.Is(err, ErrUnknownCaller) {
			g.Log.Warn("refused: unknown caller", "remote", host, "path", r.URL.Path, "error", err)
			http.Error(w, "forbidden", http.StatusForbidden)
		} else {
			g.Log.Error("who is calling", "remote", host, "error", err)
			http.Error(w, "could not tell who is calling", http.StatusServiceUnavailable)
		}
		return ""
	}
	return tenant
}

// form reads GET and POST (form-encoded) parameters alike.
func form(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return nil, false
	}
	return r.Form, true
}

// only keeps the named parameters.
func only(values url.Values, names ...string) url.Values {
	kept := url.Values{}
	for _, n := range names {
		if v, ok := values[n]; ok {
			kept[n] = v
		}
	}
	return kept
}

func (g *Gate) refuse(w http.ResponseWriter, r *http.Request, tenant, why string) {
	g.Log.Warn("refused", "tenant", tenant, "path", r.URL.Path, "reason", why)
	http.Error(w, why, http.StatusBadRequest)
}

const lokiEncoding = "X-Loki-Response-Encoding-Flags"

// fetch GETs the upstream path with the parameters.
func (g *Gate) fetch(r *http.Request, path string, query url.Values) (*http.Response, error) {
	return g.send(r, http.MethodGet, path, query)
}

// send is fetch by GET or POST. A POST has the parameters, the tenant's narrowing with them, in its form alone: only
// for an endpoint known to read one (Loki's queries). Tempo answers a POST as if it had none, for every service.
func (g *Gate) send(r *http.Request, method, path string, query url.Values) (*http.Response, error) {
	u := *g.Upstream
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(query.Encode())
	} else {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(r.Context(), method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Accept", "application/json")
	// How Loki lays its answer out (Grafana asks for labels and structured metadata apart), not what is in it.
	if r.Header.Get(lokiEncoding) == "categorize-labels" {
		req.Header.Set(lokiEncoding, "categorize-labels")
	}
	return g.Client.Do(req)
}

// pass sends the upstream's answer on as it is.
func (g *Gate) pass(w http.ResponseWriter, r *http.Request, tenant, path string, query url.Values) {
	g.passAs(w, r, tenant, http.MethodGet, path, query)
}

// passAs is pass by GET or POST (send).
func (g *Gate) passAs(w http.ResponseWriter, r *http.Request, tenant, method, path string, query url.Values) {
	resp, err := g.send(r, method, path, query)
	if err != nil {
		g.Log.Error("upstream", "tenant", tenant, "path", path, "error", err)
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	g.Log.Info("passed", "tenant", tenant, "path", path, "status", resp.StatusCode)
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// scanBraces finds, in s (which starts with '{'), the index of the '}' closing it. Inside it and up to it, braces
// appear only in string literals ("..." with backslash escapes, `...` raw); ok is false otherwise, or when a string or
// the brace is left open. A '#' outside strings (a LogQL comment) is refused too, and what skipText refuses.
func scanBraces(s string) (end int, ok bool) {
	if !strings.HasPrefix(s, "{") {
		return 0, false
	}
	for i := 1; i < len(s); i++ {
		end, ok := skipText(s, i)
		if !ok {
			return 0, false
		}
		i = end
		switch s[i] {
		case '{', '#':
			return 0, false
		case '}':
			return i, true
		}
	}
	return 0, false
}

// outsideStrings is s without its string literals' contents, or ok false when one is left open (or skipText refuses).
func outsideStrings(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		end, ok := skipText(s, i)
		if !ok {
			return "", false
		}
		b.WriteByte(s[i])
		if end > i {
			b.WriteByte(s[end])
		}
		i = end
	}
	return b.String(), true
}

// skipText: where a string literal starts at s[i], the index of its closing quote; else i. Not ok for whatever the
// backends could read otherwise than as this gate does, which could hide a brace from it:
//   - a string left open, or a line break in a double-quoted one (their scanners end it there);
//   - a // or /* outside strings: Loki and Tempo skip comments, quotes in them included;
//   - a quote in the middle of a name: a TraceQL attribute's may hold a backtick, which starts no string there. A
//     double quote after a '.' quotes the attribute's name (span."a b"), without escapes here.
func skipText(s string, i int) (end int, ok bool) {
	switch s[i] {
	case '/':
		return i, i+1 >= len(s) || s[i+1] != '/' && s[i+1] != '*'
	case '"', '`':
	default:
		return i, true
	}
	name := i > 0 && s[i-1] == '.'
	if i > 0 && !strings.ContainsRune(" \t\r\n{}()=~!<>&|^,", rune(s[i-1])) && !(name && s[i] == '"') {
		return 0, false
	}
	if s[i] == '`' {
		n := strings.IndexByte(s[i+1:], '`')
		return i + 1 + n, n >= 0
	}
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\r', '\n':
			return 0, false
		case '\\':
			if name || j+1 < len(s) && (s[j+1] == '\r' || s[j+1] == '\n') {
				return 0, false
			}
			j++
		case '"':
			return j, true
		}
	}
	return 0, false
}

// quote is a double-quoted literal LogQL, PromQL and TraceQL all read back as value.
func quote(value string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return `"` + r.Replace(value) + `"`
}
