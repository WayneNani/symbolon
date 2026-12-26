package agentproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	stdsync "sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/WayneNani/symbolon/core/agent"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/agentclient"
)

var testApprover = logs.ID{7}

const proxyPass = "pass-for-tests"

// upstream is a fake API: it records the forwarded request and answers with a fixed response.
type upstream struct {
	mu     stdsync.Mutex
	got    []*http.Request
	header http.Header
	body   string
	err    error
}

func (u *upstream) RoundTrip(r *http.Request) (*http.Response, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.err != nil {
		return nil, u.err
	}
	u.got = append(u.got, r)
	h := http.Header{}
	for k, v := range u.header {
		h[k] = v
	}
	return &http.Response{StatusCode: 201, Header: h, Body: io.NopCloser(strings.NewReader(u.body))}, nil
}

func (u *upstream) last() *http.Request {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.got[len(u.got)-1]
}

// asker is a fake approval: it records the parameters and answers with value or err.
type asker struct {
	mu     stdsync.Mutex
	params []agent.Params
	value  string
	window uint64
	allow  []items.AgentRule
	err    error
	block  chan struct{}
	token  func(key []byte) []byte // the value for a request with an SSH key
	// unstored: the request was never stored (no request returned, created not called)
	unstored bool
	codes    []string // the confirmation codes of the requests made
	// confirmed are the approvers confirm was called with; it answers gone.
	confirmed []logs.ID
	gone      error
}

func (a *asker) confirm(_ context.Context, approver logs.ID) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.confirmed = append(a.confirmed, approver)
	return a.gone
}

func (a *asker) ask(_ context.Context, p agent.Params, _ time.Duration, created func(*agent.Request)) (*agent.Request,
	*agent.Decision, error) {
	if a.block != nil {
		<-a.block
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.params = append(a.params, p)
	if a.unstored {
		return nil, nil, a.err
	}
	r := &agent.Request{Handle: p.Handle, Hosts: p.Hosts, Mode: p.Mode, Window: p.Window, Purpose: p.Purpose,
		Created: uint64(len(a.params)), SSHKey: p.SSHKey} // Created: every request has its own code
	a.codes = append(a.codes, r.ConfirmCode())
	created(r)
	if a.err != nil {
		return r, nil, a.err
	}
	value := []byte(a.value)
	if p.SSHKey != nil {
		value = a.token(p.SSHKey)
	}
	return r, &agent.Decision{Decision: agent.Approve, Value: value, Window: a.window, Allow: a.allow,
		Approver: testApprover}, nil
}

func (a *asker) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.params)
}

type fixture struct {
	p    *Proxy
	up   *upstream
	ask  *asker
	now  time.Time
	logs *bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{up: &upstream{body: "ok"}, ask: &asker{value: "tok-123", window: 60}, now: time.Unix(1000, 0),
		logs: &bytes.Buffer{}}
	p, err := New(Config{Token: proxyPass, Ask: f.ask.ask, Confirm: f.ask.confirm, Upstream: f.up, Purpose: "default purpose",
		Logger: slog.New(slog.NewTextHandler(f.logs, nil)), Now: func() time.Time { return f.now },
		Secrets: []Secret{
			{Handle: "forgejo", Hosts: []string{"api.example.org", "git.example.org:8443"},
				Headers: []string{"Authorization", "Private-Token"}},
			{Handle: "pypi", Hosts: []string{"upload.example.org"}, Headers: []string{"Authorization"}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	f.p = p
	return f
}

func authHeader() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("agent:"+proxyPass))
}

// do sends a proxy request (absolute-form target) and returns the recorder.
func (f *fixture) do(method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("Proxy-Authorization", authHeader())
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.p.ServeHTTP(w, r)
	return w
}

func TestRefusals(t *testing.T) { // PX-2, PX-3, PX-4
	f := newFixture(t)
	ph := Placeholder("forgejo")
	cases := []struct {
		name   string
		method string
		target string
		hdr    map[string]string
		status int
	}{
		{"connect", http.MethodConnect, "http://api.example.org:443", nil, 405},
		{"origin form", "GET", "/path", nil, 400},
		{"https", "GET", "https://api.example.org/", nil, 400},
		{"user info", "GET", "http://u:p@api.example.org/", nil, 400},
		{"internal host", "GET", "http://localhost/", nil, 400},
		{"not configured", "GET", "http://evil.example.org/", nil, 403},
		{"in the path", "GET", "http://api.example.org/" + ph, nil, 400},
		{"in the query", "GET", "http://api.example.org/x?t=" + ph, nil, 400},
		{"encoded in the query", "GET", "http://api.example.org/x?t=symbolon%3A%2F%2Fagent%2Fforgejo", nil, 400},
		{"undecodable query", "GET", "http://api.example.org/x?t=%zz", nil, 201},
		{"wrong header", "GET", "http://api.example.org/", map[string]string{"X-Debug": ph}, 400},
		{"unknown handle", "GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("aws")}, 400},
		{"bad handle", "GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("AWS")}, 400},
		{"host of another secret", "GET", "http://upload.example.org/", map[string]string{"Authorization": ph}, 400},
		{"too many", "GET", "http://api.example.org/", map[string]string{"Authorization": strings.Repeat(ph+" ", 17)}, 400},
	}
	for _, tc := range cases {
		if w := f.do(tc.method, tc.target, tc.hdr); w.Code != tc.status {
			t.Errorf("%s: %d %s", tc.name, w.Code, w.Body)
		}
	}
	if f.ask.count() != 0 {
		t.Fatal("a refused request asked the human")
	}
	// Proxy authentication.
	for name, v := range map[string]string{"none": "", "wrong": "Basic " + base64.StdEncoding.EncodeToString([]byte("agent:x"))} {
		r := httptest.NewRequest("GET", "http://api.example.org/", nil)
		if v != "" {
			r.Header.Set("Proxy-Authorization", v)
		}
		w := httptest.NewRecorder()
		f.p.ServeHTTP(w, r)
		if w.Code != http.StatusProxyAuthRequired || w.Header().Get("Proxy-Authenticate") == "" {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	// The log has no path, query, header values or placeholders.
	if l := f.logs.String(); strings.Contains(l, "symbolon://") || strings.Contains(l, "path") || strings.Contains(l, proxyPass) {
		t.Fatalf("log leaks: %s", l)
	}
}

func TestSocket(t *testing.T) { // PX-20
	f := newFixture(t)
	for _, tc := range []struct {
		line string
		code int
	}{
		{"GET /x HTTP/1.1\r\nHost: other.example.net", 403},
		{"GET /x HTTP/1.1\r\nHost: not a host", 400},
		{"OPTIONS * HTTP/1.1\r\nHost: other.example.net", 400},
		{"CONNECT other.example.net:443 HTTP/1.1\r\nHost: other.example.net:443", 405},
	} {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(tc.line + "\r\n\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		f.p.Socket().ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%q: %d %s", tc.line, w.Code, w.Body)
		}
	}
	if f.ask.count() != 0 {
		t.Error("asked for a refused request")
	}
}

func TestInjectAndRedact(t *testing.T) { // PX-5…PX-9
	f := newFixture(t)
	f.up.header = http.Header{"X-Echo": {"auth tok-123"}, "Content-Length": {"99"}, "Connection": {"close"}}
	f.up.body = "your token is tok-123, really tok-123"
	w := f.do("POST", "http://API.example.org:80/repos?x=1", map[string]string{
		"Authorization": "token " + Placeholder("forgejo"), "X-Symbolon-Purpose": "push the tag",
		"Connection": "X-Hop", "X-Hop": "1", "Accept-Encoding": "gzip", "Proxy-Connection": "keep-alive"})
	if w.Code != 201 {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	if got := w.Body.String(); got != "your token is "+Placeholder("forgejo")+", really "+Placeholder("forgejo") {
		t.Fatalf("body not redacted: %q", got)
	}
	if w.Header().Get("X-Echo") != "auth "+Placeholder("forgejo") || w.Header().Get("Content-Length") != "" ||
		w.Header().Get("Connection") != "" {
		t.Fatalf("headers: %v", w.Header())
	}
	r := f.up.last()
	if r.URL.String() != "https://api.example.org/repos?x=1" || r.Host != "api.example.org" {
		t.Fatalf("upstream url %s host %s", r.URL, r.Host)
	}
	for k, want := range map[string]string{"Authorization": "token tok-123", "Accept-Encoding": "identity",
		"X-Symbolon-Purpose": "", "Proxy-Authorization": "", "X-Hop": "", "Proxy-Connection": ""} {
		if got := r.Header.Get(k); got != want {
			t.Errorf("upstream %s: %q", k, got)
		}
	}
	if len(f.ask.params) != 1 || !reflect.DeepEqual(f.ask.params[0], agent.Params{Handle: "forgejo",
		Hosts: []string{"api.example.org", "git.example.org:8443"}, Mode: agent.ModeProxy, Window: 300, Purpose: "push the tag"}) {
		t.Fatalf("asked %+v", f.ask.params)
	}

	// Within the window: no new approval; Basic credentials and a second allowed header; the default purpose.
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("git:"+Placeholder("forgejo")))
	f.up.body = ""
	f.do("GET", "http://api.example.org/", map[string]string{"Authorization": basic, "Private-Token": Placeholder("forgejo")})
	if f.ask.count() != 1 {
		t.Fatal("asked again within the window")
	}
	r = f.up.last()
	if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("git:tok-123")) ||
		r.Header.Get("Private-Token") != "tok-123" {
		t.Fatalf("basic: %v", r.Header)
	}
	// The approval covers every host of the secret.
	if w := f.do("GET", "http://git.example.org:8443/", map[string]string{"Authorization": "Bearer " + Placeholder("forgejo")}); w.Code != 201 ||
		f.ask.count() != 1 || f.up.last().Host != "git.example.org:8443" {
		t.Fatalf("second host: %d, asked %+v", w.Code, f.ask.params)
	}
	// After the window the value is wiped and asked for again.
	f.now = f.now.Add(61 * time.Second)
	f.do("GET", "http://api.example.org/", map[string]string{"Authorization": "Bearer " + Placeholder("forgejo")})
	if f.ask.count() != 2 || f.ask.params[1].Purpose != "default purpose" {
		t.Fatalf("after the window: %+v", f.ask.params)
	}
	// No placeholder: forwarded without approval and without redaction.
	f.up.body = "tok-123"
	if w := f.do("GET", "http://api.example.org/", nil); w.Body.String() != "tok-123" || f.ask.count() != 2 {
		t.Fatalf("plain: %q", w.Body)
	}
	// Basic credentials without a placeholder, and a malformed Basic value, are left alone.
	f.do("GET", "http://api.example.org/", map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("a:b"))})
	f.do("GET", "http://api.example.org/", map[string]string{"Authorization": "Basic !!"})
	f.do("GET", "http://api.example.org/", map[string]string{"Authorization": "Bearer"})
	if r := f.up.last(); r.Header.Get("Authorization") != "Bearer" {
		t.Fatal("changed a value without placeholder")
	}
}

// An API that echoes the injected header: the re-encoded Basic credentials, the whole header value and their JSON
// escapes are redacted to the agent's own forms (PX-8).
func TestRedactEncodedEchoes(t *testing.T) {
	f := newFixture(t)
	b64 := base64.StdEncoding.EncodeToString
	basic := "Basic " + b64([]byte("git:"+Placeholder("forgejo")))
	sent := "Basic " + b64([]byte("git:tok-123"))
	f.up.header = http.Header{"X-Echo": {sent}}
	f.up.body = `{"authorization":"` + sent + `","credentials":"` + b64([]byte("git:tok-123")) + `"}`
	w := f.do("GET", "http://api.example.org/", map[string]string{"Authorization": basic})
	if want := `{"authorization":"` + basic + `","credentials":"` + b64([]byte("git:"+Placeholder("forgejo"))) + `"}`; w.Body.String() != want {
		t.Fatalf("body %q", w.Body)
	}
	if w.Header().Get("X-Echo") != basic {
		t.Fatalf("header %q", w.Header().Get("X-Echo"))
	}

	// A value with characters JSON escapes: both the escaped and the raw form are redacted.
	f = newFixture(t)
	f.ask.value = `t/k"<1>`
	html := strings.NewReplacer("<", `\u`+"003c", ">", `\u`+"003e").Replace(`t/k\"<1>`) // Go's HTML-safe escape
	f.up.body = `["t\/k\"<1>","` + html + `","t/k\"<1>","t/k"<1>"]`
	w = f.do("GET", "http://api.example.org/", map[string]string{"Private-Token": Placeholder("forgejo")})
	ph := Placeholder("forgejo")
	if want := `["` + strings.ReplaceAll(ph, "/", `\/`) + `","` + ph + `","` + ph + `","` + ph + `"]`; w.Body.String() != want {
		t.Fatalf("json body %q, want %q", w.Body, want)
	}
}

func TestInjectBasicLiteral(t *testing.T) {
	// A placeholder in the clear inside a Basic value (not encoded) is replaced as text.
	if got := inject("Authorization", "Basic "+Placeholder("a"), "a", []byte("v")); got != "Basic v" {
		t.Fatalf("%q", got)
	}
	enc := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+Placeholder("a")))
	if got := inject("Authorization", enc, "b", []byte("v")); got != enc {
		t.Fatalf("other handle changed: %q", got)
	}
}

func TestApprovalOutcomes(t *testing.T) { // PX-5
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"denied":  {agent.ErrDenied, 403},
		"timeout": {agentclient.ErrTimeout, 504},
		"forged":  {agent.ErrMalformed, 502},
		"totp":    {agent.ErrTOTPMode, 403},
	} {
		f := newFixture(t)
		f.ask.err = tc.err
		if w := f.do("GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("forgejo")}); w.Code != tc.status {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	// A TOTP secret through the proxy (AG-25): the answer says why and where to ask instead.
	f := newFixture(t)
	f.ask.err = agent.ErrTOTPMode
	if w := f.do("GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("forgejo")}); !strings.Contains(
		w.Body.String(), "TOTP code, released only in plain mode (symbolon agent request)") {
		t.Errorf("totp: %q", w.Body.String())
	}
	f = newFixture(t)
	f.up.err = errors.New("dial")
	if w := f.do("GET", "http://api.example.org/", nil); w.Code != 502 {
		t.Errorf("upstream: %d", w.Code)
	}
	f.up.err = nil
	f.up.header = http.Header{"Content-Encoding": {"gzip"}}
	if w := f.do("GET", "http://api.example.org/", nil); w.Code != 502 {
		t.Errorf("gzip: %d", w.Code)
	}
	f.up.header = http.Header{"Content-Encoding": {"Identity"}}
	if w := f.do("GET", "http://api.example.org/", nil); w.Code != 201 {
		t.Errorf("identity: %d", w.Code)
	}
}

func TestSharedApproval(t *testing.T) { // PX-5: one approval per handle
	f := newFixture(t)
	f.ask.block = make(chan struct{})
	var wg stdsync.WaitGroup
	codes := make([]int, 3)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = f.do("GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("forgejo")}).Code
		}()
	}
	// A waiter whose request ends gives up without affecting the approval.
	ctx, cancel := context.WithCancel(context.Background())
	for {
		f.p.mu.Lock()
		n := len(f.p.pending)
		f.p.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if _, err := f.p.value(ctx, grantKey{handle: "forgejo"}, nil, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter: %v", err)
	}
	close(f.ask.block)
	wg.Wait()
	if f.ask.count() != 1 {
		t.Fatalf("%d approvals", f.ask.count())
	}
	for _, c := range codes {
		if c != 201 {
			t.Fatalf("codes %v", codes)
		}
	}
}

func TestBusy(t *testing.T) { // PX-10
	f := newFixture(t)
	for range MaxConns {
		f.p.sem <- struct{}{}
	}
	if w := f.do("GET", "http://api.example.org/", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("busy: %d", w.Code)
	}
}

func TestNewConfig(t *testing.T) { // PX-1
	ok := Config{Token: "t", Ask: (&asker{}).ask, Confirm: (&asker{}).confirm, Secrets: []Secret{{Handle: "a", Hosts: []string{"a.org"},
		Headers: []string{"Authorization"}}}}
	if p, err := New(ok); err != nil || p.cfg.Window != DefaultWindow || p.cfg.Timeout != DefaultTimeout ||
		p.cfg.ConfirmEvery != DefaultConfirm ||
		p.cfg.Upstream == nil || p.cfg.Logger == nil || p.cfg.Now == nil {
		t.Fatalf("defaults: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"no token":   func(c *Config) { c.Token = "" },
		"no ask":     func(c *Config) { c.Ask = nil },
		"no confirm": func(c *Config) { c.Confirm = nil },
		"unsorted": func(c *Config) {
			c.Secrets = []Secret{{Handle: "a", Hosts: []string{"b.org", "a.org"}, Headers: []string{"X"}}}
		},
		"reserved":    func(c *Config) { c.Secrets = []Secret{{Handle: "a", Hosts: []string{SSHHost}, Headers: []string{"X"}}} },
		"bad purpose": func(c *Config) { c.Purpose = "a\nb" },
		"no secrets":  func(c *Config) { c.Secrets = nil },
		"bad handle":  func(c *Config) { c.Secrets = []Secret{{Handle: "A", Hosts: []string{"a.org"}, Headers: []string{"X"}}} },
		"no hosts":    func(c *Config) { c.Secrets = []Secret{{Handle: "a", Headers: []string{"X"}}} },
		"bad host":    func(c *Config) { c.Secrets = []Secret{{Handle: "a", Hosts: []string{"a"}, Headers: []string{"X"}}} },
		"no headers":  func(c *Config) { c.Secrets = []Secret{{Handle: "a", Hosts: []string{"a.org"}}} },
		"duplicate":   func(c *Config) { c.Secrets = append(c.Secrets, c.Secrets[0]) },
	} {
		c := ok
		c.Secrets = append([]Secret(nil), ok.Secrets...)
		mod(&c)
		if _, err := New(c); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEncodedAndHost(t *testing.T) {
	if encoded("") || encoded("identity") || !encoded("br") {
		t.Fatal("encoded")
	}
	if hostOf(&http.Request{}) != "" {
		t.Fatal("hostOf without URL")
	}
}

func TestAllowRules(t *testing.T) { // AG-16, PX-13
	f := newFixture(t)
	f.ask.allow = []items.AgentRule{
		{Methods: []string{"GET", "HEAD"}, Path: "/api/v1/repos/*/issues/**"},
		{Methods: []string{"POST"}, Path: "/api/v1/repos/me/x/issues/*/comments"},
	}
	auth := map[string]string{"Authorization": "token " + Placeholder("forgejo")}
	if w := f.do("GET", "http://api.example.org/api/v1/repos/me/issues/3?state=open", auth); w.Code != 201 {
		t.Fatalf("allowed GET: %d %s", w.Code, w.Body)
	}
	if got := f.up.last().URL.String(); got != "https://api.example.org/api/v1/repos/me/issues/3?state=open" {
		t.Fatalf("forwarded %s", got)
	}
	if w := f.do("POST", "http://api.example.org/api/v1/repos/me/x/issues/3/comments", auth); w.Code != 201 {
		t.Fatalf("allowed POST: %d", w.Code)
	}
	sent := len(f.up.got)
	for name, tc := range map[string]struct {
		method, target string
		hdr            map[string]string
	}{
		"method":                     {"DELETE", "http://api.example.org/api/v1/repos/me/issues/3", nil},
		"path":                       {"GET", "http://api.example.org/api/v1/admin/users", nil},
		"dot segments":               {"GET", "http://api.example.org/api/v1/repos/me/issues/%2e%2e/%2e%2e/%2e%2e/admin", nil},
		"encoded slash":              {"GET", "http://api.example.org/api/v1/repos/me%2Fx/issues", nil},
		"empty segment":              {"GET", "http://api.example.org/api/v1/repos//issues", nil},
		"override":                   {"GET", "http://api.example.org/api/v1/repos/me/issues/3", map[string]string{"X-HTTP-Method-Override": "DELETE"}},
		"override other":             {"POST", "http://api.example.org/api/v1/repos/me/x/issues/3/comments", map[string]string{"X-Method-Override": "PUT"}},
		"override as a CGI variable": {"GET", "http://api.example.org/api/v1/repos/me/issues/3", map[string]string{"x_http_method_override": "DELETE"}},
		"override mixed":             {"GET", "http://api.example.org/api/v1/repos/me/issues/3", map[string]string{"X-HTTP_Method": "DELETE"}},
	} {
		hdr := map[string]string{"Authorization": "token " + Placeholder("forgejo")}
		for k, v := range tc.hdr {
			hdr[k] = v
		}
		w := f.do(tc.method, tc.target, hdr)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "rules") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if len(f.up.got) != sent {
		t.Fatal("a request outside the rules was forwarded")
	}
	if f.ask.count() != 1 {
		t.Fatalf("asked %d times: refusals must not ask again within the window", f.ask.count())
	}
	if strings.Contains(f.logs.String(), "/api/") || !strings.Contains(f.logs.String(), "outcome=denied") {
		t.Fatalf("log: %s", f.logs)
	}
	// Without rules an override header is passed on (nothing to bypass).
	g := newFixture(t)
	if w := g.do("GET", "http://api.example.org/x", map[string]string{"Authorization": "token " + Placeholder("forgejo"),
		"X-HTTP-Method-Override": "DELETE"}); w.Code != 201 {
		t.Fatalf("no rules: %d", w.Code)
	}
}

// A denial reaches every request that waited for the same approval; none is forwarded (PX-5).
func TestSharedDenial(t *testing.T) {
	f := newFixture(t)
	f.ask.block = make(chan struct{})
	f.ask.err = agent.ErrDenied
	var wg stdsync.WaitGroup
	codes := make([]int, 3)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = f.do("GET", "http://api.example.org/", map[string]string{"Authorization": Placeholder("forgejo")}).Code
		}()
	}
	for {
		f.p.mu.Lock()
		n := len(f.p.pending)
		f.p.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // let the other requests join the pending approval
	close(f.ask.block)
	wg.Wait()
	for _, c := range codes {
		if c != http.StatusForbidden {
			t.Fatalf("codes %v", codes)
		}
	}
	if len(f.up.got) != 0 {
		t.Fatal("forwarded after a denial")
	}
}

// roundTrip is an upstream made of a function.
type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func answer(header http.Header, body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

// TestRedactAfterWindow (PX-7, PX-8): the window ends while a request is under way, and another request drops the
// held value: the answer to the first one is redacted all the same.
func TestRedactAfterWindow(t *testing.T) {
	f := newFixture(t)
	ph := Placeholder("forgejo")
	auth := map[string]string{"Authorization": "Bearer " + ph}
	nested := false
	f.p.cfg.Upstream = roundTrip(func(r *http.Request) *http.Response {
		sent := r.Header.Get("Authorization")
		if !nested {
			nested = true
			f.now = f.now.Add(61 * time.Second)
			f.do("GET", "http://api.example.org/second", auth)
		}
		tok := strings.TrimPrefix(sent, "Bearer ")
		if tok != "tok-123" {
			t.Errorf("sent %q", tok)
		}
		return answer(http.Header{"X-Echo": {tok}}, `{"token":"`+tok+`"}`)
	})
	w := f.do("GET", "http://api.example.org/first", auth)
	if got := w.Body.String(); got != `{"token":"`+ph+`"}` || w.Header().Get("X-Echo") != ph {
		t.Fatalf("body %q, header %q", got, w.Header().Get("X-Echo"))
	}
	if f.ask.count() != 2 {
		t.Fatalf("%d approvals", f.ask.count())
	}
}

// TestRedactTruncatedHeader (PX-8): an answer that ends inside the longer form of an echo still loses the value.
func TestRedactTruncatedHeader(t *testing.T) {
	f := newFixture(t)
	f.p.cfg.Upstream = roundTrip(func(r *http.Request) *http.Response {
		v, _, _ := strings.Cut(r.Header.Get("Authorization"), ",")
		return answer(http.Header{"X-Echo": {v}}, "you sent "+v)
	})
	ph := Placeholder("forgejo")
	w := f.do("GET", "http://api.example.org/", map[string]string{"Authorization": "Bearer " + ph + ", x"})
	if got := w.Body.String(); got != "you sent Bearer "+ph || w.Header().Get("X-Echo") != "Bearer "+ph {
		t.Fatalf("body %q, header %q", got, w.Header().Get("X-Echo"))
	}
}

// TestNoTrailers (PX-8): trailers of the answer are not passed on (they are not redacted).
func TestNoTrailers(t *testing.T) {
	f := newFixture(t)
	f.p.cfg.Upstream = roundTrip(func(r *http.Request) *http.Response {
		res := answer(http.Header{"Trailer": {"X-Echo"}}, "ok")
		res.Trailer = http.Header{"X-Echo": {r.Header.Get("Private-Token")}}
		return res
	})
	w := f.do("GET", "http://api.example.org/", map[string]string{"Private-Token": Placeholder("forgejo")})
	if res := w.Result(); len(res.Trailer) != 0 || res.Header.Get("Trailer") != "" || res.Header.Get("X-Echo") != "" {
		t.Fatalf("trailers %v, headers %v", res.Trailer, res.Header)
	}
}

// TestValuesPerRequest (PX-7): every request has a value of its own while others drop the held one; run with -race.
// Each waiter of a shared approval gets the value, and nothing of it stays with the approval.
func TestValuesPerRequest(t *testing.T) {
	f := newFixture(t)
	var now atomic.Int64
	now.Store(1000)
	f.p.cfg.Now = func() time.Time { return time.Unix(now.Load(), 0) }
	f.p.cfg.Upstream = roundTrip(func(r *http.Request) *http.Response {
		tok := r.Header.Get("Private-Token")
		if tok != "tok-123" {
			t.Errorf("sent %q", tok)
		}
		return answer(http.Header{}, tok)
	})
	var wg stdsync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				w := f.do("GET", "http://api.example.org/", map[string]string{"Private-Token": Placeholder("forgejo")})
				if w.Body.String() != Placeholder("forgejo") {
					t.Errorf("body %q", w.Body)
				}
				now.Add(20)
			}
		})
	}
	wg.Wait()

	f = newFixture(t)
	f.ask.block = make(chan struct{})
	k := grantKey{handle: "forgejo"}
	got := make([]grant, 3)
	for i := range got {
		wg.Go(func() { got[i], _ = f.p.value(context.Background(), k, []string{"api.example.org"}, "") })
	}
	var c *call
	for waiting := 0; waiting < len(got)-1; runtime.Gosched() {
		f.p.mu.Lock()
		if c = f.p.pending[k]; c != nil {
			waiting = c.waiters
		}
		f.p.mu.Unlock()
	}
	close(f.ask.block)
	wg.Wait()
	f.now = f.now.Add(61 * time.Second)
	f.p.expire()
	for _, g := range got {
		if string(g.value) != "tok-123" {
			t.Fatalf("a caller's value: %q", g.value)
		}
	}
	if bytes.Count(c.g.value, []byte{0}) != len("tok-123") {
		t.Fatalf("the approval keeps %q", c.g.value)
	}
}

// TestValueWipedAtWindowEnd (PX-7): the held value is wiped by a timer, without a further request.
func TestValueWipedAtWindowEnd(t *testing.T) {
	f := newFixture(t)
	f.p.cfg.Now = time.Now
	f.ask.window = 1
	if w := f.do("GET", "http://api.example.org/", map[string]string{"Private-Token": Placeholder("forgejo")}); w.Code != 201 {
		t.Fatal(w.Code)
	}
	f.p.mu.Lock()
	value := f.p.grants[grantKey{handle: "forgejo"}].value
	f.p.mu.Unlock()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		f.p.mu.Lock()
		held, wiped := len(f.p.grants), bytes.Count(value, []byte{0}) == len(value)
		f.p.mu.Unlock()
		if held == 0 && wiped {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d grants held, wiped %v", held, wiped)
		}
	}
}

// TestApprovalConfirmed (PX-21): while a window is open the proxy asks whether the approval still stands. A refusal
// drops and wipes the value at once, a server that does not answer only after MaxUnconfirmed.
func TestApprovalConfirmed(t *testing.T) {
	k := grantKey{handle: "forgejo"}
	held := func(f *fixture) []byte {
		f.p.mu.Lock()
		defer f.p.mu.Unlock()
		return f.p.grants[k].value
	}
	approve := func(t *testing.T) (*fixture, string) {
		t.Helper()
		f := newFixture(t)
		f.ask.window = 12 * 3600
		f.do("GET", "http://api.example.org/", map[string]string{"Private-Token": Placeholder("forgejo")})
		if string(held(f)) != "tok-123" {
			t.Fatal("no approval")
		}
		return f, f.ask.codes[0]
	}
	t.Run("stands", func(t *testing.T) {
		f, code := approve(t)
		f.p.confirm(k, code)
		if held(f) == nil || len(f.ask.confirmed) != 1 || f.ask.confirmed[0] != testApprover {
			t.Fatalf("held %q, confirmed %v", held(f), f.ask.confirmed)
		}
	})
	t.Run("refused", func(t *testing.T) {
		f, code := approve(t)
		value := held(f)
		f.ask.gone = agent.ErrApprover
		f.p.confirm(k, code)
		if held(f) != nil || bytes.Count(value, []byte{0}) != len(value) || !strings.Contains(f.logs.String(), "approval dropped") {
			t.Fatalf("held %q, value %q, log %s", held(f), value, f.logs)
		}
		f.do("GET", "http://api.example.org/", map[string]string{"Private-Token": Placeholder("forgejo")})
		if f.ask.count() != 2 {
			t.Fatal("not asked again")
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		f, code := approve(t)
		f.now = f.now.Add(MaxUnconfirmed)
		f.p.confirm(k, code) // the hour starts anew
		f.ask.gone = machine.ErrUnreachable
		f.now = f.now.Add(MaxUnconfirmed - time.Second)
		f.p.confirm(k, code)
		if held(f) == nil {
			t.Fatal("dropped before MaxUnconfirmed")
		}
		f.now = f.now.Add(time.Second)
		f.p.confirm(k, code)
		if held(f) != nil {
			t.Fatal("kept after MaxUnconfirmed")
		}
	})
	for name, gone := range map[string]error{"refused late": agent.ErrApprover, "unreachable for long": machine.ErrUnreachable} {
		t.Run(name, func(t *testing.T) {
			f, code := approve(t)
			f.ask.gone = gone
			f.now = f.now.Add(2 * MaxUnconfirmed)
			f.p.confirm(k, code)
			if held(f) != nil {
				t.Fatal("kept")
			}
		})
	}
	t.Run("window over", func(t *testing.T) {
		f, code := approve(t)
		f.p.confirm(k, "another approval")
		f.now = f.now.Add(12 * time.Hour)
		f.p.confirm(k, code)
		if held(f) != nil || len(f.ask.confirmed) != 0 {
			t.Fatalf("held %q, confirmed %v", held(f), f.ask.confirmed)
		}
	})
}

// TestWindowClocks (AG-13): a window is over when either clock says so; the monotonic clock stands still while the host
// is suspended, the wall clock can be set back.
func TestWindowClocks(t *testing.T) {
	monotonic := func(t *time.Time, d time.Duration) { // moves only the monotonic clock (ext)
		(*struct {
			wall uint64
			ext  int64
			loc  *time.Location
		})(unsafe.Pointer(t)).ext += int64(d)
	}
	now := time.Now()
	resumed, setBack := now.Add(time.Hour), now // an hour on one clock, nothing on the other
	monotonic(&resumed, -time.Hour)
	monotonic(&setBack, time.Hour)
	if resumed.Sub(now) != 0 || resumed.Unix() != now.Unix()+3600 || setBack.Sub(now) != time.Hour || setBack.Unix() != now.Unix() {
		t.Fatal("fixture: time.Time has another layout")
	}
	g := grant{until: now.Add(time.Minute)}
	if !g.open(now) || g.open(now.Add(time.Minute)) || g.open(resumed) || g.open(setBack) {
		t.Fatalf("now %v, at the end %v, after a suspend %v, clock set back %v", g.open(now), g.open(now.Add(time.Minute)),
			g.open(resumed), g.open(setBack))
	}
}
