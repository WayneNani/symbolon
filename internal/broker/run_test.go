package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// selfSigned writes a self-signed certificate for 127.0.0.1 and its key into dir and returns the paths and the PEM.
func selfSigned(t testing.TB, dir string) (cert, key string, certPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "broker"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	ok(t, err)
	kd, err := x509.MarshalECPrivateKey(k)
	ok(t, err)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cert, key = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	ok(t, os.WriteFile(cert, certPEM, 0o600))
	ok(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600))
	return cert, key, certPEM
}

func writeConfig(t testing.TB, dir string, c map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(c)
	p := filepath.Join(dir, "broker.json")
	ok(t, os.WriteFile(p, b, 0o600))
	return p
}

func TestParseConfig(t *testing.T) {
	s, err := ParseConfig([]byte(`{"tls_cert":"c","tls_key":"k","home":"/h","audit_log":"/a",
		"policy":"symbolon://broker/policy"}`))
	ok(t, err)
	if s.Listen != DefaultListen || s.HealthListen != DefaultHealth || s.refresh != DefaultPolicyRefresh ||
		s.maxAge != DefaultPolicyMaxAge || s.fresh != DefaultFresh {
		t.Fatalf("%+v", s)
	}
	base := func() map[string]any {
		return map[string]any{"tls_cert": "c", "tls_key": "k", "home": "/h", "audit_log": "/a",
			"policy": "symbolon://broker/policy"}
	}
	s, err = ParseConfig(mustJSON(func() map[string]any {
		m := base()
		m["plaintext"], m["listen"] = true, "127.0.0.1:0"
		m["policy_refresh"], m["policy_max_age"], m["fresh"] = "10s", "10s", "0s"
		return m
	}()))
	ok(t, err)
	if !s.Plaintext || s.refresh != 10*time.Second || s.fresh != 0 {
		t.Fatalf("%+v", s)
	}
	for name, mod := range map[string]func(map[string]any){
		"unknown member":      func(m map[string]any) { m["x"] = 1 },
		"health not loopback": func(m map[string]any) { m["health_listen"] = "0.0.0.0:8081" },
		"plaintext remote":    func(m map[string]any) { m["plaintext"] = true },
		"no tls":              func(m map[string]any) { delete(m, "tls_cert") },
		"no home":             func(m map[string]any) { delete(m, "home") },
		"no audit":            func(m map[string]any) { delete(m, "audit_log") },
		"policy":              func(m map[string]any) { m["policy"] = "policy" },
		"refresh short":       func(m map[string]any) { m["policy_refresh"] = "9s" },
		"refresh long":        func(m map[string]any) { m["policy_refresh"] = "2h" },
		"refresh text":        func(m map[string]any) { m["policy_refresh"] = "x" },
		"max age below":       func(m map[string]any) { m["policy_max_age"] = "30s" },
		"max age above":       func(m map[string]any) { m["policy_max_age"] = "721h" },
		"fresh":               func(m map[string]any) { m["fresh"] = "6m" },
	} {
		m := base()
		mod(m)
		if _, err := ParseConfig(mustJSON(m)); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestMainCommands(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	env := Env{Stdout: &out, Stderr: &errOut, Now: time.Now}
	ctx := context.Background()
	pol := filepath.Join(dir, "policy.json")
	ok(t, os.WriteFile(pol, []byte(agentPolicy(svcURL, nil)), 0o600))
	if Main(ctx, []string{"check-policy", pol}, env) != 0 || !strings.Contains(out.String(), "3 roles") ||
		!strings.Contains(out.String(), "3 agent roles") {
		t.Fatal(out.String(), errOut.String())
	}
	bad := filepath.Join(dir, "bad.json")
	ok(t, os.WriteFile(bad, []byte(`{"v":2}`), 0o600))
	if Main(ctx, []string{"check-policy", bad}, env) != 1 {
		t.Fatal("bad policy")
	}
	var log bytes.Buffer
	a := NewAudit(time.Now, nil, &log)
	ok(t, a.Write(&Record{}))
	ok(t, a.Write(&Record{}))
	al := filepath.Join(dir, "audit.log")
	ok(t, os.WriteFile(al, log.Bytes(), 0o600))
	out.Reset()
	if Main(ctx, []string{"audit-verify", al}, env) != 0 || !strings.Contains(out.String(), "2 records") {
		t.Fatal(out.String())
	}
	ok(t, os.WriteFile(al, append(log.Bytes(), []byte(`{"prev":"00"}`+"\n")...), 0o600))
	if Main(ctx, []string{"audit-verify", al}, env) != 1 {
		t.Fatal("broken chain")
	}
	empty := filepath.Join(dir, "empty")
	ok(t, os.WriteFile(empty, nil, 0o600))
	for _, args := range [][]string{{"x"}, {"check-policy"}, {"-config"}, {"healthcheck"}, {"healthcheck", "x"},
		{"healthcheck", "live", "-port", "1"}} {
		if Main(ctx, args, env) != 2 {
			t.Errorf("%v", args)
		}
	}
	for _, args := range [][]string{{"check-policy", filepath.Join(dir, "missing")}, {"check-policy", empty},
		{"-config", filepath.Join(dir, "missing")}, {"healthcheck", "live", "-addr", "127.0.0.1:1"},
		{"healthcheck", "live", "-addr", "bad addr"}} {
		if Main(ctx, args, env) != 1 {
			t.Errorf("%v", args)
		}
	}
	// The default configuration path does not exist in tests.
	if Main(ctx, nil, env) != 1 {
		t.Fatal("default config")
	}
	big := filepath.Join(dir, "big")
	ok(t, os.WriteFile(big, make([]byte, 2*MaxPolicy+1), 0o600))
	if Main(ctx, []string{"check-policy", big}, env) != 1 {
		t.Fatal("big file")
	}
}

// harnessEnv is the environment of a Serve test: the world's server as the machine transport, the given fetcher,
// manual ticks and the bound addresses.
type harnessEnv struct {
	env    Env
	ticks  chan time.Time
	reaps  chan time.Time
	addrs  chan [2]string
	logs   *lockedBuffer
	cancel context.CancelFunc
	done   chan error
}

type lockedBuffer struct {
	mu gosync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func startServe(t *testing.T, w *world, config string, db DynamicDB) *harnessEnv {
	t.Helper()
	h := &harnessEnv{ticks: make(chan time.Time), reaps: make(chan time.Time), addrs: make(chan [2]string, 1),
		logs: &lockedBuffer{}, done: make(chan error, 1)}
	h.env = Env{Stdout: h.logs, Stderr: h.logs, Now: w.now, DB: db,
		Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (sync.Transport, error) {
			return w.srv.Session(w.m.Identity().ID()), nil
		},
		Tick: func(d time.Duration) <-chan time.Time {
			if d == ReapInterval {
				return h.reaps
			}
			return h.ticks
		},
		Started: func(api, health string) { h.addrs <- [2]string{api, health} }}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() { h.done <- Serve(ctx, config, h.env) }()
	return h
}

// TestServeEndToEnd: the service with TLS, a fake OIDC issuer (pinned GitHub keys, Forgejo keys fetched over TLS
// with the issuer's CA from the vault), the job's token request and exchange, health, policy refresh, the reaper,
// audit and shutdown.
func TestServeEndToEnd(t *testing.T) {
	testKeys()
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	w := newWorldAt(t, home)
	// The Forgejo fake serves its key set over TLS.
	fj := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/keys" {
			http.NotFound(rw, r)
			return
		}
		_, _ = rw.Write(jwks2())
	}))
	defer fj.Close()
	fjCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fj.Certificate().Raw})
	fjIss := fj.URL + "/api/actions"
	w.seed(policyJSON(func(m map[string]any) {
		i := issuerOf(m, 1)
		i["issuer"], i["jwks_url"], i["ca"] = fjIss, fj.URL+"/.well-known/keys", "symbolon://broker/forgejo-ca"
	}))
	w.put(apiKey("forgejo-ca", string(fjCA)))
	cert, key, certPEM := selfSigned(t, dir)
	audit := filepath.Join(dir, "audit.log")
	cfg := writeConfig(t, dir, map[string]any{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
		"tls_cert": cert, "tls_key": key, "home": home, "audit_log": audit, "policy": "symbolon://broker/policy",
		"fresh": "0s"})
	db := &fakeDB{reaped: []string{RolePrefix + "00112233aabbccdd"}}
	w.clock.Store(time.Now().Unix() - 600) // the restart fence lies before the tokens of the jobs
	h := startServe(t, w, cfg, db)
	addrs := <-h.addrs
	w.clock.Add(600)
	if n := strings.Count(h.logs.String(), "postgres user dropped"); n != 1 { // the reaper ran once before serving
		t.Fatalf("%d reaper runs before serving", n)
	}
	base := "https://" + addrs[0]

	// The health listener.
	for path, code := range map[string]int{"/healthz": 200, "/readyz": 200} {
		res, err := http.Get("http://" + addrs[1] + path)
		ok(t, err)
		_ = res.Body.Close()
		if res.StatusCode != code {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
	}
	var out, errOut bytes.Buffer
	if Main(context.Background(), []string{"healthcheck", "ready", "-addr", addrs[1]},
		Env{Stdout: &out, Stderr: &errOut}) != 0 {
		t.Fatal(errOut.String())
	}

	// A Forgejo job: its token comes from the platform's request endpoint; the key set is fetched over TLS.
	now := time.Now().Unix()
	c := claims()
	c["iss"], c["iat"], c["nbf"], c["exp"] = fjIss, now, now, now+300
	fjTok := sign(map[string]any{"alg": "RS256", "kid": "f1"}, c, "RS256-2")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsRoots(roots)}}
	exchange := func(tok, body string) (int, []byte) {
		req, _ := http.NewRequest(http.MethodPost, base+ExchangePath, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := cl.Do(req)
		ok(t, err)
		defer func() { _ = res.Body.Close() }()
		var b bytes.Buffer
		_, _ = b.ReadFrom(res.Body)
		return res.StatusCode, b.Bytes()
	}
	code, body := exchange(fjTok, `{"role":"forgejo-build"}`)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	r, err := DecodeResponse(body, nil)
	ok(t, err)
	if r.Secrets[0].Value != "k-123" {
		t.Fatal(r)
	}
	// A GitHub job with a certificate and a Postgres user.
	key2 := jobKey(t)
	c = claims()
	c["iat"], c["nbf"], c["exp"] = now, now, now+300
	code, body = exchange(sign(map[string]any{"alg": "ES256", "kid": "e1"}, c, "ES256"),
		`{"role":"deploy","ssh_public_key":"`+key2.AuthorizedKey("")+`"}`)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if _, err := DecodeResponse(body, key2.PublicBlob()); err != nil {
		t.Fatal(err)
	}
	// The policy refresh picks up a narrowed policy; the reaper runs on its tick.
	w.put(apiKey("policy", policyJSON(func(m map[string]any) {
		i := issuerOf(m, 1)
		i["issuer"], i["jwks_url"], i["ca"] = fjIss, fj.URL+"/.well-known/keys", "symbolon://broker/forgejo-ca"
		m["roles"] = []any{role(m, 0)}
	})))
	for i := 0; i < 2; i++ { // the second tick waits until the task of the first one finished
		h.ticks <- time.Now()
		h.reaps <- time.Now()
	}
	c = claims()
	c["iss"], c["iat"], c["nbf"], c["exp"], c["jti"] = fjIss, now, now, now+300, "2"
	if code, _ := exchange(sign(map[string]any{"alg": "RS256", "kid": "f1"}, c, "RS256-2"),
		`{"role":"forgejo-build"}`); code != 403 {
		t.Fatalf("narrowed policy: %d", code)
	}
	h.cancel()
	ok(t, <-h.done)
	logText := h.logs.String()
	if n := strings.Count(logText, "postgres user dropped"); n < 2 { // at start and at least on the first tick
		t.Errorf("%d reaper runs logged", n)
	}
	for _, s := range []string{"symbolon-broker listening", "postgres user dropped", "symbolon-broker stopping"} {
		if !strings.Contains(logText, s) {
			t.Errorf("log lacks %q:\n%s", s, logText)
		}
	}
	noSecret(t, logText)
	b, err := os.ReadFile(audit)
	ok(t, err)
	if n, err := VerifyChain(b); err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	noSecret(t, string(b))

	// A second start continues the audit chain.
	h = startServe(t, w, cfg, db)
	<-h.addrs
	h.cancel()
	ok(t, <-h.done)
}

// TestServeFailures: configuration, machine, audit log and listener problems stop the service before it serves.
func TestServeFailures(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	w := newWorldAt(t, home)
	w.seed(policyJSON(nil))
	cert, key, _ := selfSigned(t, dir)
	base := func() map[string]any {
		return map[string]any{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0", "tls_cert": cert,
			"tls_key": key, "home": home, "audit_log": filepath.Join(dir, "audit.log"),
			"policy": "symbolon://broker/policy"}
	}
	run := func(m map[string]any, env func(*Env)) error {
		h := &harnessEnv{}
		h.env = Env{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Now: w.now,
			Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (sync.Transport, error) {
				return w.srv.Session(w.m.Identity().ID()), nil
			}}
		if env != nil {
			env(&h.env)
		}
		ctx, cancel := context.WithCancel(context.Background())
		h.env.Started = func(string, string) { cancel() }
		defer cancel()
		return Serve(ctx, writeConfig(t, dir, m), h.env)
	}
	ok(t, run(base(), nil))
	pem := filepath.Join(dir, "bad.pem")
	ok(t, os.WriteFile(pem, []byte("x"), 0o600))
	badHome := filepath.Join(dir, "badhome")
	ok(t, os.MkdirAll(filepath.Join(badHome, dirMachine), 0o700))
	ok(t, os.WriteFile(filepath.Join(badHome, filePlatform), []byte("short"), 0o600))
	emptyHome := filepath.Join(dir, "emptyhome")
	ok(t, os.MkdirAll(emptyHome, 0o700))
	ok(t, os.WriteFile(filepath.Join(emptyHome, filePlatform), platform, 0o600))
	for name, c := range map[string]struct {
		mod func(map[string]any)
		env func(*Env)
	}{
		"bad config":       {func(m map[string]any) { m["x"] = 1 }, nil},
		"server CA":        {func(m map[string]any) { m["server_ca"] = pem }, nil},
		"server CA gone":   {func(m map[string]any) { m["server_ca"] = filepath.Join(dir, "nope") }, nil},
		"no platform":      {func(m map[string]any) { m["home"] = filepath.Join(dir, "nope") }, nil},
		"short platform":   {func(m map[string]any) { m["home"] = badHome }, nil},
		"no machine":       {func(m map[string]any) { m["home"] = emptyHome }, nil},
		"audit dir":        {func(m map[string]any) { m["audit_log"] = dir }, nil},
		"audit unwritable": {func(m map[string]any) { m["audit_log"] = filepath.Join(dir, "nope", "a.log") }, nil},
		"bad cert":         {func(m map[string]any) { m["tls_cert"] = pem }, nil},
		"missing key":      {func(m map[string]any) { m["tls_key"] = filepath.Join(dir, "nope") }, nil},
		"missing cert and key": {func(m map[string]any) {
			m["tls_cert"], m["tls_key"] = filepath.Join(dir, "nope1"), filepath.Join(dir, "nope2")
		}, nil},
		"listen": {nil, func(e *Env) {
			e.Listen = func(string, string) (net.Listener, error) { return nil, errors.New("busy") }
		}},
		"health listen": {nil, func(e *Env) {
			n := 0
			e.Listen = func(network, addr string) (net.Listener, error) {
				n++
				if n == 2 {
					return nil, errors.New("busy")
				}
				return net.Listen(network, addr)
			}
		}},
	} {
		m := base()
		if c.mod != nil {
			c.mod(m)
		}
		err := run(m, c.env)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if want := serveFailures[name]; !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	// Plaintext on loopback (tests and a local reverse proxy).
	m := base()
	m["plaintext"] = true
	delete(m, "tls_cert")
	ok(t, run(m, nil))
}

// serveFailures are fragments of the errors of TestServeFailures.
var serveFailures = map[string]string{
	"bad config": "not strict JSON", "server CA": "holds no PEM", "server CA gone": "server_ca: open",
	"no platform": "platform secret: open", "short platform": "platform-secret is not 32 bytes",
	"no machine": "the machine does not open", "audit dir": "audit log", "audit unwritable": "audit log",
	"bad cert": "TLS", "missing key": "TLS", "missing cert and key": "TLS", "listen": "busy", "health listen": "busy",
}

func TestHTTPFetch(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keys":
			_, _ = rw.Write(jwks2())
		case "/big":
			_, _ = rw.Write(make([]byte, MaxKeySet+1))
		case "/short":
			rw.Header().Set("Content-Length", "100")
			_, _ = rw.Write([]byte("abc"))
		case "/redirect":
			http.Redirect(rw, r, "/keys", http.StatusFound)
		default:
			http.NotFound(rw, r)
		}
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the "system roots" case fails the handshake
	srv.StartTLS()
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	ctx := context.Background()
	b, err := HTTPFetch(ctx, &Issuer{JWKSURL: srv.URL + "/keys", CAPEM: ca})
	ok(t, err)
	if !bytes.Equal(b, jwks2()) {
		t.Fatal("body")
	}
	for name, iss := range map[string]*Issuer{
		"system roots": {JWKSURL: srv.URL + "/keys"},
		"bad CA":       {JWKSURL: srv.URL + "/keys", CAPEM: []byte("x")},
		"too large":    {JWKSURL: srv.URL + "/big", CAPEM: ca},
		"redirect":     {JWKSURL: srv.URL + "/redirect", CAPEM: ca},
		"not found":    {JWKSURL: srv.URL + "/x", CAPEM: ca},
		"bad URL":      {JWKSURL: "https://%zz", CAPEM: ca},
		"closed port":  {JWKSURL: "https://127.0.0.1:1/keys", CAPEM: ca},
		"short body":   {JWKSURL: srv.URL + "/short", CAPEM: ca},
	} {
		if _, err := HTTPFetch(ctx, iss); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestCertFilesReload(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := selfSigned(t, dir)
	f := &certFiles{cert: cert, key: key}
	c1, err := f.get(nil)
	ok(t, err)
	c2, err := f.get(nil)
	ok(t, err)
	if c1 != c2 {
		t.Fatal("reloaded without change")
	}
	ok(t, os.WriteFile(cert, []byte("garbage, longer than before"+strings.Repeat("x", 1000)), 0o600))
	if _, err := f.get(nil); err == nil {
		t.Fatal("garbage")
	}
	selfSigned(t, dir)
	c3, err := f.get(nil)
	ok(t, err)
	if c3 == c1 {
		t.Fatal("not reloaded")
	}
	q := quietWriter{logger: newLogger(&bytes.Buffer{})}
	if n, _ := q.Write([]byte("abc")); n != 3 {
		t.Fatal(n)
	}
}

func tlsRoots(p *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS13}
}

func newLogger(w *bytes.Buffer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }
