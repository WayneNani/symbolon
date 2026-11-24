package eso

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// writeCert writes a self-signed certificate for 127.0.0.1 and its key and returns the certificate (PEM).
func writeCert(t *testing.T, certPath, keyPath string, serial int64) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "symbolon-eso"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	ok(t, err)
	kb, err := x509.MarshalECPrivateKey(k)
	ok(t, err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ok(t, os.WriteFile(certPath, cert, 0o600))
	ok(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600))
	return cert
}

// setup is a complete service environment: a machine with one secret, its seed, a configuration and TLS files.
type setup struct {
	w      *world
	dir    string // the machine directory the seed is taken from
	vars   map[string]string
	cert   []byte
	logs   *bytes.Buffer
	stdout *bytes.Buffer
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "machine")
	w := newWorld(t, dir)
	w.write(logs.NewID(), apiKey("API", "live-value"))
	return setupFor(t, w, dir)
}

// setupFor builds fresh seed, configuration, TLS and state files for the machine of w in dir.
func setupFor(t *testing.T, w *world, dir string) *setup {
	t.Helper()
	root := t.TempDir()
	writeSeed(t, dir, filepath.Join(root, "seed"))
	cfg := filepath.Join(root, "config.json")
	ok(t, os.WriteFile(cfg, []byte(configJSON(clientJSON("eso", tokenA, false, "symbolon://prod/*"))), 0o600))
	s := &setup{w: w, dir: dir, logs: &bytes.Buffer{}, stdout: &bytes.Buffer{}, vars: map[string]string{
		"SYMBOLON_ESO_LISTEN": "127.0.0.1:0", "SYMBOLON_ESO_HEALTH_LISTEN": "127.0.0.1:0",
		"SYMBOLON_ESO_TLS_CERT": filepath.Join(root, "tls.crt"), "SYMBOLON_ESO_TLS_KEY": filepath.Join(root, "tls.key"),
		"SYMBOLON_ESO_CONFIG": cfg, "SYMBOLON_ESO_SEED": filepath.Join(root, "seed"),
		"SYMBOLON_ESO_STATE": filepath.Join(root, "state"), "SYMBOLON_ESO_FRESH": "0s"}}
	s.cert = writeCert(t, s.vars["SYMBOLON_ESO_TLS_CERT"], s.vars["SYMBOLON_ESO_TLS_KEY"], 1)
	return s
}

func (s *setup) env() Env {
	return Env{Getenv: func(k string) string { return s.vars[k] }, Stdin: strings.NewReader(""), Stdout: s.stdout,
		Stderr: s.logs, Now: s.w.time,
		Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (sync.Transport, error) {
			return s.w.session(), nil
		}}
}

// start runs the service until the returned stop function is called; it returns the two addresses.
func (s *setup) start(t *testing.T, env Env) (api, health string, stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	addrs := make(chan [2]string, 1)
	env.Started = func(a, h string) { addrs <- [2]string{a, h} }
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, env) }()
	select {
	case a := <-addrs:
		return a[0], a[1], func() error { cancel(); return <-done }
	case err := <-done:
		cancel()
		t.Fatalf("serve: %v", err)
	}
	return "", "", nil
}

func httpsClient(cert []byte) *http.Client {
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(cert)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true}}
}

func fetch(t *testing.T, c *http.Client, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	ok(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := c.Do(req)
	ok(t, err)
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	ok(t, err)
	return res.StatusCode, string(b)
}

// TestServe: the service end to end over TLS 1.3 with a seeded machine; health probes on loopback; a renewed
// certificate is picked up without a restart; shutdown ends readiness.
func TestServe(t *testing.T) {
	s := newSetup(t)
	env := s.env()
	api, health, stop := s.start(t, env)
	c := httpsClient(s.cert)
	status, body := fetch(t, c, "https://"+api+get("symbolon://prod/API"), tokenA)
	if status != 200 || body != value("live-value") {
		t.Fatalf("%d %s", status, body)
	}
	// TLS 1.2 is refused (KE-6).
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.Transport.(*http.Transport).TLSClientConfig.RootCAs,
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}}}
	if _, err := old.Get("https://" + api + Path); err == nil {
		t.Fatal("TLS 1.2 accepted")
	}
	s.vars["SYMBOLON_ESO_HEALTH_LISTEN"] = health
	for _, probe := range []string{"live", "ready"} {
		if code := Main(context.Background(), []string{"healthcheck", probe}, s.env()); code != 0 {
			t.Fatalf("healthcheck %s: %d (%s)", probe, code, s.logs.String())
		}
	}
	// A renewed certificate (cert-manager) is served to new connections.
	renewed := writeCert(t, s.vars["SYMBOLON_ESO_TLS_CERT"], s.vars["SYMBOLON_ESO_TLS_KEY"], 2)
	later := time.Now().Add(time.Minute) // a modification time that differs from the first files on any file system
	ok(t, os.Chtimes(s.vars["SYMBOLON_ESO_TLS_CERT"], later, later))
	if status, _ := fetch(t, httpsClient(renewed), "https://"+api+get("symbolon://prod/API"), tokenA); status != 200 {
		t.Fatal("renewed certificate not served")
	}
	// Removed certificate files fail the handshake instead of serving something else.
	ok(t, os.Remove(s.vars["SYMBOLON_ESO_TLS_CERT"]))
	if _, err := httpsClient(renewed).Get("https://" + api + Path); err == nil {
		t.Fatal("handshake without certificate files")
	}
	ok(t, stop())
	if code := Main(context.Background(), []string{"healthcheck", "live"}, s.env()); code != 1 {
		t.Fatalf("healthcheck after stop: %d", code)
	}
	out := s.logs.String()
	for _, secret := range []string{"live-value", tokenA, TokenHash(tokenA)} {
		if strings.Contains(out, secret) {
			t.Fatalf("log contains %q", secret)
		}
	}
	if !strings.Contains(out, `"vaults":"prod"`) || !strings.Contains(out, `"clients":"eso(1 rules)"`) ||
		!strings.Contains(out, "symbolon-eso stopping") {
		t.Fatalf("log %s", out)
	}
}

// TestMainServes: Main runs the service with the default reuse window and returns 0 when its context ends.
func TestMainServes(t *testing.T) {
	s := newSetup(t)
	delete(s.vars, "SYMBOLON_ESO_FRESH")
	ctx, cancel := context.WithCancel(context.Background())
	env := s.env()
	env.Started = func(string, string) { cancel() }
	if code := Main(ctx, nil, env); code != 0 {
		t.Fatalf("exit %d: %s", code, s.logs.String())
	}
	if !strings.Contains(s.logs.String(), `"fresh":"15s"`) {
		t.Fatalf("log %s", s.logs.String())
	}
}

// TestServeRestart: a restart with the same seed keeps the advanced state (no reseed); the cache serves while the
// server is unreachable.
func TestServeRestart(t *testing.T) {
	s := newSetup(t)
	env := s.env()
	api, _, stop := s.start(t, env)
	if status, _ := fetch(t, httpsClient(s.cert), "https://"+api+get("symbolon://prod/API"), tokenA); status != 200 {
		t.Fatal(status)
	}
	ok(t, stop())
	env.Dial = func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (sync.Transport, error) {
		return nil, machine.ErrUnreachable
	}
	api, _, stop = s.start(t, env)
	status, body := fetch(t, httpsClient(s.cert), "https://"+api+get("symbolon://prod/API"), tokenA)
	ok(t, stop())
	if status != 200 || body != value("live-value") {
		t.Fatalf("offline after restart: %d %s", status, body)
	}
	if !strings.Contains(s.logs.String(), `"reseeded":false`) || !strings.Contains(s.logs.String(), `"cached":true`) {
		t.Fatalf("log %s", s.logs.String())
	}
}

// TestServePlaintext: plain HTTP only on loopback (tests), with the server's CA file loaded.
func TestServePlaintext(t *testing.T) {
	s := newSetup(t)
	s.vars["SYMBOLON_ESO_PLAINTEXT"] = "true"
	s.vars["SYMBOLON_ESO_FRESH"] = "300s" // the largest window
	s.vars["SYMBOLON_ESO_SERVER_CA"] = s.vars["SYMBOLON_ESO_TLS_CERT"]
	env := s.env()
	var roots *x509.CertPool
	env.Dial = func(_ context.Context, server string, r *x509.CertPool, _ logs.ID, _ *machine.Identity) (sync.Transport, error) {
		if server != origin {
			return nil, errors.New("wrong server")
		}
		roots = r
		return s.w.session(), nil
	}
	api, _, stop := s.start(t, env)
	status, _ := fetch(t, http.DefaultClient, "http://"+api+get("symbolon://prod/API"), tokenA)
	ok(t, stop())
	if status != 200 || roots == nil {
		t.Fatalf("%d, roots %v", status, roots)
	}
}

// failingListener fails Accept at once.
type failingListener struct{ net.Listener }

func (f failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }

func TestServeErrors(t *testing.T) {
	var apiListener *closeCheck
	base := newSetup(t)
	errListen := errors.New("listen failed")
	for name, tc := range map[string]struct {
		vars   map[string]string
		listen func(n, a string) (net.Listener, error)
		prep   func(s *setup)
		is     error
		also   error
	}{
		"fresh syntax":     {vars: map[string]string{"SYMBOLON_ESO_FRESH": "soon"}, is: ErrSetup},
		"fresh negative":   {vars: map[string]string{"SYMBOLON_ESO_FRESH": "-1s"}, is: ErrSetup},
		"fresh large":      {vars: map[string]string{"SYMBOLON_ESO_FRESH": "301s"}, is: ErrSetup},
		"health public":    {vars: map[string]string{"SYMBOLON_ESO_HEALTH_LISTEN": "0.0.0.0:8081"}, is: ErrSetup},
		"health name":      {vars: map[string]string{"SYMBOLON_ESO_HEALTH_LISTEN": "localhost:8081"}, is: ErrSetup},
		"health no port":   {vars: map[string]string{"SYMBOLON_ESO_HEALTH_LISTEN": "127.0.0.1"}, is: ErrSetup},
		"plaintext public": {vars: map[string]string{"SYMBOLON_ESO_PLAINTEXT": "true", "SYMBOLON_ESO_LISTEN": "0.0.0.0:0"}, is: ErrSetup},
		"plaintext value":  {vars: map[string]string{"SYMBOLON_ESO_PLAINTEXT": "yes"}, is: ErrSetup},
		"no config":        {vars: map[string]string{"SYMBOLON_ESO_CONFIG": "/nonexistent/config.json"}, is: ErrConfig, also: os.ErrNotExist},
		"bad config":       {prep: func(s *setup) { ok(t, os.WriteFile(s.vars["SYMBOLON_ESO_CONFIG"], []byte("{}"), 0o600)) }, is: ErrConfig},
		"no CA":            {vars: map[string]string{"SYMBOLON_ESO_SERVER_CA": "/nonexistent/ca.pem"}, is: ErrSetup, also: os.ErrNotExist},
		"CA without PEM":   {prep: func(s *setup) { s.vars["SYMBOLON_ESO_SERVER_CA"] = s.vars["SYMBOLON_ESO_CONFIG"] }, is: ErrSetup},
		"no certificate":   {vars: map[string]string{"SYMBOLON_ESO_TLS_CERT": "/nonexistent/tls.crt"}, is: ErrSetup},
		"bad certificate":  {prep: func(s *setup) { s.vars["SYMBOLON_ESO_TLS_KEY"] = s.vars["SYMBOLON_ESO_CONFIG"] }, is: ErrSetup},
		"no seed":          {vars: map[string]string{"SYMBOLON_ESO_SEED": "/nonexistent"}, is: ErrSeed},
		"seed does not open": {prep: func(s *setup) {
			ok(t, os.WriteFile(filepath.Join(s.vars["SYMBOLON_ESO_SEED"], SeedPlatform), bytes.Repeat([]byte{1}, 32), 0o600))
		}, is: ErrSeed},
		"api listen": {listen: func(string, string) (net.Listener, error) { return nil, errListen }, is: errListen},
		"health listen": {listen: func(n, a string) (net.Listener, error) {
			if a == "127.0.0.1:1" {
				return nil, errListen
			}
			l, err := net.Listen(n, a)
			apiListener = &closeCheck{Listener: l}
			return apiListener, err
		}, vars: map[string]string{"SYMBOLON_ESO_HEALTH_LISTEN": "127.0.0.1:1"}, is: errListen},
		"accept fails": {listen: func(n, a string) (net.Listener, error) {
			l, err := net.Listen(n, a)
			return failingListener{l}, err
		}},
	} {
		s := setupFor(t, base.w, base.dir)
		for k, v := range tc.vars {
			s.vars[k] = v
		}
		if tc.prep != nil {
			tc.prep(s)
		}
		env := s.env()
		env.Listen = tc.listen
		err := Serve(context.Background(), env)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if tc.is != nil {
			want(t, err, tc.is)
		}
		if tc.also != nil {
			want(t, err, tc.also)
		}
		if code := Main(context.Background(), nil, env); code != 1 {
			t.Fatalf("%s: Main exit %d", name, code)
		}
		if !strings.Contains(s.logs.String(), "symbolon-eso: ") {
			t.Fatalf("%s: no error printed", name)
		}
	}
	if apiListener == nil || !apiListener.closed {
		t.Fatal("webhook listener left open after the health listener failed")
	}
}

// closeCheck records Close.
type closeCheck struct {
	net.Listener
	closed bool
}

func (c *closeCheck) Close() error {
	c.closed = true
	return c.Listener.Close()
}

// TestCertReload: the certificate files are loaded again only when their size or modification time changed, and a
// broken renewal fails the handshake instead of serving an old or no certificate silently.
func TestCertReload(t *testing.T) {
	dir := t.TempDir()
	cf := &certFiles{cert: filepath.Join(dir, "tls.crt"), key: filepath.Join(dir, "tls.key")}
	writeCert(t, cf.cert, cf.key, 1)
	c1, err := cf.get(nil)
	ok(t, err)
	c2, err := cf.get(nil)
	ok(t, err)
	if c1 != c2 {
		t.Fatal("unchanged files loaded again")
	}
	fi, err := os.Stat(cf.cert)
	ok(t, err)
	ok(t, os.WriteFile(cf.cert, bytes.Repeat([]byte("x"), int(fi.Size())), 0o600))
	ok(t, os.Chtimes(cf.cert, fi.ModTime(), fi.ModTime()))
	if c3, err := cf.get(nil); err != nil || c3 != c1 {
		t.Fatal("same stamp not served from memory")
	}
	later := fi.ModTime().Add(time.Minute)
	ok(t, os.Chtimes(cf.cert, later, later))
	if _, err := cf.get(nil); !errors.Is(err, ErrSetup) {
		t.Fatalf("broken renewal: %v", err)
	}
	writeCert(t, cf.cert, cf.key, 2)
	ok(t, os.Chtimes(cf.cert, later.Add(time.Minute), later.Add(time.Minute)))
	if c4, err := cf.get(nil); err != nil || c4 == c1 {
		t.Fatal("renewal not loaded")
	}
}

// TestMainCommands: usage, hash-token and the healthcheck's argument and status handling.
func TestMainCommands(t *testing.T) {
	var out, errs bytes.Buffer
	env := Env{Getenv: func(string) string { return "" }, Stdout: &out, Stderr: &errs}
	for args, usage := range map[string]string{"serve": "usage: symbolon-eso [", "abc": "usage: symbolon-eso [",
		"healthcheck": "usage: symbolon-eso healthcheck", "healthcheck x": "usage: symbolon-eso healthcheck",
		"healthcheck live x": "usage: symbolon-eso healthcheck", "hash-token x": "usage: symbolon-eso hash-token"} {
		errs.Reset()
		if code := Main(context.Background(), strings.Fields(args), env); code != 2 || !strings.HasPrefix(errs.String(), usage) {
			t.Fatalf("%v: %d %q", args, code, errs.String())
		}
	}
	env.Stdin = strings.NewReader(tokenA + "\r\n")
	if code := Main(context.Background(), []string{"hash-token"}, env); code != 0 || out.String() != TokenHash(tokenA)+"\n" {
		t.Fatalf("hash-token: %d %q", code, out.String())
	}
	out.Reset()
	env.Stdin = strings.NewReader(tokenB)
	if code := Main(context.Background(), []string{"hash-token"}, env); code != 0 || out.String() != TokenHash(tokenB)+"\n" {
		t.Fatalf("hash-token without newline: %d", code)
	}
	for in, msg := range map[io.Reader]string{strings.NewReader("short\n"): "hash-token: a token is",
		iotestErr{}: "hash-token: read failed\n"} {
		env.Stdin = in
		errs.Reset()
		if code := Main(context.Background(), []string{"hash-token"}, env); code != 1 || !strings.HasPrefix(errs.String(), msg) ||
			strings.Count(errs.String(), "\n") != 1 {
			t.Fatalf("hash-token %v: %d %q", in, code, errs.String())
		}
	}
	if strings.Contains(errs.String(), tokenA) {
		t.Fatal("token echoed")
	}
	// A health address that does not form a URL, and a listener that answers 503.
	for addr, msg := range map[string]string{"127.0.0.1:1 x": "healthcheck: parse", "127.0.0.1:1": "healthcheck: Get"} {
		env.Getenv = func(string) string { return addr }
		errs.Reset()
		if code := Main(context.Background(), []string{"healthcheck", "live"}, env); code != 1 ||
			!strings.HasPrefix(errs.String(), msg) {
			t.Fatalf("%s: %d %q", addr, code, errs.String())
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	srv := &http.Server{Handler: healthHandler(func() bool { return false }), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	defer func() { _ = srv.Close() }()
	env.Getenv = func(string) string { return l.Addr().String() }
	errs.Reset()
	if code := Main(context.Background(), []string{"healthcheck", "ready"}, env); code != 1 ||
		errs.String() != "healthcheck: status 503\n" {
		t.Fatalf("not ready: %d %q", code, errs.String())
	}
	if code := Main(context.Background(), []string{"healthcheck", "live"}, env); code != 0 {
		t.Fatalf("live: %d", code)
	}
}

type iotestErr struct{}

func (iotestErr) Read([]byte) (int, error) { return 0, errors.New("read failed") }

// TestHealthHandler: the bodies of the health endpoints (KE-15).
func TestHealthHandler(t *testing.T) {
	ready := false
	h := healthHandler(func() bool { return ready })
	for _, tc := range []struct {
		path   string
		ready  bool
		status int
		body   string
	}{
		{"/healthz", false, 200, "ok\n"},
		{"/readyz", false, 503, "not ready\n"},
		{"/readyz", true, 200, "ok\n"},
	} {
		ready = tc.ready
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", tc.path, nil))
		if rec.Code != tc.status || rec.Body.String() != tc.body {
			t.Fatalf("%s ready=%v: %d %q", tc.path, tc.ready, rec.Code, rec.Body.String())
		}
	}
}
