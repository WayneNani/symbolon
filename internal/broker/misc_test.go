package broker

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

func TestRedacted(t *testing.T) {
	for _, v := range []any{EnvSecret{Env: "A", Value: "k-123"}, PGCredential{Password: "admin-pw"}} {
		if s := fmt.Sprint(v); s != crypto.Redacted {
			t.Fatal(s)
		}
	}
}

// errBody fails every read.
type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("reset") }

func TestHandlerBodyError(t *testing.T) {
	h, _, _ := server(t)
	req := httptest.NewRequest(http.MethodPost, ExchangePath, errBody{})
	req.Header.Set("Authorization", "Bearer x")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

// TestOwnKeysUnresolved (BR-13): while one of the broker's own keys does not resolve (its item is missing, renamed or
// ambiguous, or its vault cannot be fetched) no static secret is issued, because one of them could be that key; the
// error names the reference. Once every key resolves, the role works again.
func TestOwnKeysUnresolved(t *testing.T) {
	w, b, _ := setup(t)
	w.Clock.Store(t0 + 10)
	ctx := context.Background()
	n := 0
	exchange := func() (*Response, error) {
		n++
		b.Rates = &RoleRates{}
		return b.Exchange(ctx, token(func(_, c map[string]any) { c["jti"] = n }), Request{Role: "secrets-only"}, &Record{})
	}
	refused := func(name, ref string) {
		t.Helper()
		r, err := exchange()
		if r != nil || err == nil || !strings.Contains(err.Error(), "own key "+ref+" ") {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	policy := func(admin, secret string) {
		w.Put(machineworld.APIKey("policy", policyJSON(func(m map[string]any) {
			targetOf(m)["admin"] = admin
			role(m, 1)["secrets"] = []any{secretOf("X", secret)}
		})))
		ok(t, b.RefreshPolicy(ctx))
	}
	const admin = "symbolon://broker/pg-admin"
	// The admin credential was renamed in the vault, and the role names its item by the id: the policy still names the
	// old title.
	policy(admin, "symbolon://broker/id:"+w.IDs["pg-admin"].String()[:16])
	w.PutAs("pg-admin", loginItem("renamed", "broker_admin", "admin-pw"))
	refused("renamed", admin)
	w.PutAs("pg-admin", loginItem("pg-admin", "broker_admin", "admin-pw"))
	policy(admin, "symbolon://broker/API_KEY")
	w.PutAs("pg-admin-2", loginItem("pg-admin", "broker_admin", "other"))
	refused("ambiguous", admin)
	w.PutAs("pg-admin-2", &items.Plain{Type: items.TypeTombstone})
	policy("symbolon://other/pg-admin", "symbolon://broker/API_KEY")
	refused("another vault that does not load", "symbolon://other/pg-admin")
	policy(admin, "symbolon://broker/API_KEY")
	r, err := exchange()
	ok(t, err)
	if r.Secrets[0].Value != "k-123" {
		t.Fatal(r)
	}
}

// TestCertificateRefusesBadKey: a key that SignSSHCertificate refuses is a bad request.
func TestCertificateRefusesBadKey(t *testing.T) {
	w, b, _ := setup(t)
	p, err := b.Policy()
	ok(t, err)
	_, err = b.certificate(context.Background(), p.Roles["deploy"], []byte("x"), &Record{ID: "00"}, w.Now())
	want(t, err, ErrRequest)
}

func TestResolve(t *testing.T) {
	list := []machine.Secret{{Name: "empty"}, {Name: "a", Fields: []machine.Field{{Kind: "hidden", Label: "x",
		Value: "1"}, {Kind: "api-key", Value: "2"}}}}
	if _, err := resolve(list, machine.Ref{Vault: "v", Item: "empty"}); !errors.Is(err, ErrUpstream) {
		t.Fatal(err)
	}
	r, err := resolve(list, machine.Ref{Vault: "v", Item: "a"})
	ok(t, err)
	if r.Value != "2" || r.Kind != "api-key" {
		t.Fatal(r)
	}
	r, err = resolve(list, machine.Ref{Vault: "v", Item: "a", Field: "x"})
	ok(t, err)
	if r.Value != "1" || r.Kind != "hidden" {
		t.Fatal(r)
	}
}

func TestDecodeResponse(t *testing.T) {
	ca, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	job, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	other, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
	cert, err := ca.SignSSHCertificate(job.PublicBlob(), crypto.SSHCertSpec{Type: "user", Principals: []string{"p"},
		ValidAfter: 1, ValidBefore: 2})
	ok(t, err)
	good := func() map[string]any {
		return map[string]any{"v": 1, "id": "00", "role": "r",
			"secrets": []any{map[string]any{"env": "API_KEY", "value": "k"}},
			"postgres": map[string]any{"host": "db.example.org", "port": 5432, "database": "app",
				"user": RolePrefix + "00", "password": "abc-_", "sslmode": "verify-full", "expires_at": 3},
			"ssh": map[string]any{"certificate": cert, "serial": 1, "principals": []string{"p"}, "valid_before": 2}}
	}
	r, err := DecodeResponse(mustJSON(good()), job.PublicBlob())
	ok(t, err)
	if r.Postgres.User != RolePrefix+"00" || r.SSH.Certificate != cert {
		t.Fatal(r)
	}
	if _, err := DecodeResponse([]byte(`{"v":1,"id":"0","role":"r"}`), nil); err != nil {
		t.Fatal(err)
	}
	pg := func(k string, v any) func(m map[string]any) {
		return func(m map[string]any) { m["postgres"].(map[string]any)[k] = v }
	}
	for name, mod := range map[string]func(map[string]any){
		"version": func(m map[string]any) { m["v"] = 2 },
		"unknown": func(m map[string]any) { m["x"] = 1 },
		"env": func(m map[string]any) {
			m["secrets"] = []any{map[string]any{"env": "LD_PRELOAD", "value": "x"}}
		},
		"pg host":        pg("host", "a b"),
		"pg database":    pg("database", "A"),
		"pg user":        pg("user", "a;b"),
		"pg password":    pg("password", "a'b"),
		"pg sslmode":     pg("sslmode", "prefer"),
		"cert":           func(m map[string]any) { m["ssh"].(map[string]any)["certificate"] = "x" },
		"cert other key": func(map[string]any) {},
		"too large":      func(m map[string]any) { m["id"] = strings.Repeat("a", MaxBody*64) },
	} {
		m := good()
		mod(m)
		pub := job.PublicBlob()
		if name == "cert other key" {
			pub = other.PublicBlob()
		}
		if _, err := DecodeResponse(mustJSON(m), pub); !errors.Is(err, ErrResponse) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReadiness(t *testing.T) {
	_, b, _ := setup(t)
	var stopping atomic.Bool
	ready := readiness(b, &stopping)
	if !ready() {
		t.Fatal("ready")
	}
	stopping.Store(true)
	if ready() {
		t.Fatal("stopping")
	}
	var buf bytes.Buffer
	fetchLogger(slog.New(slog.NewJSONHandler(&buf, nil)))("forgejo", errors.New("down"))
	if !strings.Contains(buf.String(), "key set fetch failed") {
		t.Fatal(buf.String())
	}
}

// failListener fails Accept at once, so the HTTP server stops with an error.
type failListener struct{ net.Listener }

func (failListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }

// harnessDial dials the world's honest session.
type harnessDial struct{ w *world }

func (h *harnessDial) dial(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (sync.Transport,
	error) {
	return h.w.Session(), nil
}

// TestServeRuntime: a broken policy leaves the service up but not ready (and logged); a failing listener ends
// Serve with its error; a configured server CA is used; -config runs the service.
func TestServeRuntime(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	w := newWorldAt(t, home)
	w.seed(`{"v":2}`)
	cert, key, certPEM := selfSigned(t, dir)
	ca := filepath.Join(dir, "server-ca.pem")
	ok(t, os.WriteFile(ca, certPEM, 0o600))
	cfg := writeConfig(t, dir, map[string]any{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0",
		"tls_cert": cert, "tls_key": key, "home": home, "audit_log": filepath.Join(dir, "audit.log"),
		"policy": "symbolon://broker/policy", "server_ca": ca})
	h := startServe(t, w, cfg, nil)
	addrs := <-h.addrs
	var out, errOut bytes.Buffer
	if Main(context.Background(), []string{"healthcheck", "ready", "-addr", addrs[1]},
		Env{Stdout: &out, Stderr: &errOut}) != 1 || !strings.Contains(errOut.String(), "503") {
		t.Fatal(errOut.String())
	}
	h.cancel()
	ok(t, <-h.done)
	if !strings.Contains(h.logs.String(), `"msg":"policy"`) {
		t.Fatal(h.logs.String())
	}
	// A listener that fails.
	env := Env{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Now: w.Now, Dial: (&harnessDial{w}).dial,
		Listen: func(network, addr string) (net.Listener, error) {
			l, err := net.Listen(network, addr)
			return failListener{l}, err
		}}
	if err := Serve(context.Background(), cfg, env); err == nil {
		t.Fatal("accept error")
	}
	// Main -config with a context that ends once the service started.
	ctx, cancel := context.WithCancel(context.Background())
	env.Listen = nil
	env.Started = func(string, string) { cancel() }
	if Main(ctx, []string{"-config", cfg}, env) != 0 {
		t.Fatal("Main -config")
	}
	// A directory is not a readable file.
	if Main(ctx, []string{"check-policy", dir}, env) != 1 {
		t.Fatal("directory")
	}
}

// TestShippedExamples: the policy of docs/examples and the configuration of packaging/broker parse.
func TestShippedExamples(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "broker", "policy.json"))
	ok(t, err)
	p, err := ParsePolicy(b)
	ok(t, err)
	if len(p.Roles) != 2 || len(p.Issuers) != 2 {
		t.Fatal(p)
	}
	b, err = os.ReadFile(filepath.Join("..", "..", "packaging", "broker", "broker.json"))
	ok(t, err)
	if _, err := ParseConfig(b); err != nil {
		t.Fatal(err)
	}
}
