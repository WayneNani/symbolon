package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/version"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		ok   bool
	}{
		{"no database", map[string]string{"SYMBOLON_ORIGIN": "https://vault.example.org"}, false},
		{"no origin", map[string]string{"SYMBOLON_DATABASE_URL": "x"}, false},
		{"http origin", map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "http://vault.example.org"}, false},
		{"origin with path", map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org/x"}, false},
		{"valid", map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org"}, true},
	} {
		c, err := loadConfig(env(tc.env))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.ok && (c.listen != "127.0.0.1:8080" || len(c.origins) != 1 || c.insecureDB) {
			t.Errorf("%s: defaults %+v", tc.name, c)
		}
	}
	if got := list(" a, ,b "); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("list: %q", got)
	}
	c, err := loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_WEBAUTHN_ORIGINS": "https://symbolon.space, https://app.example.org", "SYMBOLON_LISTEN_ADDR": "0.0.0.0:9"}))
	if err != nil || len(c.origins) != 2 || c.listen != "0.0.0.0:9" {
		t.Errorf("configured origins and address: %+v %v", c, err)
	}
	// SYMBOLON_RP_ID (RI-5): default symbolon.space, an own one with its origin, invalid ones refuse to start.
	if c, err = loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x",
		"SYMBOLON_ORIGIN": "https://vault.example.org"})); err != nil || c.rpID != "symbolon.space" ||
		c.origins[0] != "https://symbolon.space" {
		t.Errorf("default RP ID: %+v %v", c, err)
	}
	if c, err = loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_RP_ID": "passkey.example.org"})); err != nil || c.rpID != "passkey.example.org" ||
		len(c.origins) != 1 || c.origins[0] != "https://passkey.example.org" {
		t.Errorf("own RP ID: %+v %v", c, err)
	}
	for _, bad := range []string{"https://passkey.example.org", "passkey.example.org:443", "Passkey.example.org",
		"localhost", "192.0.2.1", "passkey.example.org/x"} {
		if _, err := loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x",
			"SYMBOLON_ORIGIN": "https://vault.example.org", "SYMBOLON_RP_ID": bad})); err == nil {
			t.Errorf("RP ID %q accepted", bad)
		}
	}
	c, err = loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_PUSH_ORIGINS": "https://ntfy.example.org, https://NTFY.example.org:443", "SYMBOLON_PUSH_ALLOW_PRIVATE": "true"}))
	if err != nil || len(c.push) != 1 || c.push[0] != "https://ntfy.example.org" || !c.pushLAN {
		t.Errorf("push origins: %+v %v", c, err)
	}
}

// TestTransparencyConfig (spec/20 LK-1, LK-3, WP-1): the server signs only with a seed and a lock directory, witnesses
// need both, and the origin counts the generation.
func TestTransparencyConfig(t *testing.T) {
	dir := t.TempDir()
	seed, short := filepath.Join(dir, "seed"), filepath.Join(dir, "short")
	for path, n := range map[string]int{seed: 32, short: 31} {
		if err := os.WriteFile(path, make([]byte, n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const file, lock, gen, every, list = "SYMBOLON_TLOG_SEED_FILE", "SYMBOLON_TLOG_LOCK_DIR", "SYMBOLON_TLOG_GENERATION",
		"SYMBOLON_TLOG_PUSH_INTERVAL", "SYMBOLON_WITNESSES"
	k, err := crypto.NewNoteSigner("w.example/a", crypto.NoteCosignEd25519, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	witness := tlog.NewVerifierKey(k.Key()).String()
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string // origin, signing, push interval, witnesses; empty: refused
	}{
		{"nothing", nil, "vault.example.org/symbolon-tlog/1 false 15m0s 0"},
		{"all", map[string]string{file: seed, lock: dir, gen: "2", every: "20m", list: witness},
			"vault.example.org/symbolon-tlog/2 true 20m0s 1"},
		{"the least interval", map[string]string{every: "15m"}, "vault.example.org/symbolon-tlog/1 false 15m0s 0"},
		{"no lock directory", map[string]string{file: seed}, ""},
		{"no seed file", map[string]string{file: filepath.Join(dir, "none"), lock: dir}, ""},
		{"short seed", map[string]string{file: short, lock: dir}, ""},
		{"witness without a seed", map[string]string{list: witness}, ""},
		{"no witness", map[string]string{file: seed, lock: dir, list: "x"}, ""},
		{"generation 0", map[string]string{gen: "0"}, ""},
		{"generation x", map[string]string{gen: "x"}, ""},
		{"interval below 15 minutes", map[string]string{every: "14m59s"}, ""},
		{"interval x", map[string]string{every: "x"}, ""},
		{"a host that no origin can name", map[string]string{"SYMBOLON_ORIGIN": "https://vault_1.example.org"}, ""},
	} {
		e := map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org"}
		maps.Copy(e, tc.env)
		c, err := loadConfig(env(e))
		got := fmt.Sprint(c.tlog.origin, " ", c.tlog.key != nil, " ", c.tlog.interval, " ", len(c.tlog.witnesses))
		if err != nil {
			got = ""
		}
		if got != tc.want {
			t.Errorf("%s: %q, %v", tc.name, got, err)
		}
	}
}

// TestOriginRules: the origin is signed into every sign-in message, so only a bare https origin is accepted.
//
// MC/DC: loadConfig: err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != ""
// Each row after the first makes exactly one condition true (the ones before it false) and flips the outcome.
func TestOriginRules(t *testing.T) {
	for _, tc := range []struct {
		origin string
		ok     bool
	}{
		{"https://vault.example.org", true},
		{"https://vault.example.org:%zz", false}, // err != nil
		{"http://vault.example.org", false},      // scheme
		{"https://", false},                      // host
		{"https://vault.example.org/x", false},   // path
		{"https://vault.example.org?x=1", false}, // query
	} {
		_, err := loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": tc.origin}))
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.origin, err)
		}
	}
}

func TestRunErrors(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	base := map[string]string{"SYMBOLON_DATABASE_URL": "postgres://u@127.0.0.1:1/x?sslmode=disable", "SYMBOLON_ORIGIN": "https://vault.example.org"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, e := range map[string]map[string]string{
		"config":          {},
		"proxies":         with("SYMBOLON_TRUSTED_PROXIES", "nope"),
		"webauthn origin": with("SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS", "nope"),
		"push origin":     with("SYMBOLON_PUSH_ORIGINS", "http://ntfy.example.org"),
		"insecure db":     base,
	} {
		if err := run(context.Background(), env(e), log, func(string) {}); err == nil {
			t.Errorf("%s: run succeeded", name)
		}
	}
}

// TestRealMain: the healthcheck argument runs only the health check, version only prints the build; any failure of
// the server is exit code 1 with the reason in the log; a server stopped by its context exits 0 and logged its build
// at start.
func TestRealMain(t *testing.T) {
	defer slog.SetDefault(slog.Default())
	ctx := context.Background()
	closed := httptest.NewServer(http.NotFoundHandler())
	addr := closed.Listener.Addr().String()
	closed.Close()
	var stdout, stderr strings.Builder
	none := func(string) {}
	if code := realMain(ctx, []string{"healthcheck"}, env(map[string]string{"SYMBOLON_LISTEN_ADDR": addr}), &stdout, &stderr, none); code != 1 ||
		!strings.Contains(stderr.String(), "healthcheck") {
		t.Errorf("healthcheck of nothing: %d %q", code, stderr.String())
	}
	stderr.Reset()
	if code := realMain(ctx, []string{"healthcheck", "extra"}, env(nil), &stdout, &stderr, none); code != 1 || !strings.Contains(stderr.String(), "server stopped") {
		t.Errorf("unknown arguments run the server: %d %q", code, stderr.String())
	}
	stderr.Reset()
	if code := realMain(ctx, []string{"version"}, env(nil), &stdout, &stderr, none); code != 0 ||
		stdout.String() != "symbolon-server "+version.Describe()+"\n" || stderr.Len() != 0 {
		t.Errorf("version: %d %q %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()

	db := testdb.New(t)
	stopped, cancel := context.WithCancel(ctx)
	defer cancel()
	stderr.Reset()
	e := env(map[string]string{"SYMBOLON_DATABASE_URL": db.AppURL, "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_INSECURE_DB": "true", "SYMBOLON_LISTEN_ADDR": "127.0.0.1:0",
		"SYMBOLON_PUSH_ORIGINS": "https://ntfy.example.org", "SYMBOLON_PUSH_ALLOW_PRIVATE": "true"})
	if code := realMain(stopped, nil, e, &stdout, &stderr, func(string) { cancel() }); code != 0 {
		t.Errorf("stopped server: exit %d (%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "starting symbolon-server") || !strings.Contains(stderr.String(), `"version":"dev"`) {
		t.Errorf("no build in the start-up log: %s", stderr.String())
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	bad := env(map[string]string{"SYMBOLON_DATABASE_URL": db.AppURL, "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_INSECURE_DB": "true", "SYMBOLON_LISTEN_ADDR": "127.0.0.1:99999"})
	if err := run(ctx, bad, log, none); err == nil {
		t.Error("run on an invalid listen address succeeded")
	}
}

// TestSchemaVersion: the server does not start on a schema that is older or newer than its migrations, and says what to do.
func TestSchemaVersion(t *testing.T) {
	db := testdb.New(t)
	e := env(map[string]string{"SYMBOLON_DATABASE_URL": db.AppURL, "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_INSECURE_DB": "true", "SYMBOLON_LISTEN_ADDR": "127.0.0.1:0"})
	for _, step := range []struct{ sql, want string }{
		{"insert into goose_db_version (version_id, is_applied) select max(version_id) + 1, true from goose_db_version", "newer than this server"},
		{"delete from goose_db_version where version_id >= (select max(version_id) - 1 from goose_db_version)", "run symbolon-admin migrate"},
	} {
		testdb.Exec(t, db.OwnerURL, step.sql)
		var stderr bytes.Buffer
		if code := realMain(context.Background(), nil, e, io.Discard, &stderr, func(string) { t.Error("listening") }); code != 1 ||
			!strings.Contains(stderr.String(), step.want) {
			t.Errorf("exit %d: %s", code, stderr.String())
		}
	}
}

// TestHealthzWithoutDatabase: /healthz reports a database that does not answer.
func TestHealthzWithoutDatabase(t *testing.T) {
	db := testdb.New(t)
	st, err := store.Open(context.Background(), db.AppURL, false)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	h := routes(st, nil, "https://vault.example.org", nil, nil, store.Quota{}, store.Quota{}, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("healthz with a closed database: %d", w.Code)
	}
}

func TestRunServes(t *testing.T) {
	db := testdb.New(t)
	seed := filepath.Join(t.TempDir(), "seed")
	if err := os.WriteFile(seed, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer // read after the server stopped
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, env(map[string]string{"SYMBOLON_DATABASE_URL": db.AppURL, "SYMBOLON_ORIGIN": "https://vault.example.org",
			"SYMBOLON_INSECURE_DB": "true", "SYMBOLON_LISTEN_ADDR": "127.0.0.1:0", "SYMBOLON_TRUSTED_PROXIES": "127.0.0.1",
			"SYMBOLON_TLOG_SEED_FILE": seed, "SYMBOLON_TLOG_LOCK_DIR": filepath.Dir(seed)}),
			log, func(a string) { addr <- a })
	}()
	var base string
	select {
	case a := <-addr:
		base = "http://" + a
	case err := <-done:
		t.Fatal(err)
	}
	get := func(method, path string) (int, http.Header) {
		r, _ := http.NewRequest(method, base+path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode, res.Header
	}
	if code, h := get(http.MethodGet, "/healthz"); code != http.StatusOK || h.Get("X-Request-Id") == "" {
		t.Errorf("healthz: %d", code)
	}
	if code, _ := get(http.MethodGet, "/"); code == http.StatusOK {
		t.Error("the server serves something at /")
	}
	if code, _ := get(http.MethodPost, "/symbolon.v1.AccountService/GetAccountLog"); code != http.StatusUnauthorized {
		t.Errorf("anonymous GetAccountLog: %d", code)
	}
	if code, _ := get(http.MethodPost, "/symbolon.v1.AuthService/ResolveAccount"); code != http.StatusBadRequest {
		t.Errorf("invalid ResolveAccount: %d", code)
	}
	// The public limit (30 at once) answers ResourceExhausted, the overall limit (200 at once) 429.
	limited := false
	for range 40 {
		if code, _ := get(http.MethodPost, "/symbolon.v1.AuthService/ResolveAccount"); code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Error("public methods are not rate limited")
	}
	overall := false
	for range 250 {
		if code, _ := get(http.MethodPost, "/symbolon.v1.AccountService/GetAccountLog"); code == http.StatusTooManyRequests {
			overall = true
			break
		}
	}
	if !overall {
		t.Error("requests are not rate limited overall")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("server did not stop")
	}
	if !strings.Contains(logs.String(), "log_key=vault.example.org/symbolon-tlog/1+") {
		t.Error("the verifier key of the log is not logged")
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	closed := httptest.NewServer(http.NotFoundHandler())
	closedAddr := closed.Listener.Addr().String()
	closed.Close()
	for _, tc := range []struct {
		name   string
		addr   string
		status int
		want   int
	}{
		{"healthy", "127.0.0.1:" + port, http.StatusOK, 0},
		{"unspecified host is asked on loopback", "0.0.0.0:" + port, http.StatusOK, 0},
		{"empty host is asked on loopback", ":" + port, http.StatusOK, 0},
		{"unhealthy", "127.0.0.1:" + port, http.StatusServiceUnavailable, 1},
		{"no port", "127.0.0.1", http.StatusOK, 1},
		{"bad port", "127.0.0.1:x y", http.StatusOK, 1},
		{"nothing listening", closedAddr, http.StatusOK, 1},
		{"default address", "", http.StatusOK, -1},
	} {
		status = tc.status
		var stderr strings.Builder
		got := healthcheck(context.Background(), env(map[string]string{"SYMBOLON_LISTEN_ADDR": tc.addr}), &stderr)
		if tc.want >= 0 && got != tc.want {
			t.Errorf("%s: exit %d, want %d (%s)", tc.name, got, tc.want, stderr.String())
		}
		if got != 0 && stderr.Len() == 0 {
			t.Errorf("%s: failure without a message", tc.name)
		}
	}
}

// TestQuotaConfig: unset quotas are the defaults; anything but a non-negative byte count is refused (AT-8, IQ-1).
func TestQuotaConfig(t *testing.T) {
	t.Run("attachments", func(t *testing.T) {
		quotaConfig(t, "SYMBOLON_ATTACHMENT", store.Quota{Vault: store.DefaultVaultQuota, Account: store.DefaultAccountQuota},
			func(c config) store.Quota { return c.quota })
	})
	t.Run("items", func(t *testing.T) {
		quotaConfig(t, "SYMBOLON_ITEM", store.Quota{Vault: store.DefaultItemVaultQuota, Account: store.DefaultItemAccountQuota},
			func(c config) store.Quota { return c.items })
	})
}

func quotaConfig(t *testing.T, prefix string, def store.Quota, of func(config) store.Quota) {
	t.Helper()
	base := map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org"}
	c, err := loadConfig(env(base))
	if err != nil || of(c) != def {
		t.Fatalf("defaults: %+v %v", of(c), err)
	}
	for _, tc := range []struct {
		vault, account string
		ok             bool
		want           store.Quota
	}{
		{"1000", "2000", true, store.Quota{Vault: 1000, Account: 2000}},
		{"0", "", true, store.Quota{Vault: 0, Account: def.Account}},
		{"x", "", false, store.Quota{}},
		{"-1", "", false, store.Quota{}},
		{"", "nope", false, store.Quota{}},
		{"", "-5", false, store.Quota{}},
	} {
		m := map[string]string{prefix + "_VAULT_QUOTA": tc.vault, prefix + "_ACCOUNT_QUOTA": tc.account}
		for k, v := range base {
			m[k] = v
		}
		c, err := loadConfig(env(m))
		if (err == nil) != tc.ok {
			t.Errorf("%q/%q: %v", tc.vault, tc.account, err)
			continue
		}
		if tc.ok && of(c) != tc.want {
			t.Errorf("%q/%q: %+v", tc.vault, tc.account, of(c))
		}
	}
}

// TestPushRoots: SYMBOLON_PUSH_CA (spec/17 NT-21) is optional, needs push origins, a readable file and only PEM
// certificates; loadConfig hands the pool to the push client.
func TestPushRoots(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	files := map[string][]byte{"/ca.pem": cert, "/junk.pem": []byte("junk")}
	read := func(p string) ([]byte, error) {
		if b, ok := files[p]; ok {
			return b, nil
		}
		return nil, errors.New("no such file")
	}
	origins := []string{"https://ntfy.example.org"}
	if pool, err := pushRoots("", origins, read); pool != nil || err != nil {
		t.Errorf("unset: %v %v", pool, err)
	}
	if pool, err := pushRoots("/ca.pem", origins, read); pool == nil || err != nil {
		t.Errorf("bundle: %v", err)
	}
	for name, tc := range map[string]struct {
		path    string
		origins []string
		want    string
	}{
		"without origins": {"/ca.pem", nil, "needs SYMBOLON_PUSH_ORIGINS"},
		"missing file":    {"/nope.pem", origins, "no such file"},
		"no certificate":  {"/junk.pem", origins, "PEM certificates"},
	} {
		if _, err := pushRoots(tc.path, tc.origins, read); err == nil || !strings.Contains(err.Error(), tc.want) ||
			!strings.HasPrefix(err.Error(), "SYMBOLON_PUSH_CA") {
			t.Errorf("%s: %v", name, err)
		}
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), cert, 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"SYMBOLON_DATABASE_URL": "x", "SYMBOLON_ORIGIN": "https://vault.example.org",
		"SYMBOLON_PUSH_ORIGINS": "https://ntfy.example.org", "SYMBOLON_PUSH_CA": filepath.Join(dir, "ca.pem")}
	if c, err := loadConfig(env(base)); err != nil || c.pushRoots == nil {
		t.Errorf("config with bundle: %v", err)
	}
	base["SYMBOLON_PUSH_ORIGINS"] = ""
	if _, err := loadConfig(env(base)); err == nil {
		t.Error("bundle without origins accepted")
	}
	if c, err := loadConfig(env(map[string]string{"SYMBOLON_DATABASE_URL": "x",
		"SYMBOLON_ORIGIN": "https://vault.example.org"})); err != nil || c.pushRoots != nil {
		t.Errorf("default: %v", err)
	}
}

// TestErrorLogWithoutAddresses: the server's own error lines never name a client or repeat what a request sent; of a
// panic the log keeps the place.
func TestErrorLogWithoutAddresses(t *testing.T) {
	var buf bytes.Buffer
	srv := newServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("from the request") }),
		slog.New(slog.NewTextHandler(&buf, nil)))
	served := make(chan struct{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln); close(served) }()
	res, err := http.Get("http://" + ln.Addr().String()) //nolint:noctx // a request to the test's own listener
	if err == nil {
		_ = res.Body.Close()
		t.Fatal("the handler did not panic")
	}
	if err := srv.Shutdown(context.Background()); err != nil { // waits for the connection, and so for its log line
		t.Fatal(err)
	}
	<-served
	got := buf.String()
	if strings.Contains(got, "127.0.0.1") || strings.Contains(got, "from the request") ||
		!strings.Contains(got, "main_test.go:") {
		t.Fatalf("panic: %s", got)
	}
	buf.Reset()
	line := "http: TLS handshake error from 198.51.100.4:1234: EOF"
	srv.ErrorLog.Print(line)
	if got := buf.String(); strings.Contains(got, "198.51.100.4") || !strings.Contains(got, "withheld") {
		t.Fatal(got)
	}
}
