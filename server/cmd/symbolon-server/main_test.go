package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
		"insecure db":     base,
	} {
		if err := run(context.Background(), env(e), log, nil); err == nil {
			t.Errorf("%s: run succeeded", name)
		}
	}
}

func TestRunServes(t *testing.T) {
	db := testdb.New(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, env(map[string]string{"SYMBOLON_DATABASE_URL": db.AppURL, "SYMBOLON_ORIGIN": "https://vault.example.org",
			"SYMBOLON_INSECURE_DB": "true", "SYMBOLON_LISTEN_ADDR": "127.0.0.1:0", "SYMBOLON_TRUSTED_PROXIES": "127.0.0.1"}),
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
