package job

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/broker"
)

// platform is a fake token request endpoint: it checks the bearer and returns the audience it was asked for.
func platform(t *testing.T, status int, body func(aud string) string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "bearer req-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body(r.URL.Query().Get("audience")))
	}))
}

func getenv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestToken(t *testing.T) {
	srv := platform(t, 200, func(aud string) string { return `{"count":1,"value":"tok-` + aud + `"}` })
	defer srv.Close()
	ctx := context.Background()
	c := &Client{Getenv: getenv(map[string]string{EnvRequestURL: srv.URL + "/token?api-version=2.0",
		EnvRequestToken: "req-token"})}
	tok, err := c.Token(ctx, "https://broker.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "tok-https://broker.example.org" {
		t.Fatal(tok)
	}
	for name, c := range map[string]struct {
		env  map[string]string
		want string // the message after ErrPlatform's ("" for exactly ErrPlatform)
	}{
		"no url":        {map[string]string{EnvRequestToken: "req-token"}, ""},
		"no token":      {map[string]string{EnvRequestURL: srv.URL}, ""},
		"wrong token":   {map[string]string{EnvRequestURL: srv.URL, EnvRequestToken: "x"}, ": status 401"},
		"http remote":   {map[string]string{EnvRequestURL: "http://example.org/t", EnvRequestToken: "req-token"}, ": the request URL is neither https nor loopback http"},
		"other scheme":  {map[string]string{EnvRequestURL: "ftp://127.0.0.1/t", EnvRequestToken: "req-token"}, ": the request URL is neither https nor loopback http"},
		"scheme after":  {map[string]string{EnvRequestURL: "wss://127.0.0.1/t", EnvRequestToken: "req-token"}, ": the request URL is neither https nor loopback http"},
		"scheme before": {map[string]string{EnvRequestURL: "file://127.0.0.1/t", EnvRequestToken: "req-token"}, ": the request URL is neither https nor loopback http"},
		"bad url":       {map[string]string{EnvRequestURL: "http://%zz", EnvRequestToken: "req-token"}, ""},
		"https refused": {map[string]string{EnvRequestURL: "https://127.0.0.1:1/t", EnvRequestToken: "req-token"}, ": Get"},
	} {
		_, err := (&Client{Getenv: getenv(c.env)}).Token(ctx, "a")
		if !errors.Is(err, ErrPlatform) || !strings.HasPrefix(err.Error(), ErrPlatform.Error()+c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if c.want == "" && err.Error() != ErrPlatform.Error() {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Redirects are not followed.
	red := httptest.NewServer(http.RedirectHandler(srv.URL+"/token", http.StatusFound))
	defer red.Close()
	c = &Client{Getenv: getenv(map[string]string{EnvRequestURL: red.URL, EnvRequestToken: "req-token"})}
	if _, err := c.Token(ctx, "a"); !errors.Is(err, ErrPlatform) || !strings.Contains(err.Error(), "302") {
		t.Fatal(err)
	}
	// A response of exactly the limit is read.
	exact := `{"value":"` + strings.Repeat("a", maxTokenResponse-12) + `"}`
	s0 := platform(t, 200, func(string) string { return exact })
	c = &Client{Getenv: getenv(map[string]string{EnvRequestURL: s0.URL, EnvRequestToken: "req-token"})}
	if tok, err := c.Token(ctx, "a"); err != nil || len(tok) != maxTokenResponse-12 {
		t.Fatal(err)
	}
	s0.Close()
	for name, body := range map[string]string{"no value": `{}`, "not JSON": `{`,
		"too large": `{"value":"` + strings.Repeat("a", maxTokenResponse) + `"}`} {
		s := platform(t, 200, func(string) string { return body })
		c := &Client{Getenv: getenv(map[string]string{EnvRequestURL: s.URL, EnvRequestToken: "req-token"})}
		_, err := c.Token(ctx, "a")
		if want := map[string]string{"no value": "response without value", "not JSON": "response",
			"too large": "response too large"}[name]; err == nil || err.Error() != ErrPlatform.Error()+": "+want {
			t.Errorf("%s: %v", name, err)
		}
		s.Close()
	}
}

// fakeBroker answers exchanges with a fixed status and body; it records the request.
type fakeBroker struct {
	srv    *httptest.Server
	status int
	body   func(req broker.Request) []byte
	auth   string
	roots  *x509.CertPool
}

func newFakeBroker(t *testing.T) *fakeBroker {
	t.Helper()
	f := &fakeBroker{status: 200}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != broker.ExchangePath {
			http.NotFound(w, r)
			return
		}
		f.auth = r.Header.Get("Authorization")
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		var req broker.Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.WriteHeader(f.status)
		_, _ = w.Write(f.body(req))
	}))
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	f.roots = x509.NewCertPool()
	f.roots.AddCert(f.srv.Certificate())
	return f
}

// response builds a broker response; with ssh, the certificate certifies the job's key from the request.
func response(t *testing.T, mod func(r *broker.Response)) func(req broker.Request) []byte {
	return func(req broker.Request) []byte {
		r := &broker.Response{V: 1, ID: "00ff", Role: "deploy",
			Secrets: []broker.EnvSecret{{Env: "API_KEY", Value: "k-1\nline2"}},
			Postgres: &broker.PGCredential{Host: "db.example.org", Port: 5432, Database: "app",
				User: broker.RolePrefix + "0011223344556677", Password: "pw-1", SSLMode: "verify-full", ExpiresAt: 9}}
		if req.SSHPublicKey != "" {
			ca, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
			pub, _, err := crypto.ParseSSHAuthorizedKey(req.SSHPublicKey)
			if err != nil {
				t.Error(err)
			}
			cert, _ := ca.SignSSHCertificate(pub, crypto.SSHCertSpec{Type: "user", Principals: []string{"deploy"},
				ValidAfter: 1, ValidBefore: 2})
			r.SSH = &broker.SSHCert{Certificate: cert, Serial: 7, Principals: []string{"deploy"}, ValidBefore: 2}
		}
		if mod != nil {
			mod(r)
		}
		b, _ := json.Marshal(r)
		return b
	}
}

func TestExchange(t *testing.T) {
	f := newFakeBroker(t)
	f.body = response(t, nil)
	ctx := context.Background()
	c := &Client{Roots: f.roots}
	key := NewSSHKey()
	r, err := c.Exchange(ctx, f.srv.URL+"/", "the-token", "deploy", key)
	if err != nil {
		t.Fatal(err)
	}
	if f.auth != "Bearer the-token" || r.SSH == nil || r.Secrets[0].Value != "k-1\nline2" {
		t.Fatalf("%+v", r)
	}
	r, err = c.Exchange(ctx, f.srv.URL, "t", "deploy", nil)
	if err != nil || r.SSH != nil {
		t.Fatal(r, err)
	}
	// Refusals carry the broker's code (only of its alphabet).
	f.status = 403
	f.body = func(broker.Request) []byte { return []byte(`{"error":"forbidden"}`) }
	if _, err := c.Exchange(ctx, f.srv.URL, "t", "deploy", nil); !errors.Is(err, ErrBroker) ||
		!strings.Contains(err.Error(), "403 forbidden") {
		t.Fatal(err)
	}
	f.body = func(broker.Request) []byte { return []byte(`{"error":"<script>"}`) }
	if _, err := c.Exchange(ctx, f.srv.URL, "t", "deploy", nil); err == nil || strings.Contains(err.Error(), "script") {
		t.Fatal(err)
	}
	f.body = func(broker.Request) []byte { return []byte(`{"error":"` + strings.Repeat("a", 33) + `"}`) }
	if _, err := c.Exchange(ctx, f.srv.URL, "t", "deploy", nil); err == nil || strings.Contains(err.Error(), "aaaa") {
		t.Fatal(err)
	}
	// A response the job does not accept.
	f.status = 200
	f.body = response(t, func(r *broker.Response) { r.Secrets[0].Env = "LD_PRELOAD" })
	if _, err := c.Exchange(ctx, f.srv.URL, "t", "deploy", nil); !errors.Is(err, broker.ErrResponse) {
		t.Fatal(err)
	}
	for name, base := range map[string]string{"http": "http://" + f.srv.Listener.Addr().String(),
		"wss": "wss://" + f.srv.Listener.Addr().String(), "bad url": "https://%zz", "refused": "https://127.0.0.1:1"} {
		_, err := c.Exchange(ctx, base, "t", "deploy", nil)
		if !errors.Is(err, ErrBroker) {
			t.Errorf("%s: %v", name, err)
		}
		if name == "http" || name == "wss" {
			if !strings.Contains(err.Error(), "must be https") {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	// The longest code the job prints.
	f.status = 403
	f.body = func(broker.Request) []byte { return []byte(`{"error":"` + strings.Repeat("a", 32) + `"}`) }
	if _, err := c.Exchange(ctx, f.srv.URL, "t", "deploy", nil); err == nil || !strings.Contains(err.Error(), strings.Repeat("a", 32)) {
		t.Fatal(err)
	}
	// Without the broker's CA (system roots) the TLS handshake fails.
	if _, err := (&Client{}).Exchange(ctx, f.srv.URL, "t", "deploy", nil); !errors.Is(err, ErrBroker) {
		t.Fatal(err)
	}
}

func TestVars(t *testing.T) {
	r := &broker.Response{Secrets: []broker.EnvSecret{{Env: "A", Value: "1"}},
		Postgres: &broker.PGCredential{Host: "h", Port: 5432, Database: "d", User: "u", Password: "p",
			SSLMode: "verify-full"}}
	got := Vars(r)
	want := []Var{{"A", "1"}, {"PGHOST", "h"}, {"PGPORT", "5432"}, {"PGDATABASE", "d"}, {"PGUSER", "u"},
		{"PGPASSWORD", "p"}, {"PGSSLMODE", "verify-full"}}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatal(got[i])
		}
	}
	if len(Vars(&broker.Response{})) != 0 {
		t.Fatal("empty")
	}
	if s := (Var{"A", "secret"}).String(); s != "A="+crypto.Redacted {
		t.Fatal(s)
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriteGitHubEnv(t *testing.T) {
	var env, masks bytes.Buffer
	vars := []Var{{"A", "one"}, {"B", "two\n\nthree"}}
	if err := WriteGitHubEnv(&env, &masks, vars); err != nil {
		t.Fatal(err)
	}
	if masks.String() != "::add-mask::one\n::add-mask::two\n::add-mask::three\n" {
		t.Fatalf("%q", masks.String())
	}
	// Parse the file like the runner: NAME<<DELIM, lines, DELIM.
	lines := strings.Split(strings.TrimSuffix(env.String(), "\n"), "\n")
	got := map[string]string{}
	for i := 0; i < len(lines); {
		name, delim, found := strings.Cut(lines[i], "<<")
		if !found || !strings.HasPrefix(delim, "SYMBOLON_EOF_") || len(delim) != len("SYMBOLON_EOF_")+32 {
			t.Fatalf("line %q", lines[i])
		}
		j := i + 1
		for lines[j] != delim {
			j++
		}
		got[name] = strings.Join(lines[i+1:j], "\n")
		i = j + 1
	}
	if got["A"] != "one" || got["B"] != "two\n\nthree" {
		t.Fatal(got)
	}
	// A value holding a delimiter is impossible to guess; a fixed one can be checked through the error path.
	if err := WriteGitHubEnv(&env, failingWriter{}, vars); err == nil {
		t.Fatal("mask write")
	}
	if err := WriteGitHubEnv(failingWriter{}, &masks, vars); err == nil {
		t.Fatal("env write")
	}
	if err := WriteGitHubEnv(&env, &masks, []Var{{"A", "x SYMBOLON_EOF_"}}); err != nil {
		t.Fatal(err)
	}
}

// TestWriteGitHubEnvDelimiter: a value that contains the delimiter is refused.
func TestWriteGitHubEnvDelimiter(t *testing.T) {
	old := delimiterFunc
	defer func() { delimiterFunc = old }()
	delimiterFunc = func() string { return "SYMBOLON_EOF_fixed" }
	var env, masks bytes.Buffer
	if err := WriteGitHubEnv(&env, &masks, []Var{{"A", "x\nSYMBOLON_EOF_fixed\nB=evil"}}); !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
	if env.Len() != 0 || masks.Len() != 0 {
		t.Fatal("partial write")
	}
}

func TestDelimiter(t *testing.T) {
	if a, b := delimiter(), delimiter(); a == b {
		t.Fatal("repeated delimiter")
	}
}

func TestWriteSSH(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ssh")
	k := NewSSHKey()
	kp, cp, err := WriteSSH(dir, k, "ssh-ed25519-cert-v01@openssh.com AAAA")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{kp, cp} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatal(p, err)
		}
	}
	b, _ := os.ReadFile(kp)
	if parsed, err := crypto.ParseSSHPrivateKey(b, nil); err != nil || parsed.Fingerprint() != k.Fingerprint() {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatal(fi.Mode())
	}
	// A file where the directory should be; a directory where the key or the certificate should be.
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	if _, _, err := WriteSSH(f, k, "c"); err == nil || !strings.Contains(err.Error(), "mkdir") {
		t.Fatal(err)
	}
	d2 := t.TempDir()
	_ = os.Mkdir(filepath.Join(d2, KeyFile), 0o700)
	if _, _, err := WriteSSH(d2, k, "c"); err == nil {
		t.Fatal("dir as key")
	}
	d3 := t.TempDir()
	_ = os.Mkdir(filepath.Join(d3, CertFile), 0o700)
	if _, _, err := WriteSSH(d3, k, "c"); err == nil {
		t.Fatal("dir as cert")
	}
}
