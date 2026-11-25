package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/broker"
	"github.com/WayneNani/symbolon/internal/broker/job"
)

// brokerFakes are a token request endpoint of the platform and a broker over TLS (its CA in a file).
type brokerFakes struct {
	platform, broker *httptest.Server
	ca               string
	status           int
	ssh              bool
	audience         string
}

func newBrokerFakes(t *testing.T) *brokerFakes {
	t.Helper()
	f := &brokerFakes{status: 200}
	f.platform = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.audience = r.URL.Query().Get("audience")
		_, _ = io.WriteString(w, `{"value":"the-id-token"}`)
	}))
	t.Cleanup(f.platform.Close)
	f.broker = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req broker.Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.Header.Get("Authorization") != "Bearer the-id-token" {
			w.WriteHeader(401)
			return
		}
		resp := &broker.Response{V: 1, ID: "00ff", Role: req.Role,
			Secrets: []broker.EnvSecret{{Env: "API_KEY", Value: "k-1"}},
			Postgres: &broker.PGCredential{Host: "db.example.org", Port: 5432, Database: "app",
				User: broker.RolePrefix + "0011223344556677", Password: "pw-1", SSLMode: "verify-full", ExpiresAt: 9}}
		if req.SSHPublicKey != "" && f.ssh {
			ca, _ := crypto.GenerateSSHKey(crypto.SSHKindEd25519)
			pub, _, _ := crypto.ParseSSHAuthorizedKey(req.SSHPublicKey)
			cert, _ := ca.SignSSHCertificate(pub, crypto.SSHCertSpec{Type: "user", Principals: []string{"deploy"},
				ValidAfter: 1, ValidBefore: 2})
			resp.SSH = &broker.SSHCert{Certificate: cert, Serial: 7, Principals: []string{"deploy"}, ValidBefore: 2}
		}
		w.WriteHeader(f.status)
		b, _ := json.Marshal(resp)
		_, _ = w.Write(b)
	}))
	f.broker.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.broker.StartTLS()
	t.Cleanup(f.broker.Close)
	f.ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(f.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE",
		Bytes: f.broker.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// brokerCLI runs the CLI in a CI job with the platform's variables.
type brokerCLI struct {
	vars  map[string]string
	execs []execCall
}

func (b *brokerCLI) run(args ...string) result {
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	e := &env{stdin: strings.NewReader(""), stdout: out, stderr: errb,
		getenv: func(k string) string { return b.vars[k] }, now: time.Now,
		exec: func(_ context.Context, _ *env, name string, args, environ []string) (int, error) {
			b.execs = append(b.execs, execCall{name, args, environ})
			if name == "fail" {
				return 4, nil
			}
			if name == "missing" {
				return 127, errors.New("exec: not found")
			}
			return 0, nil
		},
		environ: func() []string { return []string{"HOME=/home/runner", "API_KEY=outer", "PGHOST=outer"} }}
	code := run(context.Background(), args, e)
	return result{out: out.String(), err: errb.String(), code: code}
}

func TestBrokerRun(t *testing.T) {
	f := newBrokerFakes(t)
	c := &brokerCLI{vars: map[string]string{job.EnvRequestURL: f.platform.URL + "/t?x=1",
		job.EnvRequestToken: "req"}}
	r := c.run("broker", "run", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--", "make", "deploy")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if f.audience != f.broker.URL {
		t.Fatal(f.audience)
	}
	x := c.execs[0]
	if x.name != "make" || !slices.Equal(x.args, []string{"deploy"}) {
		t.Fatal(x)
	}
	for _, kv := range []string{"API_KEY=k-1", "PGHOST=db.example.org", "PGPASSWORD=pw-1", "PGSSLMODE=verify-full",
		"HOME=/home/runner"} {
		if !slices.Contains(x.environ, kv) {
			t.Errorf("environment lacks %s: %v", kv, x.environ)
		}
	}
	if slices.Contains(x.environ, "API_KEY=outer") || slices.Contains(x.environ, "PGHOST=outer") {
		t.Fatal("inherited value kept")
	}
	if strings.Contains(r.err+r.out, "k-1") || strings.Contains(r.err+r.out, "pw-1") {
		t.Fatal("value printed")
	}
	// The child's exit code, an exec failure, an explicit audience.
	if r := c.run("broker", "run", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--audience", "aud",
		"--", "fail"); r.code != 4 || f.audience != "aud" {
		t.Fatal(r)
	}
	if r := c.run("broker", "run", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--", "missing"); r.code != 1 {
		t.Fatal(r)
	}
	// SSH: the key and certificate are written; a role without a certificate is an error with --ssh.
	dir := filepath.Join(t.TempDir(), "ssh")
	f.ssh = true
	r = c.run("broker", "run", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--ssh", dir, "--", "ssh", "x")
	if r.code != 0 || !strings.Contains(r.err, "serial 7") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if _, err := os.Stat(filepath.Join(dir, job.CertFile)); err != nil {
		t.Fatal(err)
	}
	f.ssh = false
	if r := c.run("broker", "run", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--ssh", dir, "--",
		"x"); r.code != 1 || !strings.Contains(r.err, "no SSH certificate") {
		t.Fatal(r)
	}
	file := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file, nil, 0o600)
	f.ssh = true
	if r := c.run("broker", "run", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--ssh", file, "--",
		"x"); r.code != 1 {
		t.Fatal(r)
	}
}

func TestBrokerExport(t *testing.T) {
	f := newBrokerFakes(t)
	envFile := filepath.Join(t.TempDir(), "github_env")
	c := &brokerCLI{vars: map[string]string{job.EnvRequestURL: f.platform.URL, job.EnvRequestToken: "req",
		job.EnvGitHubEnv: envFile}}
	r := c.run("broker", "export", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca)
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if !strings.Contains(r.out, "::add-mask::k-1\n") || !strings.Contains(r.out, "::add-mask::pw-1\n") {
		t.Fatal(r.out)
	}
	b, err := os.ReadFile(envFile)
	if err != nil || !strings.Contains(string(b), "API_KEY<<SYMBOLON_EOF_") || !strings.Contains(string(b), "\nk-1\n") {
		t.Fatal(string(b), err)
	}
	// --env-file wins; without any file it is an error; an unwritable file fails.
	other := filepath.Join(t.TempDir(), "other")
	if r := c.run("broker", "export", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--env-file",
		other); r.code != 0 {
		t.Fatal(r)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal(err)
	}
	delete(c.vars, job.EnvGitHubEnv)
	if r := c.run("broker", "export", "--url", f.broker.URL, "--role", "deploy"); r.code != 1 ||
		!strings.Contains(r.err, "GITHUB_ENV") {
		t.Fatal(r)
	}
	if r := c.run("broker", "export", "--url", f.broker.URL, "--role", "deploy", "--ca", f.ca, "--env-file",
		t.TempDir()); r.code != 1 {
		t.Fatal(r)
	}
}

func TestBrokerUsage(t *testing.T) {
	f := newBrokerFakes(t)
	c := &brokerCLI{vars: map[string]string{job.EnvRequestURL: f.platform.URL, job.EnvRequestToken: "req"}}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("x"), 0o600)
	big := filepath.Join(t.TempDir(), "big.pem")
	_ = os.WriteFile(big, make([]byte, maxBrokerCA+1), 0o600)
	for _, c2 := range []struct {
		args []string
		code int
	}{
		{[]string{"broker"}, 2},
		{[]string{"broker", "x"}, 2},
		{[]string{"broker", "run", "--role", "r", "--", "x"}, 2},
		{[]string{"broker", "run", "--url", "https://b", "--", "x"}, 2},
		{[]string{"broker", "run", "--url", "https://b", "--role", "r"}, 2},
		{[]string{"broker", "run", "--url", "https://b", "--role", "r", "--"}, 2},
		{[]string{"broker", "run", "--url", "https://b", "--role", "r", "extra", "--", "x"}, 2},
		{[]string{"broker", "run", "--bogus"}, 2},
		{[]string{"broker", "export", "--url", "https://b", "--role", "r", "extra"}, 2},
		{[]string{"broker", "export", "--bogus"}, 2},
		{[]string{"broker", "run", "--url", f.broker.URL, "--role", "r", "--ca", bad, "--", "x"}, 1},
		{[]string{"broker", "run", "--url", f.broker.URL, "--role", "r", "--ca", big, "--", "x"}, 1},
		{[]string{"broker", "run", "--url", f.broker.URL, "--role", "r", "--ca", "/nope", "--", "x"}, 1},
		{[]string{"broker", "run", "--url", f.broker.URL, "--role", "r", "--", "x"}, 1}, // system roots
	} {
		if r := c.run(c2.args...); r.code != c2.code {
			t.Errorf("%v: %d %s", c2.args, r.code, r.err)
		}
	}
	// Without the platform's variables there is no token; a refusing broker.
	if r := (&brokerCLI{}).run("broker", "run", "--url", f.broker.URL, "--role", "r", "--ca", f.ca, "--", "x"); r.code != 1 ||
		!strings.Contains(r.err, "id-token") {
		t.Fatal(r)
	}
	f.status = 403
	if r := c.run("broker", "run", "--url", f.broker.URL, "--role", "r", "--ca", f.ca, "--", "x"); r.code != 1 {
		t.Fatal(r)
	}
}
