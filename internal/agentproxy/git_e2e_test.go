package agentproxy_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/agentclient"
	"github.com/WayneNani/symbolon/internal/agentproxy"
	"github.com/WayneNani/symbolon/testing/harness/agentworld"
)

const gitToken = "ghs_0123456789-not-a-secret"

// gitHost is a stand-in for github.com and api.github.com at example.com: git's smart HTTP protocol (git http-backend)
// for Basic x-access-token:TOKEN and an API for "token TOKEN".
func gitHost(t *testing.T, git, repos string) http.RoundTripper {
	t.Helper()
	backend := &cgi.Handler{Path: git, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + repos, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=agent"}}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "token "+gitToken {
			_, _ = io.WriteString(w, r.Method+" "+r.Host+r.URL.Path)
			return
		}
		if u, p, _ := r.BasicAuth(); u != "x-access-token" || p != gitToken {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.ContentLength < 0 { // net/http/cgi takes no chunked body, which git sends for a large pack
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "body", http.StatusBadRequest)
				return
			}
			r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	up := agentproxy.DefaultUpstream(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ts.Listener.Addr().String())
	})
	up.TLSClientConfig.RootCAs = x509.NewCertPool()
	up.TLSClientConfig.RootCAs.AddCert(ts.Certificate())
	return up
}

// TestGitThroughProxy: the real git clones and pushes over https:// remotes that its configuration sends through the
// proxy, and a tool that speaks HTTP to a unix socket (gh, PX-20) uses the same approval; both hold only the
// placeholder (docs/agents.md, "GitHub").
func TestGitThroughProxy(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "gitconfig")
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_GLOBAL=" + config, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0", "LC_ALL=C"}
	run := func(args ...string) string {
		t.Helper()
		c := exec.CommandContext(t.Context(), git, args...)
		c.Env, c.Dir = env, dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", args[0], err, out)
		}
		return string(out)
	}
	if err := os.WriteFile(config, []byte(`[user]
	name = Agent
	email = agent@example.com
[init]
	defaultBranch = main
[url "http://example.com/"]
	insteadOf = https://example.com/
[credential "http://example.com"]
	helper = "!f() { echo username=x-access-token; echo password=symbolon://agent/github; }; f"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	run("init", "-q", "--bare", "repos/project.git")

	w := agentworld.New(t)
	w.Clock = uint64(time.Now().Unix())
	home := filepath.Join(dir, "proxy")
	platform := bytes.Repeat([]byte{0x31}, 32)
	if err := os.MkdirAll(filepath.Join(home, "machine"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "platform-secret"), platform, 0o600); err != nil {
		t.Fatal(err)
	}
	a := w.NewAgentIn(sync.FileStore{Dir: filepath.Join(home, "machine")}, platform)
	sec := w.Secret("github token", gitToken)
	a.Register("claude", items.AgentSecret{Handle: "github", Item: items.ID(sec), Hosts: []string{"api.example.com", "example.com"},
		Window: items.MaxAgentWindow})

	socket := filepath.Join(shortDir(t), "p", "http.sock")
	tokenFile := filepath.Join(dir, "http_proxy")
	out, logbuf := &syncBuffer{}, &syncBuffer{}
	started := make(chan string, 1)
	ctx, cancel := context.WithCancel(w.Ctx)
	done := make(chan int, 1)
	go func() {
		done <- agentproxy.Main(ctx, []string{"--home", home, "--listen", "127.0.0.1:0", "--secret",
			"github@example.com,api.example.com", "--window", "12h", "--token-file", tokenFile, "--http-socket", socket},
			agentproxy.Env{Getenv: func(string) string { return "" }, Stdout: out, Stderr: logbuf, Now: time.Now,
				Upstream: gitHost(t, git, filepath.Join(dir, "repos")), Poll: 5 * time.Millisecond, ConfirmEvery: 20 * time.Millisecond,
				Started: func(addr string) { started <- addr },
				Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (agentclient.Transport, error) {
					return a.Session(), nil
				}})
	}()
	select {
	case <-started:
	case code := <-done:
		t.Fatalf("exit %d: %s", code, logbuf.String())
	}
	if !strings.Contains(out.String(), "http socket "+socket) {
		t.Fatalf("stdout %q", out.String())
	}
	line, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	env = append(env, strings.TrimSpace(string(line)))

	// The owner approves the first request; clone, push and the API call below share its window.
	approved, stop := make(chan int, 1), make(chan struct{})
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				approved <- n
				return
			case <-time.After(5 * time.Millisecond):
				n += w.DecideAll(true)
			}
		}
	}()
	run("clone", "-q", "https://example.com/project.git", "work")
	// More than http.postBuffer (1 MiB): git sends the pack chunked, after a probe.
	if err := os.WriteFile(filepath.Join(dir, "work", "f"), incompressible(3<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	run("-C", "work", "add", "f")
	run("-C", "work", "commit", "-q", "-m", "from the agent")
	run("-C", "work", "push", "-q", "origin", "HEAD:main")
	if got, want := run("-C", "repos/project.git", "rev-parse", "main"), run("-C", "work", "rev-parse", "HEAD"); got != want {
		t.Fatalf("pushed %q, want %q", got, want)
	}
	run("clone", "-q", "https://example.com/project.git", "again")

	// gh dials the socket where it would open a TLS connection, and writes plain HTTP in origin form.
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}
	gh := &http.Client{Transport: &http.Transport{DialTLSContext: dial, DialContext: dial, DisableKeepAlives: true}}
	user := func() (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/user", nil)
		req.Header.Set("Authorization", "token "+agentproxy.Placeholder("github"))
		res, err := gh.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		return res.StatusCode, string(body)
	}
	if code, body := user(); body != "GET api.example.com/user" {
		t.Fatalf("over the socket: %d %s", code, body)
	}

	close(stop)
	if n := <-approved; n != 1 {
		t.Errorf("%d approvals, want 1", n)
	}
	// Revoking the agent ends the approval long before its window does (PX-21).
	w.Srv.RevokeAgent(a.ID())
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(logbuf.String(), "approval dropped"); {
		if time.Now().After(deadline) {
			t.Fatal("the approval outlives the revoked agent")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if code, body := user(); code != http.StatusBadGateway {
		t.Errorf("after the revocation: %d %s", code, body)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d: %s", code, logbuf.String())
	}
	if strings.Contains(logbuf.String(), gitToken) {
		t.Error("the token is in the log")
	}
	if _, err := os.Stat(socket); err == nil {
		t.Error("the socket is left after the exit")
	}
}

// incompressible returns n bytes that deflate does not shrink (a xorshift sequence).
func incompressible(n int) []byte {
	b := make([]byte, n)
	x := uint64(88172645463325252)
	for i := range b {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = byte(x >> 32)
	}
	return b
}
