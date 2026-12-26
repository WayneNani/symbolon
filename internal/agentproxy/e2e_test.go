package agentproxy_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	stdsync "sync"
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

// syncBuffer is a goroutine-safe buffer for the proxy's stdout and log.
type syncBuffer struct {
	mu stdsync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// fakeAPI is an HTTPS API at example.com (the test certificate's name) that wants "token tok-123-not-a-secret" and echoes it.
func fakeAPI(t *testing.T) (*httptest.Server, *http.Transport) {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token tok-123-not-a-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "hello "+r.Header.Get("Authorization"))
	}))
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	up := agentproxy.DefaultUpstream(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ts.Listener.Addr().String())
	})
	up.TLSClientConfig.RootCAs = pool
	return ts, up
}

// TestEndToEnd: the agent's HTTP client talks to symbolon-proxy (Main) with a placeholder; the owner's device
// approves; the fake API receives the real token over TLS; the agent sees only the placeholder (spec/23 §6).
func TestEndToEnd(t *testing.T) {
	w := agentworld.New(t)
	w.Clock = uint64(time.Now().Unix())
	home := t.TempDir()
	platform := bytes.Repeat([]byte{0x31}, 32)
	if err := os.WriteFile(filepath.Join(home, "platform-secret"), platform, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "machine"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := w.NewAgentIn(sync.FileStore{Dir: filepath.Join(home, "machine")}, platform)
	sec := w.Secret("forgejo token", "tok-123-not-a-secret")
	a.Register("claude-ci", items.AgentSecret{Handle: "forgejo", Item: items.ID(sec), Hosts: []string{"example.com"},
		Allow: []items.AgentRule{{Methods: []string{"GET"}, Path: "/user"}}})
	_, up := fakeAPI(t)

	out, logbuf := &syncBuffer{}, &syncBuffer{}
	tokenFile := filepath.Join(t.TempDir(), "http_proxy")
	if err := os.WriteFile(tokenFile, []byte("old"), 0o644); err != nil { // a leftover of an earlier start
		t.Fatal(err)
	}
	started := make(chan string, 1)
	ctx, cancel := context.WithCancel(w.Ctx)
	done := make(chan int, 1)
	go func() {
		done <- agentproxy.Main(ctx, []string{"--home", home, "--listen", "127.0.0.1:0", "--secret",
			"forgejo@example.com", "--purpose", "e2e", "--token-file", tokenFile}, agentproxy.Env{Getenv: func(string) string { return "" },
			Stdout: out, Stderr: logbuf, Now: time.Now, Upstream: up, Poll: 5 * time.Millisecond,
			Started: func(addr string) { started <- addr },
			Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (agentclient.Transport, error) {
				return a.Session(), nil
			}})
	}()
	<-started
	// The token is in the file (0600, replacing what was there), never on stdout or in the log (PX-2).
	line, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(tokenFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode: %v %v", fi.Mode(), err)
	}
	m := regexp.MustCompile(`^http_proxy=(http://agent:([0-9a-f]{32})@\S+)\n$`).FindStringSubmatch(string(line))
	if m == nil || !strings.Contains(out.String(), "placeholder forgejo=symbolon://agent/forgejo") ||
		!strings.Contains(out.String(), "written to "+tokenFile) || strings.Contains(out.String(), "http socket") {
		t.Fatalf("token file %q, stdout %q", line, out.String())
	}
	if strings.Contains(out.String(), m[2]) || strings.Contains(logbuf.String(), m[2]) {
		t.Fatal("the proxy token reached stdout or the log")
	}
	pu, err := url.Parse(m[1])
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 20 * time.Second}

	type answer struct {
		code    int
		body    string
		confirm string
		err     error
	}
	res := make(chan answer, 1)
	go func() {
		req, _ := http.NewRequest("GET", "http://example.com/user", nil)
		req.Header.Set("Authorization", "token "+agentproxy.Placeholder("forgejo"))
		r, err := hc.Do(req)
		if err != nil {
			res <- answer{err: err}
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		res <- answer{code: r.StatusCode, body: string(b), confirm: r.Header.Get(agentproxy.ConfirmHeader)}
	}()
	var got answer
	var shown string // the confirmation code the device shows (AG-27)
	for decided := false; ; {
		select {
		case got = <-res:
		case <-time.After(5 * time.Millisecond):
			for _, v := range w.Views() {
				if v.Err == nil {
					shown = v.Request.ConfirmCode()
				}
			}
			// Decide only once the code was seen: a request that turns up between Views and DecideAll would be decided
			// unseen.
			if !decided && shown != "" && w.DecideAll(true) == 1 {
				decided = true
			}
			continue
		}
		break
	}
	if got.err != nil || got.code != 200 || got.body != "hello token "+agentproxy.Placeholder("forgejo") {
		t.Fatalf("answer: %+v", got)
	}
	// AG-27, PX-19: the code in the answer and in the log is the one the device showed; the start names the agent's
	// fingerprint.
	if shown == "" || got.confirm != "forgejo="+shown || !strings.Contains(logbuf.String(), `"confirm":"`+shown+`"`) ||
		!strings.Contains(logbuf.String(), `"fingerprint":"`+a.Machine.Identity().Fingerprint()+`"`) {
		t.Fatalf("confirm %q, shown %q, log %s", got.confirm, shown, logbuf.String())
	}
	// A host the proxy does not know: refused without asking.
	r, err := hc.Get("http://example.org/")
	if err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("other host: %v %v", r, err)
	}
	_ = r.Body.Close()
	// Outside the record's allow rules (AG-16, PX-13): refused within the window without asking again.
	del, _ := http.NewRequest("DELETE", "http://example.com/user", nil)
	del.Header.Set("Authorization", "token "+agentproxy.Placeholder("forgejo"))
	r, err = hc.Do(del)
	if err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("outside the rules: %v %v", r, err)
	}
	_ = r.Body.Close()
	if len(w.Views()) != 0 {
		t.Fatal("a request is still open")
	}
	// A connection the client dialed but never used counts as new, not idle, for the proxy's graceful shutdown for
	// five seconds; close the client's connections so the shutdown does not wait for it.
	hc.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d: %s", code, logbuf.String())
	}
	if _, err := os.Stat(tokenFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("token file left after exit", err)
	}
	if l := logbuf.String(); strings.Contains(l, "tok-123-not-a-secret") || strings.Contains(l, "symbolon://") ||
		!strings.Contains(l, `"outcome":"forwarded"`) || !strings.Contains(l, `"outcome":"denied"`) {
		t.Fatalf("log: %s", l)
	}
}

func TestMainFailures(t *testing.T) {
	w := agentworld.New(t)
	home := t.TempDir()
	platform := bytes.Repeat([]byte{0x31}, 32)
	if err := os.WriteFile(filepath.Join(home, "platform-secret"), platform, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "machine"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := w.NewAgentIn(sync.FileStore{Dir: filepath.Join(home, "machine")}, platform)
	noCert := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(noCert, []byte("nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	caFile := filepath.Join(t.TempDir(), "ok.pem")
	if err := os.WriteFile(caFile, pemOf(ts.Certificate()), 0o600); err != nil {
		t.Fatal(err)
	}
	dialErr := errors.New("dial failed")
	env := func(dial error, listen error) agentproxy.Env {
		return agentproxy.Env{Getenv: func(string) string { return "" }, Stdout: io.Discard, Stderr: io.Discard,
			Now: time.Now,
			Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (agentclient.Transport, error) {
				if dial != nil {
					return nil, dial
				}
				return a.Session(), nil
			},
			Listen: func(string) (net.Listener, error) { return nil, listen }}
	}
	// A proxy that listens but cannot write its token file stops (and closes the listener).
	listening := func() agentproxy.Env {
		e := env(nil, nil)
		e.Listen = func(string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
		return e
	}
	tokenFile := filepath.Join(t.TempDir(), "http_proxy")
	base := []string{"--home", home, "--secret", "forgejo@example.com", "--token-file", tokenFile}
	dirAsFile := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirAsFile, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(shortDir(t), "p", "ssh.sock")
	sshArgs := func(extra ...string) []string {
		return slices.Concat(base, []string{"--ssh", "web@web-01.example.org"}, extra)
	}
	for name, tc := range map[string]struct {
		args []string
		env  agentproxy.Env
		code int
	}{
		"help":            {[]string{"-h"}, env(nil, nil), 0},
		"bad flag":        {[]string{"--nope"}, env(nil, nil), 1},
		"no home":         {[]string{"--secret", "a@a.org"}, env(nil, nil), 1},
		"bad secret":      {[]string{"--home", home, "--secret", "a", "--token-file", tokenFile}, env(nil, nil), 1},
		"bad secret host": {[]string{"--home", home, "--secret", "a@localhost", "--token-file", tokenFile}, env(nil, nil), 1},
		"missing ca":      {append(base, "--server-ca", "/nonexistent"), env(nil, nil), 1},
		"empty ca":        {append(base, "--server-ca", noCert), env(nil, nil), 1},
		"no identity":     {[]string{"--home", t.TempDir(), "--secret", "a@a.org", "--token-file", tokenFile}, env(nil, nil), 1},
		"dial":            {base, env(dialErr, nil), 1},
		"no secrets":      {[]string{"--home", home, "--token-file", tokenFile}, env(nil, nil), 1},
		"listen":          {append(base, "--server-ca", caFile), env(nil, errors.New("busy")), 1},
		"bad broker":      {append(base, "--broker", "http://broker.example.org"), env(nil, nil), 1},
		"broker ca":       {append(base, "--broker", "https://broker.example.org", "--broker-ca", noCert), env(nil, nil), 1},
		"broker":          {append(base, "--broker", "https://broker.example.org", "--broker-ca", caFile), listening(), -1},
		"no token file":   {[]string{"--home", home, "--secret", "a@a.org"}, env(nil, nil), 1},
		"token dir":       {append(base, "--token-file", "/nonexistent/http_proxy"), listening(), 1},
		"token over dir":  {append(base, "--token-file", dirAsFile), listening(), 1},
		"bad ssh":         {append(base, "--ssh", "web", "--ssh-socket", sock), env(nil, nil), 1},
		"ssh no socket":   {append(base, "--ssh", "web@web-01.example.org"), env(nil, nil), 1},
		"socket no ssh":   {append(base, "--ssh-socket", sock), env(nil, nil), 1},
		"uid no socket":   {append(base, "--agent-uid", "1000"), env(nil, nil), 1},
		"bad uid":         {append(base, "--agent-uid", "x"), env(nil, nil), 1},
		"ssh listen":      {sshArgs("--ssh-socket", filepath.Join(dirAsFile, "x", "s.sock")), listening(), 1},
		"ssh token dir":   {sshArgs("--ssh-socket", sock, "--token-file", "/nonexistent/http_proxy"), listening(), 1},
		"ssh":             {sshArgs("--ssh-socket", sock, "--agent-uid", "65534"), listening(), -1},
		"http socket":     {append(base, "--http-socket", sock, "--agent-uid", "65534"), listening(), -1},
		"http listen":     {append(base, "--http-socket", filepath.Join(dirAsFile, "x", "s.sock")), listening(), 1},
	} {
		ctx := w.Ctx
		if tc.code < 0 { // starts and stops at once: the context is over
			c, cancel := context.WithCancel(w.Ctx)
			cancel()
			ctx, tc.code = c, 0
		}
		if code := agentproxy.Main(ctx, tc.args, tc.env); code != tc.code {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	// What the exit code does not show: the message names the bad --ssh.
	var stderr bytes.Buffer
	e := env(nil, nil)
	e.Stderr = &stderr
	if agentproxy.Main(w.Ctx, append(base, "--ssh", "web", "--ssh-socket", sock), e) != 1 ||
		!strings.Contains(stderr.String(), `--ssh "web"`) {
		t.Errorf("bad ssh: %s", stderr.String())
	}
	// A start that fails after listening closes the HTTP listener and the SSH socket.
	rec := &closeRec{}
	e = env(nil, nil)
	e.Listen = func(string) (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		rec.Listener = l
		return rec, err
	}
	if agentproxy.Main(w.Ctx, sshArgs("--ssh-socket", filepath.Join(dirAsFile, "x", "s.sock")), e) != 1 || !rec.closed {
		t.Error("the listener stays open after the SSH socket failed")
	}
	sock2 := filepath.Join(shortDir(t), "p", "ssh.sock")
	if agentproxy.Main(w.Ctx, sshArgs("--ssh-socket", sock2, "--token-file", "/nonexistent/http_proxy"), listening()) != 1 {
		t.Error("token file")
	}
	if c, err := net.Dial("unix", sock2); err == nil {
		_ = c.Close()
		t.Error("the SSH socket stays open after the token file failed")
	}
	// A listener that fails is an error, with and without SSH.
	failing := func() agentproxy.Env {
		e := env(nil, nil)
		e.Listen = func(string) (net.Listener, error) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			return failingListener{l}, err
		}
		return e
	}
	if code := agentproxy.Main(w.Ctx, base, failing()); code != 1 {
		t.Errorf("failing listener: exit %d", code)
	}
	if code := agentproxy.Main(w.Ctx, sshArgs("--ssh-socket", filepath.Join(shortDir(t), "p", "ssh.sock")),
		failing()); code != 1 {
		t.Errorf("failing listener with SSH: exit %d", code)
	}
}

// closeRec records whether the listener was closed.
type closeRec struct {
	net.Listener
	closed bool
}

func (c *closeRec) Close() error {
	c.closed = true
	return c.Listener.Close()
}

// failingListener fails every Accept.
type failingListener struct{ net.Listener }

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// shortDir returns a fresh directory with a short path (sockaddr_un limit).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "px")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}
