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

// fakeAPI is an HTTPS API at example.com (the test certificate's name) that wants "token tok-123" and echoes it.
func fakeAPI(t *testing.T) (*httptest.Server, *http.Transport) {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token tok-123" {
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
	w.Clock = uint64(time.Now().Unix()) //nolint:gosec // G115: the device and the proxy share the real clock here
	home := t.TempDir()
	platform := bytes.Repeat([]byte{0x31}, 32)
	if err := os.WriteFile(filepath.Join(home, "platform-secret"), platform, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "machine"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := w.NewAgentIn(sync.FileStore{Dir: filepath.Join(home, "machine")}, platform)
	sec := w.Secret("forgejo token", "tok-123")
	a.Register("claude-ci", items.AgentSecret{Handle: "forgejo", Item: items.ID(sec), Hosts: []string{"example.com"}})
	_, up := fakeAPI(t)

	out, logbuf := &syncBuffer{}, &syncBuffer{}
	started := make(chan string, 1)
	ctx, cancel := context.WithCancel(w.Ctx)
	done := make(chan int, 1)
	go func() {
		done <- agentproxy.Main(ctx, []string{"--home", home, "--listen", "127.0.0.1:0", "--secret",
			"forgejo@example.com", "--purpose", "e2e"}, agentproxy.Env{Getenv: func(string) string { return "" },
			Stdout: out, Stderr: logbuf, Now: time.Now, Upstream: up, Poll: 5 * time.Millisecond,
			Started: func(addr string) { started <- addr },
			Dial: func(context.Context, string, *x509.CertPool, logs.ID, *machine.Identity) (agentclient.Transport, error) {
				return a.Session(), nil
			}})
	}()
	<-started
	m := regexp.MustCompile(`http_proxy=(\S+)`).FindStringSubmatch(out.String())
	if m == nil || !strings.Contains(out.String(), "placeholder forgejo=symbolon://agent/forgejo") {
		t.Fatalf("stdout: %q", out.String())
	}
	pu, err := url.Parse(m[1])
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 20 * time.Second}

	type answer struct {
		code int
		body string
		err  error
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
		res <- answer{code: r.StatusCode, body: string(b)}
	}()
	var got answer
	for decided := false; ; {
		select {
		case got = <-res:
		case <-time.After(5 * time.Millisecond):
			if !decided && w.DecideAll(true) == 1 {
				decided = true
			}
			continue
		}
		break
	}
	if got.err != nil || got.code != 200 || got.body != "hello token "+agentproxy.Placeholder("forgejo") {
		t.Fatalf("answer: %+v", got)
	}
	// A host the proxy does not know: refused without asking.
	r, err := hc.Get("http://example.org/")
	if err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("other host: %v %v", r, err)
	}
	_ = r.Body.Close()
	if len(w.Views()) != 0 {
		t.Fatal("a request is still open")
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d: %s", code, logbuf.String())
	}
	if l := logbuf.String(); strings.Contains(l, "tok-123") || strings.Contains(l, "symbolon://") ||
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
	base := []string{"--home", home, "--secret", "forgejo@example.com"}
	for name, tc := range map[string]struct {
		args []string
		env  agentproxy.Env
		code int
	}{
		"help":            {[]string{"-h"}, env(nil, nil), 0},
		"bad flag":        {[]string{"--nope"}, env(nil, nil), 1},
		"no home":         {[]string{"--secret", "a@a.org"}, env(nil, nil), 1},
		"bad secret":      {[]string{"--home", home, "--secret", "a"}, env(nil, nil), 1},
		"bad secret host": {[]string{"--home", home, "--secret", "a@localhost"}, env(nil, nil), 1},
		"missing ca":      {append(base, "--server-ca", "/nonexistent"), env(nil, nil), 1},
		"empty ca":        {append(base, "--server-ca", noCert), env(nil, nil), 1},
		"no identity":     {[]string{"--home", t.TempDir(), "--secret", "a@a.org"}, env(nil, nil), 1},
		"dial":            {base, env(dialErr, nil), 1},
		"no secrets":      {[]string{"--home", home}, env(nil, nil), 1},
		"listen":          {append(base, "--server-ca", caFile), env(nil, errors.New("busy")), 1},
	} {
		if code := agentproxy.Main(w.Ctx, tc.args, tc.env); code != tc.code {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
