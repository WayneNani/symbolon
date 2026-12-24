package versions

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

const (
	envRun = "SYMBOLON_TEST_VERSIONS" // "1": run the tests of this package
	envOld = "SYMBOLON_VERSIONS_BIN"  // the matrix: a directory with the programs of each old state, <state>/<program>

	// host is the server's name in every frozen data directory. It resolves nowhere: the clients reach it through the
	// proxy of a front (HTTPS_PROXY).
	host   = "versions.symbolon.test"
	origin = "https://" + host

	timeout = 60 * time.Second // of one command
)

// programs is a directory with the programs of one state.
type programs struct {
	name string // the state, "current" for this tree
	dir  string
}

func (p programs) path(program string) string { return filepath.Join(p.dir, program) }

var (
	buildOnce sync.Once
	built     programs
	errBuild  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if built.dir != "" {
		_ = os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

// current builds the programs of this tree, once for all tests.
func current(t *testing.T) programs {
	t.Helper()
	if os.Getenv(envRun) != "1" {
		t.Skip(envRun + " is not 1; skipping the version tests (make test-versions)")
	}
	if os.Getenv(testdb.EnvURL) == "" {
		t.Fatal(testdb.EnvURL + " is not set")
	}
	buildOnce.Do(func() {
		built.name = "current"
		if built.dir, errBuild = os.MkdirTemp("", "symbolon-versions-"); errBuild != nil {
			return
		}
		const module = "github.com/WayneNani/symbolon/"
		out, err := exec.Command("go", "build", "-o", built.dir+"/", module+"cmd/symbolon",
			module+"server/cmd/symbolon-server", module+"server/cmd/symbolon-admin",
			module+"server/internal/e2e/versions/appdriver").CombinedOutput()
		if err != nil {
			errBuild = fmt.Errorf("%w\n%s", err, out)
		}
	})
	ok(t, errBuild)
	return built
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// buffer is a bytes.Buffer that a process writes while the test reads it.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// proc is one running program.
type proc struct {
	t        *testing.T
	what     string
	cmd      *exec.Cmd
	in       io.WriteCloser
	out, err buffer
	done     chan struct{}
}

// start runs a program with exactly the given environment (plus PATH).
func start(t *testing.T, environ []string, path string, args ...string) *proc {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	if filepath.Base(path) == "symbolon-server" {
		cancel()
		ctx, cancel = context.WithCancel(t.Context())
	}
	p := &proc{t: t, what: filepath.Base(path) + " " + strings.Join(args, " "), done: make(chan struct{})}
	p.cmd = exec.CommandContext(ctx, path, args...)
	p.cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, environ...)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.err
	var err error
	p.in, err = p.cmd.StdinPipe()
	ok(t, err)
	ok(t, p.cmd.Start())
	go func() {
		_ = p.cmd.Wait()
		cancel()
		close(p.done)
	}()
	t.Cleanup(func() {
		cancel()
		<-p.done
	})
	return p
}

// say types a line.
func (p *proc) say(line string) {
	p.t.Helper()
	_, err := io.WriteString(p.in, line+"\n")
	ok(p.t, err)
}

// expect waits until stdout matches re and returns the first group (or the whole match).
func (p *proc) expect(re string) string {
	p.t.Helper()
	m := p.await(re)
	if m == nil {
		p.t.Fatalf("%s: no %q\nstdout: %s\nstderr: %s", p.what, re, &p.out, &p.err)
	}
	return m[len(m)-1]
}

// await is expect that returns nil when the program ends without a match.
func (p *proc) await(re string) []string {
	r := regexp.MustCompile(re)
	for {
		ended := false
		select {
		case <-p.done:
			ended = true
		case <-time.After(5 * time.Millisecond):
		}
		if m := r.FindStringSubmatch(p.out.String()); m != nil {
			return m
		}
		if ended {
			return nil
		}
	}
}

// wait ends the input and waits for the end of the program.
func (p *proc) wait() result {
	_ = p.in.Close()
	<-p.done
	return result{what: p.what, out: p.out.String(), err: p.err.String(), code: p.cmd.ProcessState.ExitCode()}
}

// result is a program that ended.
type result struct {
	what, out, err string
	code           int
}

func (r result) String() string {
	return fmt.Sprintf("%s: exit %d\nstdout: %s\nstderr: %s", r.what, r.code, r.out, r.err)
}

// front is what stands before a server: the TLS end of the server's name with a fresh certificate and the proxy
// through which the clients reach it. It also is where the tests count and break requests.
type front struct {
	t       *testing.T
	proxy   string // URL for HTTPS_PROXY
	roots   string // PEM file for SSL_CERT_FILE
	backend atomic.Pointer[url.URL]
	mu      sync.Mutex
	count   int                                                      // the requests since the last watch
	hook    func(n int, w http.ResponseWriter, r *http.Request) bool // true: answered the n-th request (from 1)
}

func newFront(t *testing.T) *front {
	t.Helper()
	f := &front{t: t, roots: filepath.Join(t.TempDir(), "roots.pem")}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	ok(t, err)
	ok(t, os.WriteFile(f.roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	proxy := httptest.NewServer(tunnel(srv.Listener.Addr().String()))
	t.Cleanup(proxy.Close)
	f.proxy = proxy.URL
	return f
}

// tunnel is an HTTP proxy that connects every CONNECT for the server's name to addr.
func tunnel(addr string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != host+":443" {
			http.Error(w, "unexpected request", http.StatusForbidden)
			return
		}
		up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", addr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		down, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n")
		go func() {
			_, _ = io.Copy(up, buf)
			_ = up.Close()
		}()
		_, _ = io.Copy(down, up)
		_ = down.Close()
	})
}

// address numbers the client addresses of every front.
var address atomic.Uint32

func (f *front) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.count++
	n, hook := f.count, f.hook
	f.mu.Unlock()
	if hook != nil && hook(n, w, r) {
		return
	}
	to := f.backend.Load()
	if to == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	(&httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(to)
		// The server's rate limits count per client address: every request comes from another one.
		a := address.Add(1)
		p.Out.Header.Set("X-Forwarded-For", fmt.Sprintf("10.%d.%d.%d", a>>16&0xff, a>>8&0xff, a&0xff))
	}}).ServeHTTP(w, r)
}

// watch counts the requests from now on; hook may answer them.
func (f *front) watch(hook func(n int, w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.count, f.hook = 0, hook
}

// world is a server of one state over a database, behind a front.
type world struct {
	t     *testing.T
	front *front
	db    database
	srv   *proc
}

func newWorld(t *testing.T, db database) *world {
	t.Helper()
	return &world{t: t, front: newFront(t), db: db}
}

// fork is the same server behind a front of its own, for a parallel test.
func (w *world) fork(t *testing.T) *world {
	t.Helper()
	f := newWorld(t, w.db)
	f.front.backend.Store(w.front.backend.Load())
	return f
}

// serve migrates the database with the programs of p and runs their server; a server that runs already ends first.
func (w *world) serve(p programs) {
	w.t.Helper()
	w.stop()
	w.admin(p, "migrate")
	w.run(p)
}

func (w *world) stop() {
	if w.srv != nil {
		w.front.backend.Store(nil)
		_ = w.srv.cmd.Process.Kill()
		<-w.srv.done
		w.srv = nil
	}
}

func (w *world) startServer(p programs, addr string) *proc {
	w.t.Helper()
	return start(w.t, []string{"SYMBOLON_DATABASE_URL=" + w.db.app, "SYMBOLON_ORIGIN=" + origin, "SYMBOLON_LISTEN_ADDR=" + addr,
		"SYMBOLON_INSECURE_DB=true", "SYMBOLON_TRUSTED_PROXIES=127.0.0.1/32"}, p.path("symbolon-server"))
}

// notStarted: the server of p refuses a database that symbolon-admin has not migrated yet.
func (w *world) notStarted(p programs) {
	w.t.Helper()
	r := w.startServer(p, "127.0.0.1:0").wait()
	if r.code != 1 || !strings.Contains(r.err, "run symbolon-admin migrate") {
		w.t.Fatalf("the server started or did not say why: %v", r)
	}
}

// run starts the server of p on a free port and waits until it answers.
func (w *world) run(p programs) {
	w.t.Helper()
	l, err := (&net.ListenConfig{}).Listen(w.t.Context(), "tcp", "127.0.0.1:0")
	ok(w.t, err)
	addr := l.Addr().String()
	ok(w.t, l.Close())
	w.srv = w.startServer(p, addr)
	for {
		req, err := http.NewRequestWithContext(w.t.Context(), http.MethodGet, "http://"+addr+"/healthz", http.NoBody)
		ok(w.t, err)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-w.srv.done:
			w.t.Fatalf("the server of %s does not start: %s%s", p.name, &w.srv.out, &w.srv.err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	w.front.backend.Store(&url.URL{Scheme: "http", Host: addr})
}

// admin runs symbolon-admin of p and returns its output.
func (w *world) admin(p programs, args ...string) string {
	w.t.Helper()
	r := w.adminResult(p, args...)
	if r.code != 0 {
		w.t.Fatal(r)
	}
	return r.out
}

func (w *world) adminResult(p programs, args ...string) result {
	w.t.Helper()
	return start(w.t, []string{"SYMBOLON_MIGRATE_DATABASE_URL=" + w.db.owner, "SYMBOLON_INSECURE_DB=true"},
		p.path("symbolon-admin"), args...).wait()
}

// client is one data directory used with the programs of one state.
type client struct {
	w   *world
	p   programs
	dir string
}

func (w *world) client(p programs, dir string) *client { return &client{w: w, p: p, dir: dir} }

func (c *client) environ() []string {
	return []string{"HTTPS_PROXY=" + c.w.front.proxy, "SSL_CERT_FILE=" + c.w.front.roots, "SYMBOLON_HOME=" + c.dir,
		"HOME=" + c.dir}
}

// start runs symbolon.
func (c *client) start(args ...string) *proc {
	c.w.t.Helper()
	return start(c.w.t, c.environ(), c.p.path("symbolon"), args...)
}

// run runs symbolon with the given input to its end.
func (c *client) run(stdin string, args ...string) result {
	c.w.t.Helper()
	p := c.start(args...)
	_, _ = io.WriteString(p.in, stdin)
	return p.wait()
}

// must is run that has to succeed without a rollback, fork or key alarm; it returns stdout.
func (c *client) must(stdin string, args ...string) string {
	c.w.t.Helper()
	r := c.run(stdin, args...)
	if r.code != 0 || strings.Contains(r.err, "SECURITY") {
		c.w.t.Fatalf("%s: %v", c.p.name, r)
	}
	return r.out
}

// startApp runs the app's backend.
func (c *client) startApp(args ...string) *proc {
	c.w.t.Helper()
	return start(c.w.t, c.environ(), c.p.path("appdriver"), append([]string{c.dir}, args...)...)
}

// appAnswer is the answer of appdriver.
type appAnswer struct {
	Error string `json:"error"`
	Sync  struct {
		State        string   `json:"state"`
		Problem      *string  `json:"problem"`
		Device       string   `json:"device"`
		FailedVaults []string `json:"failedVaults"`
		LocalCopy    bool     `json:"localCopy"`
	} `json:"sync"`
	Vaults []string            `json:"vaults"`
	Items  map[string][]string `json:"items"`
}

// app runs a command of the app's backend that has to succeed online, with every vault synced.
func (c *client) app(args ...string) appAnswer {
	c.w.t.Helper()
	a := c.appResult(c.startApp(args...).wait())
	if a.Error != "" || a.Sync.State != "ok" || a.Sync.LocalCopy || len(a.Sync.FailedVaults) > 0 {
		c.w.t.Fatalf("%s: app %v: %+v", c.p.name, args, a)
	}
	return a
}

func (c *client) appResult(r result) appAnswer {
	c.w.t.Helper()
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	var a appAnswer
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &a); err != nil {
		c.w.t.Fatalf("%s: %v\n%v", c.p.name, err, r)
	}
	return a
}
