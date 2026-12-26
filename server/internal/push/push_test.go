package push

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

func TestParseOrigins(t *testing.T) {
	got, err := ParseOrigins(" https://ntfy.example.org , ,https://NTFY.example.org:443,https://push.example.org:8443")
	if err != nil || len(got) != 2 || got[0] != "https://ntfy.example.org" || got[1] != "https://push.example.org:8443" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := ParseOrigins(""); err != nil || got != nil {
		t.Fatalf("empty: %q %v", got, err)
	}
	for _, bad := range []string{"http://ntfy.example.org", "https://ntfy.example.org/", "https://ntfy.example.org/up",
		"https://ntfy.example.org?x", "https://u@ntfy.example.org", "https://ntfy.example.org#f", "https:opaque",
		"https://", "https://ntfy.example.org:", "ntfy.example.org", "https://ntfy.example.org:%zz", "%zz"} {
		if _, err := ParseOrigins(bad); !errors.Is(err, ErrOrigin) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// TestCheckEndpoint: only https URLs of an allowed origin, without user info or fragment, at most 1000 bytes (NT-8).
func TestCheckEndpoint(t *testing.T) {
	origins := []string{"https://ntfy.example.org", "https://push.example.org:8443"}
	long := "https://ntfy.example.org/" + strings.Repeat("a", MaxEndpoint-len("https://ntfy.example.org/"))
	for _, ok := range []string{"https://ntfy.example.org/upAbC?up=1", "https://NTFY.example.org:443/up",
		"https://push.example.org:8443/x", "https://ntfy.example.org", long} {
		if err := CheckEndpoint(ok, origins); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		long + "a", "http://ntfy.example.org/up", "https://ntfy.example.org.evil.example/up",
		"https://ntfy.example.org:8443/up", "https://push.example.org/up", "https://user:pw@ntfy.example.org/up",
		"https://ntfy.example.org/up#x", "https://ntfy.example.org/up#", "https://127.0.0.1/up", "https://[::1]/up",
		"https://ntfy.example.org:/up", "https:ntfy.example.org", "//ntfy.example.org/up", "https://%zz/up", "",
		"https://ntfy.example.org\n/up",
	} {
		if err := CheckEndpoint(bad, origins); !errors.Is(err, ErrEndpoint) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPublic(t *testing.T) {
	for _, a := range []string{"93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "1.1.1.1", "::ffff:8.8.8.8"} {
		if !Public(netip.MustParseAddr(a)) {
			t.Errorf("%s not public", a)
		}
	}
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "0.1.2.3", "255.255.255.255", "224.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
		"240.0.0.1", "192.0.0.8", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1",
		"64:ff9b::a00:1", "64:ff9b:1::1", "2002:a00:1::1", "2001::1", "100::1", "fec0::1", "::ffff:127.0.0.1",
		"::ffff:10.0.0.1"} {
		if Public(netip.MustParseAddr(a)) {
			t.Errorf("%s public", a)
		}
	}
}

// TestDialRefusesPrivate: the dialer checks the resolved address, so a host that resolves to loopback is refused
// unless the operator allows private addresses (NT-17).
func TestDialRefusesPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := NewClient(false, nil)
	_, err := c.Get("http://localhost:" + u.Port())
	if !errors.Is(err, ErrAddress) {
		t.Fatalf("localhost: %v", err)
	}
	res, err := NewClient(true, nil).Get(srv.URL)
	if err != nil {
		t.Fatalf("allowed private: %v", err)
	}
	_ = res.Body.Close()
	if err := control(false)("tcp", "not an address", nil); !errors.Is(err, ErrAddress) {
		t.Fatalf("unparsable address: %v", err)
	}
	if err := control(false)("tcp", "93.184.215.14:443", nil); err != nil {
		t.Fatalf("public address: %v", err)
	}
	if tr := c.Transport.(*http.Transport); tr.Proxy != nil || tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Fatal("proxy or old TLS")
	}
}

// fakeStore hands out fixed targets and records outcomes.
type fakeStore struct {
	mu       sync.Mutex
	targets  []store.PushTarget
	claimErr error
	resErr   error
	results  map[store.ID]string
	retry    map[store.ID]time.Duration
	limit    int
}

func (f *fakeStore) ClaimPush(_ context.Context, _, _ time.Duration, limit int) ([]store.PushTarget, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.limit = limit
	t := f.targets
	f.targets = nil
	return t, f.claimErr
}

func (f *fakeStore) PushResult(_ context.Context, sub store.ID, outcome string, retry time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results[sub], f.retry[sub] = outcome, retry
	return f.resErr
}

// sub is a subscription with its private key.
type sub struct {
	priv, pub, auth []byte
}

func newSub(t *testing.T) sub {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := make([]byte, 16)
	_, _ = rand.Read(a)
	return sub{k.Bytes(), k.PublicKey().Bytes(), a}
}

// pushServer answers each path with the status (and Retry-After) of its name and records what it received.
type pushServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies map[string][]byte
	header map[string]http.Header
	active atomic.Int32
	peak   atomic.Int32
	gate   chan struct{}
}

func newPushServer(t *testing.T) *pushServer {
	t.Helper()
	p := &pushServer{bodies: map[string][]byte{}, header: map[string]http.Header{}}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := p.active.Add(1)
		for {
			old := p.peak.Load()
			if n <= old || p.peak.CompareAndSwap(old, n) {
				break
			}
		}
		if p.gate != nil {
			<-p.gate
		}
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.bodies[r.URL.Path], p.header[r.URL.Path] = b, r.Header.Clone()
		p.mu.Unlock()
		p.active.Add(-1) // before the answer: the client does not wait for the end of a long one
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(strings.Repeat("x", 10000)))
		case "/gone":
			w.WriteHeader(http.StatusGone)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/slow-down":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/slow-down-long":
			w.Header().Set("Retry-After", "99999999999999")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/slow-down-date":
			w.Header().Set("Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/slow-down-zero":
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/redirect":
			http.Redirect(w, r, "https://127.0.0.1/ok", http.StatusFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

// client trusts the test server's certificate (as an operator's SYMBOLON_PUSH_CA, NT-21) and allows its loopback
// address.
func (p *pushServer) client() *http.Client {
	return NewClient(true, p.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs)
}

func (p *pushServer) origin() string { return p.URL }

// TestNotifierOutcomes: each answer of the push service maps to its outcome (NT-15); the request carries the
// headers of §3 and a body of one size that decrypts to the ping under the subscription's keys (NT-4).
func TestNotifierOutcomes(t *testing.T) {
	p := newPushServer(t)
	s := newSub(t)
	cases := map[string]struct {
		outcome string
		retry   time.Duration
	}{
		"/ok": {store.PushOK, 0}, "/gone": {store.PushGone, 0}, "/missing": {store.PushGone, 0},
		"/slow-down": {store.PushDeferred, 2 * time.Minute}, "/slow-down-long": {store.PushDeferred, time.Hour},
		"/slow-down-date": {store.PushDeferred, 90 * time.Second}, "/slow-down-zero": {store.PushDeferred, 90 * time.Second},
		"/redirect": {store.PushFailed, 0}, "/broken": {store.PushFailed, 0},
	}
	f := &fakeStore{results: map[store.ID]string{}, retry: map[store.ID]time.Duration{}}
	ids := map[store.ID]string{}
	for path := range cases {
		var id store.ID
		_, _ = rand.Read(id[:])
		ids[id] = path
		f.targets = append(f.targets, store.PushTarget{ID: id, Endpoint: p.origin() + path, P256dh: s.pub, Auth: s.auth})
	}
	slot := bytes.Repeat([]byte{7}, SlotSize) // the hint of an agent request in one of them (spec/23 AG-29)
	f.targets[0].Slot = slot
	hinted := ids[f.targets[0].ID]
	// An endpoint outside the origins, a stored invalid key and an unreachable host.
	outside, badKey, down := store.ID{1}, store.ID{2}, store.ID{3}
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closed.Close()
	f.targets = append(f.targets,
		store.PushTarget{ID: outside, Endpoint: "https://elsewhere.example.org/up", P256dh: s.pub, Auth: s.auth},
		store.PushTarget{ID: badKey, Endpoint: p.origin() + "/ok", P256dh: make([]byte, 65), Auth: s.auth},
		store.PushTarget{ID: down, Endpoint: closed.URL + "/ok", P256dh: s.pub, Auth: s.auth})
	n := New(Config{Store: f, Client: p.client(), Origins: []string{p.origin(), closed.URL},
		Interval: 90 * time.Second})
	sent, err := n.Round(context.Background())
	if err != nil || sent != len(cases)+3 || f.limit != DefaultBatch {
		t.Fatalf("round: %d %v (limit %d)", sent, err, f.limit)
	}
	for id, path := range ids {
		if f.results[id] != cases[path].outcome || f.retry[id] != cases[path].retry {
			t.Errorf("%s: %s %v, want %+v", path, f.results[id], f.retry[id], cases[path])
		}
	}
	for id, want := range map[store.ID]string{outside: store.PushGone, badKey: store.PushGone, down: store.PushFailed} {
		if f.results[id] != want {
			t.Errorf("%x: %s, want %s", id[:1], f.results[id], want)
		}
	}
	if _, ok := p.bodies["/ok"]; !ok || len(p.bodies) != len(cases) {
		t.Fatalf("requests %d", len(p.bodies))
	}
	// Every body has the same size and opens to the label and the slot (zeros without a hint); the headers are fixed.
	for path, b := range p.bodies {
		if len(b) != 1237 {
			t.Errorf("%s: %d bytes", path, len(b))
		}
		pt, err := crypto.WebPushOpen(s.priv, s.auth, b)
		want := make([]byte, SlotSize)
		if path == hinted {
			want = slot
		}
		if err != nil || string(pt) != "symbolon/v1/push-sync"+string(want) {
			t.Errorf("%s: %q %v", path, pt, err)
		}
		h := p.header[path]
		for k, v := range headers {
			if h.Get(k) != v {
				t.Errorf("%s: %s = %q", path, k, h.Get(k))
			}
		}
		if h.Get("Cookie") != "" || h.Get("Authorization") != "" {
			t.Errorf("%s: credentials sent", path)
		}
	}
}

// TestNotifierBounds: at most Workers requests at once; a failed claim and a failed result are reported, not fatal;
// Run stops with its context.
func TestNotifierBounds(t *testing.T) {
	p := newPushServer(t)
	p.gate = make(chan struct{})
	s := newSub(t)
	f := &fakeStore{results: map[store.ID]string{}, retry: map[store.ID]time.Duration{}, resErr: errors.New("db down")}
	for i := range 10 {
		f.targets = append(f.targets, store.PushTarget{ID: store.ID{byte(i)}, Endpoint: p.origin() + "/ok", P256dh: s.pub, Auth: s.auth})
	}
	var logged strings.Builder
	var logMu sync.Mutex
	n := New(Config{Store: f, Client: p.client(), Origins: []string{p.origin()}, Workers: 2, Batch: 10,
		Log: slog.New(slog.NewTextHandler(lockedWriter{&logMu, &logged}, nil))})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if sent, err := n.Round(context.Background()); sent != 10 || err != nil {
			t.Errorf("round %d %v", sent, err)
		}
	}()
	for p.active.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // one request too many would arrive now
	for range 10 {
		p.gate <- struct{}{}
	}
	<-done
	if p.peak.Load() > 2 {
		t.Errorf("%d concurrent requests", p.peak.Load())
	}
	logMu.Lock()
	if !strings.Contains(logged.String(), "push result not recorded") {
		t.Error("failed result not logged")
	}
	logMu.Unlock()

	f.claimErr = errors.New("claim failed")
	ctx, cancel := context.WithCancel(context.Background())
	tick := make(chan time.Time)
	ran := make(chan struct{})
	go func() { n.Run(ctx, tick); close(ran) }()
	tick <- time.Now()
	tick <- time.Now() // the second send waits until the first round is over
	cancel()
	<-ran
	logMu.Lock()
	defer logMu.Unlock()
	if !strings.Contains(logged.String(), "push round failed") {
		t.Error("failed claim not logged")
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func TestNewDefaults(t *testing.T) {
	n := New(Config{})
	c := n.cfg
	if c.Client == nil || c.Delay != DefaultDelay || c.Interval != DefaultInterval || c.Batch != DefaultBatch ||
		c.Workers != DefaultWorkers || c.Log == nil {
		t.Fatalf("defaults %+v", c)
	}
}
