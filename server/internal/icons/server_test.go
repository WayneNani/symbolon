package icons

import (
	"bytes"
	"context"
	"fmt"
	"image/color"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	core "github.com/WayneNani/symbolon/core/icons"
)

func post(t *testing.T, h http.Handler, body []byte, remote string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/icons", bytes.NewReader(body))
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func request(t *testing.T, hosts ...string) []byte {
	t.Helper()
	b, err := core.EncodeRequest(hosts)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestService(t *testing.T) {
	// No log line of the service may name a host or a client address (IC-30).
	var logs bytes.Buffer
	prevLog, prevSlog := log.Writer(), slog.Default()
	log.SetOutput(&logs)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { log.SetOutput(prevLog); slog.SetDefault(prevSlog) })

	u := newUpstream(t)
	u.site("www.example.org")
	u.serve("www.example.org/favicon.ico", icoFile(icoEntryData{16, pngOf(t, 16, 16, color.White)}))
	u.site("none.example.org")
	s := New(Config{Fetcher: u.fetcher(0)})
	h := s.Handler()

	w := post(t, h, request(t, "www.example.org", "none.example.org"), "198.51.100.7:4000")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/cbor" ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal(w.Code, w.Header())
	}
	got, err := core.DecodeResponse(w.Body.Bytes(), []string{"www.example.org", "none.example.org"})
	if err != nil || len(got) != 1 || got["www.example.org"] == nil {
		t.Fatal(err, got)
	}
	// The second request is answered from the cache.
	before := len(u.headers)
	w = post(t, h, request(t, "www.example.org", "none.example.org"), "198.51.100.7:4000")
	if w.Code != http.StatusOK || len(u.headers) != before || s.Stats.Hits.Load() != 2 {
		t.Fatal("not cached", s.Stats.Hits.Load())
	}
	if s.Stats.Requests.Load() != 2 || s.Stats.Fetches.Load() != 2 || s.Stats.Icons.Load() != 2 {
		t.Fatal("stats")
	}
	for _, leak := range []string{"example.org", "198.51.100.7"} {
		if strings.Contains(logs.String(), leak) {
			t.Fatalf("log names %s: %s", leak, logs.String())
		}
	}

	// Routes and request checks (IC-21, IC-22).
	for name, c := range map[string]struct {
		method, path string
		body         []byte
		code         int
	}{
		"health":    {http.MethodGet, "/healthz", nil, http.StatusOK},
		"unknown":   {http.MethodGet, "/", nil, http.StatusNotFound},
		"method":    {http.MethodGet, "/v1/icons", nil, http.StatusMethodNotAllowed},
		"too large": {http.MethodPost, "/v1/icons", make([]byte, core.RequestSize+1), http.StatusRequestEntityTooLarge},
		"short":     {http.MethodPost, "/v1/icons", make([]byte, 10), http.StatusBadRequest},
		"internal":  {http.MethodPost, "/v1/icons", internalRequest(t), http.StatusBadRequest},
	} {
		r := httptest.NewRequest(c.method, c.path, bytes.NewReader(c.body))
		r.RemoteAddr = "192.0.2.1:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != c.code {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	// A body that fails while being read.
	r := httptest.NewRequest(http.MethodPost, "/v1/icons", io.MultiReader(strings.NewReader("x"), errReader{}))
	r.RemoteAddr = "192.0.2.2:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatal(rec.Code)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// internalRequest is a well-formed, padded request for an internal name, which a client never sends.
func internalRequest(t *testing.T) []byte {
	t.Helper()
	for n := core.RequestSize - 64; n < core.RequestSize; n++ {
		b, err := cbor.Marshal(map[string]any{"v": 1, "hosts": []string{"nas.local"}, "pad": make([]byte, n)})
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == core.RequestSize {
			return b
		}
	}
	t.Fatal("no padding")
	return nil
}

func TestServiceLimits(t *testing.T) {
	u := newUpstream(t)
	s := New(Config{Fetcher: u.fetcher(0), Trusted: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	h := s.Handler()
	body := request(t, "nothing.example.org")
	// Rate limit per client (IC-26): the burst, then 429; another client is not affected; behind a trusted proxy
	// the forwarded address counts.
	codes := map[int]int{}
	for range rateBurst + 1 {
		codes[post(t, h, body, "203.0.113.9:1").Code]++
	}
	if codes[http.StatusTooManyRequests] != 1 || s.Stats.Limited.Load() != 1 {
		t.Fatal(codes)
	}
	if post(t, h, body, "203.0.113.10:1").Code != http.StatusOK {
		t.Fatal("other client limited")
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/icons", bytes.NewReader(body))
	r.RemoteAddr = "10.0.0.2:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatal("forwarded client not limited", w.Code)
	}
	// Concurrency (IC-25): with every slot taken the service answers 503.
	for range maxRequests {
		s.busy <- struct{}{}
	}
	if post(t, h, body, "203.0.113.11:1").Code != http.StatusServiceUnavailable || s.Stats.Busy.Load() != 1 {
		t.Fatal("not busy")
	}
}

// TestServiceBudget: a host whose fetch outlasts the request's budget is answered without an icon; the fetch is
// cancelled and its result not cached, so the next request fetches again (IC-25).
func TestServiceBudget(t *testing.T) {
	u := newUpstream(t)
	cancelled := make(chan struct{})
	var calls atomic.Int32
	u.site("slow.example.org")
	u.route("slow.example.org/apple-touch-icon.png", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			<-r.Context().Done() // the client gave up: the service cancelled the fetch
			close(cancelled)
			return
		}
		_, _ = w.Write(pngOf(t, 8, 8, color.White))
	})
	s := New(Config{Fetcher: u.fetcher(0), Budget: 300 * time.Millisecond})
	w := post(t, s.Handler(), request(t, "slow.example.org"), "192.0.2.3:1")
	got, err := core.DecodeResponse(w.Body.Bytes(), []string{"slow.example.org"})
	if err != nil || len(got) != 0 {
		t.Fatal(err, got)
	}
	if s.cache.pending() != 0 {
		t.Fatal("the fetch outlived its request")
	}
	select {
	case <-cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("the fetch was not cancelled")
	}
	w = post(t, s.Handler(), request(t, "slow.example.org"), "192.0.2.3:1")
	got, err = core.DecodeResponse(w.Body.Bytes(), []string{"slow.example.org"})
	if err != nil || len(got) != 1 || s.Stats.Hits.Load() != 0 {
		t.Fatal("the abandoned fetch was cached", err, got, s.Stats.Hits.Load())
	}
}

// stallingClient makes the upstream serve n hosts of a wildcard domain that stall until the test ends (a client's
// own domain pointing at a server that never answers) and returns them in batches of core.MaxHosts.
func stallingClient(t *testing.T, u *upstream, prefix string, batches int) [][]string {
	t.Helper()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	stall := func(http.ResponseWriter, *http.Request) { <-release }
	var out [][]string
	for b := range batches {
		var hosts []string
		for i := range core.MaxHosts {
			h := fmt.Sprintf("%s%03d-%02d.example.org", prefix, b, i)
			u.site(h)
			u.route(h+"/apple-touch-icon.png", stall)
			hosts = append(hosts, h)
		}
		out = append(out, hosts)
	}
	return out
}

// eventually waits up to 10 s for cond.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 1000 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(what)
}

// TestServiceBacklog (IC-25, 19 §4): a client that sends hosts which stall leaves no fetch behind once its requests
// have returned, holds at most its share of the fetch slots while they run, and a legitimate host asked for by
// another client meanwhile gets its icon.
func TestServiceBacklog(t *testing.T) {
	u := newUpstream(t)
	u.site("www.example.org")
	u.serve("www.example.org/apple-touch-icon.png", pngOf(t, 16, 16, color.White))
	attacker := stallingClient(t, u, "a", rateBurst)
	s := New(Config{Fetcher: u.fetcher(30 * time.Second), Budget: 200 * time.Millisecond})
	h := s.Handler()

	// Every request returns within its budget and leaves nothing waiting or running behind.
	for _, hosts := range attacker {
		if w := post(t, h, request(t, hosts...), "203.0.113.50:1"); w.Code != http.StatusOK {
			t.Fatal(w.Code)
		}
		if n := s.cache.pending(); n != 0 {
			t.Fatalf("%d fetches outlive the request", n)
		}
	}
	eventually(t, "fetch slots still held after the requests ended", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.clients) == 0 && len(s.fetches) == 0
	})
	if s.Stats.Dropped.Load() == 0 || s.Stats.Fetches.Load() > uint64(rateBurst*core.MaxHosts) {
		t.Fatal("stats", s.Stats.Dropped.Load(), s.Stats.Fetches.Load())
	}
	if s.cache.Len() != 0 {
		t.Fatal("hosts not done within the budget were cached")
	}

	// While the client's requests wait (a longer budget), its fetches hold at most clientFetches slots; another
	// client's host is fetched at once.
	s = New(Config{Fetcher: u.fetcher(30 * time.Second), Budget: 2 * time.Second})
	h = s.Handler()
	var wg sync.WaitGroup
	for _, hosts := range stallingClient(t, u, "b", 2) {
		wg.Go(func() { post(t, h, request(t, hosts...), "[2001:db8:1:2::1]:1") })
	}
	eventually(t, "the client's fetches did not start", func() bool {
		return s.cache.pending() == 2*core.MaxHosts && s.Stats.Fetches.Load() == clientFetches
	})
	w := post(t, h, request(t, "www.example.org"), "198.51.100.9:1")
	got, err := core.DecodeResponse(w.Body.Bytes(), []string{"www.example.org"})
	if err != nil || len(got) != 1 {
		t.Fatalf("the legitimate host got no icon behind %d fetches of another client: %v", s.cache.pending(), err)
	}
	// Another address of the same /64 shares the client's slots.
	fetches := s.Stats.Fetches.Load()
	other := stallingClient(t, u, "c", 1)[0][:1]
	wg.Go(func() { post(t, h, request(t, other...), "[2001:db8:1:2::2]:1") })
	eventually(t, "the second address did not wait", func() bool { return s.cache.pending() == 2*core.MaxHosts+1 })
	time.Sleep(50 * time.Millisecond)
	if n := s.Stats.Fetches.Load(); n != fetches {
		t.Fatalf("fetches %d → %d: another address of the /64 got its own share", fetches, n)
	}
	wg.Wait()
}

// TestServiceNoSlot: a fetch whose client has a slot but finds every slot of the service taken until the budget
// ends never starts and frees the client's slot.
func TestServiceNoSlot(t *testing.T) {
	u := newUpstream(t)
	u.site("www.example.org")
	s := New(Config{Fetcher: u.fetcher(0), Budget: 50 * time.Millisecond})
	for range maxFetches {
		s.fetches <- struct{}{}
	}
	w := post(t, s.Handler(), request(t, "www.example.org"), "192.0.2.4:1")
	got, err := core.DecodeResponse(w.Body.Bytes(), []string{"www.example.org"})
	if err != nil || len(got) != 0 {
		t.Fatal(err, got)
	}
	eventually(t, "the client's slot is still held, or the fetch is not counted", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.clients) == 0 && s.Stats.Dropped.Load() == 1 // counted after the slot is given back
	})
	if s.Stats.Fetches.Load() != 0 || s.cache.Len() != 0 {
		t.Fatal("fetched", s.Stats.Fetches.Load(), s.cache.Len())
	}
}

func TestCache(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	c := NewCache(clock, 2)
	var calls atomic.Int32
	results := map[string]Outcome{"a": Icon, "b": None, "c": Failed}
	fetch := func(_ context.Context, h string) ([]byte, Outcome) { calls.Add(1); return []byte(h), results[h] }
	ctx := context.Background()
	for _, h := range []string{"a", "b"} {
		if _, _, hit := c.Get(ctx, h, fetch); hit {
			t.Fatal("hit before fetch")
		}
	}
	if png, o, hit := c.Get(ctx, "a", fetch); !hit || o != Icon || string(png) != "a" {
		t.Fatal("miss")
	}
	// Full: c evicts the oldest stored entry (a).
	c.Get(ctx, "c", fetch)
	if c.Len() != 2 {
		t.Fatal(c.Len())
	}
	if _, _, hit := c.Get(ctx, "a", fetch); hit {
		t.Fatal("a not evicted")
	}
	// TTLs: failed 1 h, none 1 d, icon 7 d.
	calls.Store(0)
	c = NewCache(clock, 0)
	for _, h := range []string{"a", "b", "c"} {
		c.Get(ctx, h, fetch)
	}
	advance(failedTTL)
	for _, h := range []string{"a", "b", "c"} {
		c.Get(ctx, h, fetch)
	}
	advance(noneTTL)
	for _, h := range []string{"a", "b"} {
		c.Get(ctx, h, fetch)
	}
	advance(iconTTL)
	c.Get(ctx, "a", fetch)
	if calls.Load() != 3+1+1+1 {
		t.Fatal(calls.Load())
	}
	// One fetch for concurrent callers; a caller whose context ends gets Failed.
	gate := make(chan struct{})
	var n atomic.Int32
	slow := func(context.Context, string) ([]byte, Outcome) { n.Add(1); <-gate; return []byte("x"), Icon }
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if _, o, _ := c.Get(ctx, "s", slow); o != Icon {
				t.Error(o)
			}
		})
	}
	eventually(t, "the callers do not wait for one flight", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		fl := c.flights["s"]
		return fl != nil && fl.waiters == 5
	})
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, o, _ := c.Get(cctx, "s", slow); o != Failed {
		t.Fatal(o)
	}
	close(gate)
	wg.Wait()
	if n.Load() != 1 {
		t.Fatal(n.Load())
	}

	// The last caller that gives up abandons the flight: its fetch's context ends, nothing is stored, and the next
	// caller fetches again.
	started, stopped := make(chan struct{}), make(chan struct{})
	stuck := func(fctx context.Context, _ string) ([]byte, Outcome) {
		close(started)
		<-fctx.Done()
		close(stopped)
		return []byte("late"), Icon
	}
	cctx, cancel = context.WithCancel(ctx)
	go func() { <-started; cancel() }()
	if _, o, _ := c.Get(cctx, "q", stuck); o != Failed || c.pending() != 0 {
		t.Fatal(o, c.pending())
	}
	<-stopped
	none := func(context.Context, string) ([]byte, Outcome) { return nil, None }
	if _, o, hit := c.Get(ctx, "q", none); hit || o != None {
		t.Fatal("abandoned result served", o, hit)
	}
	// run drops the result of an abandoned flight; leave of a finished flight cancels nothing.
	before := c.Len()
	c.run(ctx, "z", &flight{done: make(chan struct{}), cancel: func() {}}, fetch)
	if c.Len() != before {
		t.Fatal("abandoned result stored")
	}
	c.leave("z", &flight{waiters: 1, cancel: func() { t.Fatal("cancelled a flight that is not pending") }})
}

func FuzzRender(f *testing.F) {
	f.Add(pngOf(f, 16, 16, color.White))
	f.Add(icoFile(icoEntryData{16, dibSpec{w: 16, h: 16, bpp: 8, colors: 2,
		pal: []color.NRGBA{{R: 1}, {G: 2}}, px: func(x, _ int) uint32 { return uint32(x % 2) }}.build()}))
	f.Add(icoFile(icoEntryData{16, pngOf(f, 16, 16, color.Black)}))
	f.Add(pngHeader(100000, 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := Render(b)
		if err != nil {
			return
		}
		if _, err := core.Canonical(out); err != nil {
			t.Fatal("not canonical", err)
		}
	})
}
