package icons

import (
	"bytes"
	"context"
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

// TestServiceBudget: a host whose fetch outlasts the request's budget is answered without an icon.
func TestServiceBudget(t *testing.T) {
	u := newUpstream(t)
	release := make(chan struct{})
	u.site("slow.example.org")
	u.route("slow.example.org/apple-touch-icon.png", func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write(pngOf(t, 8, 8, color.White))
	})
	s := New(Config{Fetcher: u.fetcher(0), Budget: 50 * time.Millisecond})
	w := post(t, s.Handler(), request(t, "slow.example.org"), "192.0.2.3:1")
	close(release)
	got, err := core.DecodeResponse(w.Body.Bytes(), []string{"slow.example.org"})
	if err != nil || len(got) != 0 {
		t.Fatal(err, got)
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
	fetch := func(h string) ([]byte, Outcome) { calls.Add(1); return []byte(h), results[h] }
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
	slow := func(string) ([]byte, Outcome) { n.Add(1); <-gate; return []byte("x"), Icon }
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if _, o, _ := c.Get(ctx, "s", slow); o != Icon {
				t.Error(o)
			}
		})
	}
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
