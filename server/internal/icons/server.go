package icons

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/WayneNani/symbolon/core/icons"
	"github.com/WayneNani/symbolon/server/internal/ratelimit"
)

// Limits of IC-25 and IC-26.
const (
	maxFetches    = 8
	clientFetches = maxFetches / 2 // the share of one client address
	maxRequests   = 32
	requestBudget = 20 * time.Second
	ratePerSecond = 0.5 // 30 per minute
	rateBurst     = 10
)

// Stats are the aggregate counters the command logs (IC-30): no host, no address. Dropped counts fetches that never
// started because every request waiting for them reached its budget first (IC-25).
type Stats struct {
	Requests, Refused, Limited, Busy, Fetches, Dropped, Hits, Icons atomic.Uint64
}

// Service is the HTTP handler of symbolon-icons (IC-21…IC-29).
type Service struct {
	fetcher *Fetcher
	cache   *Cache
	limiter *ratelimit.Limiter
	trusted []netip.Prefix
	fetches chan struct{}
	busy    chan struct{}
	budget  time.Duration
	mu      sync.Mutex
	clients map[string]*share
	Stats   Stats
}

// share holds the fetch slots of one client address (IC-25) while fetches it started wait or run.
type share struct {
	slots chan struct{}
	refs  int
}

// Config configures a Service.
type Config struct {
	Fetcher *Fetcher
	// Trusted are the reverse proxies whose X-Forwarded-For names the client (IC-26).
	Trusted []netip.Prefix
	// Now is the clock of the cache; nil means time.Now.
	Now func() time.Time
	// Budget is the time limit of one request; 0 means 20 s.
	Budget time.Duration
}

// New returns the service.
func New(cfg Config) *Service {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	budget := cfg.Budget
	if budget == 0 {
		budget = requestBudget
	}
	return &Service{fetcher: cfg.Fetcher, cache: NewCache(now, 0), limiter: ratelimit.New(ratePerSecond, rateBurst),
		trusted: cfg.Trusted, fetches: make(chan struct{}, maxFetches), busy: make(chan struct{}, maxRequests),
		budget: budget, clients: map[string]*share{}}
}

// Handler returns the routes of IC-21.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/icons", s.icons)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusOK, "ok") })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

// reply writes a plain-text answer that names nothing of the request.
func reply(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text+"\n")
}

func (s *Service) icons(w http.ResponseWriter, r *http.Request) {
	s.Stats.Requests.Add(1)
	client := ratelimit.ClientIP(r, s.trusted)
	if !s.limiter.Allow(client) {
		s.Stats.Limited.Add(1)
		reply(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		s.Stats.Busy.Add(1)
		reply(w, http.StatusServiceUnavailable, "busy")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, core.RequestSize+1))
	if err != nil {
		s.Stats.Refused.Add(1)
		reply(w, http.StatusBadRequest, "bad request")
		return
	}
	if len(body) > core.RequestSize {
		s.Stats.Refused.Add(1)
		reply(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	hosts, err := core.DecodeRequest(body)
	if err != nil {
		s.Stats.Refused.Add(1)
		reply(w, http.StatusBadRequest, "bad request")
		return
	}
	out := s.lookup(r.Context(), ratelimit.BucketKey(client), hosts)
	w.Header().Set("Content-Type", "application/cbor")
	_, _ = w.Write(core.EncodeResponse(out))
}

// lookup answers every host from the cache or a fetch, all in parallel within the request's budget. Fetches the
// request starts count against the share of client.
func (s *Service) lookup(ctx context.Context, client string, hosts []string) []core.Icon {
	ctx, cancel := context.WithTimeout(ctx, s.budget)
	defer cancel()
	fetch := func(fctx context.Context, host string) ([]byte, Outcome) { return s.fetch(fctx, client, host) }
	res := make([][]byte, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Go(func() {
			png, outcome, hit := s.cache.Get(ctx, h, fetch)
			if hit {
				s.Stats.Hits.Add(1)
			}
			if outcome == Icon {
				res[i] = png
			}
		})
	}
	wg.Wait()
	var out []core.Icon
	for i, h := range hosts {
		if res[i] != nil {
			out = append(out, core.Icon{Host: h, PNG: res[i]})
		}
	}
	s.Stats.Icons.Add(uint64(len(out)))
	return out
}

// fetch runs one fetch under the limits of IC-25: a slot of the client's share, then one of the service's, both
// first come, first served. ctx ends when no request waits for the host any more; a fetch that has no slots by then
// never starts, a running one is cancelled.
func (s *Service) fetch(ctx context.Context, client, host string) ([]byte, Outcome) {
	release, ok := s.acquire(ctx, client)
	if !ok {
		s.Stats.Dropped.Add(1)
		return nil, Failed
	}
	defer release()
	s.Stats.Fetches.Add(1)
	return s.fetcher.Fetch(ctx, host)
}

// acquire waits for a slot of the client's share and then for one of the service's, until ctx ends. It reports
// whether both are held; release frees them.
func (s *Service) acquire(ctx context.Context, client string) (release func(), ok bool) {
	s.mu.Lock()
	c := s.clients[client]
	if c == nil {
		c = &share{slots: make(chan struct{}, clientFetches)}
		s.clients[client] = c
	}
	c.refs++
	s.mu.Unlock()
	done := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		c.refs--
		if c.refs == 0 {
			delete(s.clients, client)
		}
	}
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		done()
		return nil, false
	}
	select {
	case s.fetches <- struct{}{}:
	case <-ctx.Done():
		<-c.slots
		done()
		return nil, false
	}
	return func() { <-s.fetches; <-c.slots; done() }, true
}
