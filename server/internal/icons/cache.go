package icons

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// Memory-only cache of IC-28, keyed by host, with one fetch per host at a time.

// TTLs and size of IC-28.
const (
	iconTTL    = 7 * 24 * time.Hour
	noneTTL    = 24 * time.Hour
	failedTTL  = time.Hour
	maxEntries = 10000
)

type cached struct {
	host    string
	png     []byte
	outcome Outcome
	expires time.Time
}

// flight is a fetch in progress that later requests for the same host wait for. It lives only while a request
// waits for it (IC-25): when the last waiter's budget ends, the flight is abandoned, its fetch cancelled and its
// result not stored.
type flight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	png     []byte
	outcome Outcome
}

// Cache is the result cache of the service.
type Cache struct {
	mu      sync.Mutex
	now     func() time.Time
	max     int
	order   *list.List // front: most recently stored
	entries map[string]*list.Element
	flights map[string]*flight
}

// NewCache returns an empty cache with at most max entries (0: maxEntries).
func NewCache(now func() time.Time, max int) *Cache {
	if max == 0 {
		max = maxEntries
	}
	return &Cache{now: now, max: max, order: list.New(), entries: map[string]*list.Element{},
		flights: map[string]*flight{}}
}

func ttl(o Outcome) time.Duration {
	switch o { //nolint:exhaustive // Failed gets failedTTL after the switch
	case Icon:
		return iconTTL
	case None:
		return noneTTL
	}
	return failedTTL
}

// Get returns the cached result of host, or calls fetch once for all concurrent callers and stores its result. A
// caller whose ctx ends first gets Failed; the fetch goes on for the others. When the last caller waiting for a
// fetch gives up, the fetch's context is cancelled and nothing is stored, so no fetch outlives the requests that
// asked for it (IC-25).
func (c *Cache) Get(ctx context.Context, host string, fetch func(context.Context, string) ([]byte, Outcome)) ([]byte, Outcome, bool) {
	c.mu.Lock()
	if el, ok := c.entries[host]; ok {
		e := el.Value.(*cached)
		if c.now().Before(e.expires) {
			c.mu.Unlock()
			return e.png, e.outcome, true
		}
		c.order.Remove(el)
		delete(c.entries, host)
	}
	fl, ok := c.flights[host]
	if !ok {
		fctx, cancel := context.WithCancel(context.Background())
		fl = &flight{done: make(chan struct{}), cancel: cancel}
		c.flights[host] = fl
		go c.run(fctx, host, fl, fetch)
	}
	fl.waiters++
	c.mu.Unlock()
	select {
	case <-fl.done:
		return fl.png, fl.outcome, false
	case <-ctx.Done():
		c.leave(host, fl)
		return nil, Failed, false
	}
}

// leave ends one caller's wait for a flight; the last one abandons it.
func (c *Cache) leave(host string, fl *flight) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fl.waiters--
	if fl.waiters == 0 && c.flights[host] == fl {
		delete(c.flights, host)
		fl.cancel()
	}
}

// run performs a fetch and stores its result, evicting the oldest entry when the cache is full; the result of an
// abandoned flight is dropped.
func (c *Cache) run(ctx context.Context, host string, fl *flight, fetch func(context.Context, string) ([]byte, Outcome)) {
	png, outcome := fetch(ctx, host)
	c.mu.Lock()
	defer c.mu.Unlock()
	fl.cancel()
	fl.png, fl.outcome = png, outcome
	defer close(fl.done) // after the result is stored: its age starts before a caller goes on
	if c.flights[host] != fl {
		return // abandoned: no request waits for it any more
	}
	delete(c.flights, host)
	if c.order.Len() >= c.max {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*cached).host)
	}
	c.entries[host] = c.order.PushFront(&cached{host: host, png: png, outcome: outcome,
		expires: c.now().Add(ttl(outcome))})
}

// pending returns the number of fetches some request still waits for.
func (c *Cache) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.flights)
}

// Len returns the number of cached hosts.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
