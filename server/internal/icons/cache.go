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

// flight is a fetch in progress that later requests for the same host wait for.
type flight struct {
	done    chan struct{}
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
// caller whose ctx ends first gets Failed (not stored); the fetch goes on for the others.
func (c *Cache) Get(ctx context.Context, host string, fetch func(string) ([]byte, Outcome)) ([]byte, Outcome, bool) {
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
		fl = &flight{done: make(chan struct{})}
		c.flights[host] = fl
		go c.run(host, fl, fetch)
	}
	c.mu.Unlock()
	select {
	case <-fl.done:
		return fl.png, fl.outcome, false
	case <-ctx.Done():
		return nil, Failed, false
	}
}

// run performs a fetch and stores its result, evicting the oldest entry when the cache is full.
func (c *Cache) run(host string, fl *flight, fetch func(string) ([]byte, Outcome)) {
	fl.png, fl.outcome = fetch(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.flights, host)
	close(fl.done)
	if c.order.Len() >= c.max {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*cached).host)
	}
	c.entries[host] = c.order.PushFront(&cached{host: host, png: fl.png, outcome: fl.outcome,
		expires: c.now().Add(ttl(fl.outcome))})
}

// Len returns the number of cached hosts.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
