package broker

import (
	gosync "sync"
	"time"
)

// MaxReplay bounds the replay cache (BR-22).
const MaxReplay = 65536

// ReplayCache remembers the replay keys of used tokens until their expiry plus the skew (BR-22). Insert is atomic:
// of two concurrent inserts of one key exactly one succeeds. A full cache refuses new keys instead of evicting a
// live one. It is safe for concurrent use.
type ReplayCache struct {
	// Max is the capacity; 0 means MaxReplay.
	Max int

	mu   gosync.Mutex
	keys map[[32]byte]time.Time
}

// Insert records key until until. It returns ErrToken if the key is present and still live, ErrUnavailable if the
// cache is full of live keys.
func (c *ReplayCache) Insert(key [32]byte, until, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys == nil {
		c.keys = map[[32]byte]time.Time{}
	}
	if u, ok := c.keys[key]; ok {
		if now.Before(u) {
			return reject("replayed")
		}
	}
	if len(c.keys) >= c.capacity() {
		c.sweep(now)
	}
	if len(c.keys) >= c.capacity() {
		return ErrUnavailable
	}
	c.keys[key] = until
	return nil
}

func (c *ReplayCache) capacity() int {
	if c.Max == 0 {
		return MaxReplay
	}
	return c.Max
}

// sweep drops expired keys.
func (c *ReplayCache) sweep(now time.Time) {
	for k, u := range c.keys {
		if !now.Before(u) {
			delete(c.keys, k)
		}
	}
}

// Len returns the number of keys (live or not yet swept).
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.keys)
}
