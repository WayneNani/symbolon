package broker

import (
	gosync "sync"
	"time"
)

// Global rate limit before the token is parsed (BR-32).
const (
	GlobalRate  = 20
	GlobalBurst = 40
)

// bucket is a token bucket: rate tokens per second, at most burst. It is safe for concurrent use.
type bucket struct {
	mu     gosync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate, burst float64) *bucket { return &bucket{rate: rate, burst: burst, tokens: burst} }

// allow takes one token at now.
func (b *bucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.last.IsZero() {
		b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// RoleRates counts issuances per role in a sliding hour (BR-32). It is safe for concurrent use.
type RoleRates struct {
	mu    gosync.Mutex
	times map[string][]time.Time
}

// Allow records an issuance of role at now if fewer than limit happened in the hour before; else false.
func (r *RoleRates) Allow(role string, limit int, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.times == nil {
		r.times = map[string][]time.Time{}
	}
	list := r.times[role]
	i := 0
	for i < len(list) {
		if now.Sub(list[i]) < time.Hour {
			break
		}
		i++
	}
	list = list[i:]
	if len(list) >= limit {
		return false
	}
	r.times[role] = append(list, now)
	return true
}
