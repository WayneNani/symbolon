// Package ratelimit limits requests per client address with token buckets (standard library only). It protects
// the unauthenticated endpoints (sign-in, account resolution, recovery, pairing) in front of the database limits
// (recovery per account, open challenges and pairings per account).
package ratelimit

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
)

// Limiter is a set of token buckets keyed by client address.
type Limiter struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	rate      float64 // tokens per second
	burst     float64
	lastSweep time.Time
	now       func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New allows each key burst requests at once, refilled at perSecond.
func New(perSecond float64, burst int) *Limiter {
	return &Limiter{buckets: map[string]*bucket{}, rate: perSecond, burst: float64(burst), now: time.Now}
}

// Allow takes one token for the client address key and reports whether one was available. An IPv6 address takes
// it from the bucket of its /64 (BucketKey).
func (l *Limiter) Allow(key string) bool { return l.AllowN(key, 1) }

// AllowN is Allow for n tokens, all or none. A nil Limiter allows everything.
func (l *Limiter) AllowN(key string, n int) bool {
	if l == nil {
		return true
	}
	key = BucketKey(key)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > time.Minute { // forget idle keys so the map cannot grow forever
		for k, b := range l.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastSweep = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

// BucketKey is the bucket of a client address (the icon service also keys its fetch share by it, spec/19 IC-25).
// An IPv6 address shares one bucket with its /64: a single host or customer usually holds a whole /64 and could
// otherwise spread its requests over 2^64 buckets (OI-39). IPv4 addresses (IPv4-mapped ones unmapped) and keys
// that are no address are used as they are.
func BucketKey(key string) string {
	a, err := netip.ParseAddr(key)
	if err != nil {
		return key
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64) // cannot fail: 64 is within the bit length of an IPv6 address; drops a zone
	return p.String()
}

type ipKey struct{}

// WithClientIP puts the client address into the context (Middleware does this for every request).
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, ipKey{}, ip)
}

// ClientIPFrom returns the client address of the request, or "".
func ClientIPFrom(ctx context.Context) string {
	ip, _ := ctx.Value(ipKey{}).(string)
	return ip
}

// Middleware records the client address of each request. X-Forwarded-For is honoured only when the TCP peer is
// one of the trusted proxies (the reverse proxy in front of the server); then the right-most address that is not
// a trusted proxy is the client.
func Middleware(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(WithClientIP(r.Context(), ClientIP(r, trusted))))
	})
}

// ClientIP returns the client address of r (see Middleware).
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if !isTrusted(peer, trusted) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		if !isTrusted(hop, trusted) {
			return hop
		}
	}
	return peer
}

func isTrusted(addr string, trusted []netip.Prefix) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	for _, p := range trusted {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// ParsePrefixes parses a comma-separated list of CIDR prefixes or addresses.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Interceptor applies l per client address to the methods for which applies returns true.
func Interceptor(l *Limiter, applies func(connect.Spec) bool) connect.Interceptor {
	return interceptor{l, applies}
}

type interceptor struct {
	l       *Limiter
	applies func(connect.Spec) bool
}

func (i interceptor) check(ctx context.Context, spec connect.Spec) error {
	if i.applies(spec) && !i.l.Allow(ClientIPFrom(ctx)) {
		return connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests"))
	}
	return nil
}

func (i interceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := i.check(ctx, req.Spec()); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (i interceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := i.check(ctx, conn.Spec()); err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

func (i interceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}
