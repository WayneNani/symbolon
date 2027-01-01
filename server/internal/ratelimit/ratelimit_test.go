package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestAllow(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(1, 2)
	l.now = func() time.Time { return now }
	for i, want := range []bool{true, true, false} {
		if got := l.Allow("a"); got != want {
			t.Fatalf("call %d: %v, want %v", i, got, want)
		}
	}
	if !l.Allow("b") {
		t.Fatal("other key shares the bucket")
	}
	now = now.Add(time.Second)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("refill: want exactly one token after one second")
	}
	now = now.Add(11 * time.Minute)
	l.Allow("c") // sweeps idle keys
	if _, ok := l.buckets["a"]; ok {
		t.Error("idle key not swept")
	}
}

// TestSweepKeepsActiveBuckets: the sweep forgets only keys idle for more than ten minutes. An exhausted bucket
// that was used recently survives it, so waiting for a sweep does not reset a limit.
func TestSweepKeepsActiveBuckets(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(0.001, 1) // one token per 1000 s
	l.now = func() time.Time { return now }
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("burst of one")
	}
	now = now.Add(2 * time.Minute) // a sweep is due, "a" was idle for two minutes only
	if l.Allow("a") {
		t.Error("sweep reset an active, exhausted bucket")
	}
	if l.lastSweep != now {
		t.Error("no sweep ran")
	}
}

// TestBucketKey: an IPv6 client shares one bucket with its /64 (OI-39); IPv4, IPv4-mapped IPv6 and other keys keep
// their own.
func TestBucketKey(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"198.51.100.7", "198.51.100.7"},
		{"::ffff:198.51.100.7", "198.51.100.7"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"2001:db8:1:2::", "2001:db8:1:2::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		{"not-an-ip", "not-an-ip"},
		{"", ""},
	} {
		if got := BucketKey(tc.in); got != tc.want {
			t.Errorf("BucketKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	now := time.Unix(1000, 0)
	l := New(0, 1)
	l.now = func() time.Time { return now }
	if !l.Allow("2001:db8:1:2::a") {
		t.Fatal("first request refused")
	}
	if l.Allow("2001:db8:1:2:ffff::b") {
		t.Error("another address of the same /64 got its own bucket")
	}
	if !l.Allow("2001:db8:1:3::a") {
		t.Error("the next /64 shares the bucket")
	}
}

func TestClientIP(t *testing.T) {
	trusted, err := ParsePrefixes("10.0.0.0/8, 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, remote, xff, want string }{
		{"direct", "198.51.100.7:4000", "203.0.113.9", "198.51.100.7"},
		{"via proxy", "10.1.2.3:4000", "203.0.113.9", "203.0.113.9"},
		{"chain of proxies", "10.1.2.3:4000", "203.0.113.9, 192.0.2.1, 10.9.9.9", "203.0.113.9"},
		{"proxy without header", "192.0.2.1:4000", "", "192.0.2.1"},
		{"spoofed left part", "10.1.2.3:4000", "1.1.1.1, 203.0.113.9", "203.0.113.9"},
		{"empty hops", "10.1.2.3:4000", " , ", "10.1.2.3"},
		{"no port", "198.51.100.7", "", "198.51.100.7"},
		{"garbage hop", "10.1.2.3:1", "not-an-ip", "not-an-ip"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := ClientIP(r, trusted); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, bad := range []string{"10.0.0.0/99", "nope"} {
		if _, err := ParsePrefixes(bad); err == nil {
			t.Errorf("ParsePrefixes(%q) succeeded", bad)
		}
	}
	if p, err := ParsePrefixes(""); err != nil || len(p) != 0 {
		t.Errorf("empty list: %v %v", p, err)
	}
}

func TestMiddlewareAndInterceptor(t *testing.T) {
	var seen string
	h := Middleware(nil, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = ClientIPFrom(r.Context()) }))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "198.51.100.7:1"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if seen != "198.51.100.7" {
		t.Fatalf("client ip in context: %q", seen)
	}

	l := New(0, 1)
	applies := true
	i := Interceptor(l, func(connect.Spec) bool { return applies })
	next := func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) { return nil, nil }
	ctx := WithClientIP(context.Background(), "x")
	call := i.WrapUnary(next)
	if _, err := call(ctx, connect.NewRequest(&emptypb.Empty{})); err != nil {
		t.Fatal(err)
	}
	_, err := call(ctx, connect.NewRequest(&emptypb.Empty{}))
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeResourceExhausted {
		t.Fatalf("over the limit: %v", err)
	}
	applies = false
	if _, err := call(ctx, connect.NewRequest(&emptypb.Empty{})); err != nil {
		t.Fatalf("method without limit: %v", err)
	}
	if i.WrapStreamingClient(nil) != nil {
		t.Error("client wrapper changed the function")
	}
	stream := i.WrapStreamingHandler(func(context.Context, connect.StreamingHandlerConn) error { return nil })
	applies = true
	if err := stream(ctx, fakeConn{}); err == nil {
		t.Error("streaming handler not limited")
	}
	applies = false
	if err := stream(ctx, fakeConn{}); err != nil {
		t.Error(err)
	}
}

type fakeConn struct{ connect.StreamingHandlerConn }

func (fakeConn) Spec() connect.Spec { return connect.Spec{} }

func TestAllowN(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(1, 5)
	l.now = func() time.Time { return now }
	for i, c := range []struct {
		n    int
		want bool
	}{{3, true}, {3, false}, {2, true}, {0, true}, {1, false}} {
		if got := l.AllowN("a", c.n); got != c.want {
			t.Fatalf("call %d: %v, want %v", i, got, c.want)
		}
	}
	if !(*Limiter)(nil).AllowN("a", 1000) {
		t.Fatal("no limiter refuses")
	}
}
