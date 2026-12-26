package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// serverFunc answers the requests of a signer.
type serverFunc func(*http.Request) (*http.Response, error)

func (f serverFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRateLimitWait: a signed request refused with 429 is sent again when Retry-After is over, with the same body and a
// new proof (a nonce works once); the request's timeout bounds the waiting. Without a time to wait, or without
// credentials, the answer is returned at once.
func TestRateLimitWait(t *testing.T) {
	refuse := func(after string) *http.Response {
		h := http.Header{}
		if after != "" {
			h.Set("Retry-After", after)
		}
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: h, Body: io.NopCloser(strings.NewReader("wait"))}
	}
	for _, c := range []struct {
		name      string
		after     []string // the Retry-After of the refusals before the server accepts
		anonymous bool
		timeout   time.Duration
		cancel    time.Duration // the caller gives up
		status    int
		requests  int
		took      time.Duration
	}{
		{name: "accepted", status: 200, requests: 1},
		{name: "refused twice", after: []string{"1", "2"}, status: 200, requests: 3, took: 3 * time.Second},
		{name: "at least a second", after: []string{"0"}, status: 200, requests: 2, took: time.Second},
		{name: "no time given", after: []string{""}, status: 429, requests: 1},
		{name: "not in seconds", after: []string{"Wed, 21 Oct 2026 07:28:00 GMT"}, status: 429, requests: 1},
		{name: "longer than the timeout", after: []string{"1", "30"}, status: 429, requests: 2, took: time.Second},
		{name: "as long as the timeout", after: []string{"30"}, status: 429, requests: 1},
		{name: "no timeout", after: []string{"60"}, timeout: -1, status: 200, requests: 2, took: time.Minute},
		{name: "given up", after: []string{"5"}, cancel: 2 * time.Second, requests: 1, took: 2 * time.Second},
		{name: "without credentials", after: []string{"1"}, anonymous: true, status: 429, requests: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				proofs := map[string]bool{}
				requests := 0
				base := serverFunc(func(r *http.Request) (*http.Response, error) {
					requests++
					proofs[r.Header.Get(headerProof)] = true
					if b, err := io.ReadAll(r.Body); err != nil || string(b) != "body" {
						t.Errorf("request %d: body %q, %v", requests, b, err)
					}
					if requests <= len(c.after) {
						return refuse(c.after[requests-1]), nil
					}
					return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
				})
				s := &Session{c: &Client{now: time.Now}}
				if !c.anonymous {
					s.token, s.key = []byte("token"), crypto.GenerateSessionKey()
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if c.timeout == 0 {
					ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
					defer cancel()
				}
				if c.cancel > 0 {
					time.AfterFunc(c.cancel, cancel)
				}
				r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://vault.example.org/x", strings.NewReader("body"))
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				res, err := (&signer{s: s, base: base, max: 1 << 10}).RoundTrip(r)
				if c.cancel > 0 {
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("after the caller gave up: %v", err)
					}
				} else if err != nil || res.StatusCode != c.status {
					t.Fatalf("%v, %v", res, err)
				}
				if requests != c.requests || len(proofs) != c.requests || time.Since(start) != c.took {
					t.Fatalf("%d requests with %d proofs in %v", requests, len(proofs), time.Since(start))
				}
			})
		})
	}
}
