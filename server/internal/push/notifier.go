package push

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// Defaults of the notifier (NT-15, NT-16).
const (
	DefaultDelay    = 5 * time.Second  // a mark must be this old: a burst of writes becomes one ping
	DefaultInterval = 60 * time.Second // at most one ping per subscription and interval
	DefaultBatch    = 64               // claimed per round: the bounded queue
	DefaultWorkers  = 4                // concurrent requests
	maxResponse     = 4 << 10          // response bytes read (and discarded)
	maxRetryAfter   = time.Hour
)

// SlotSize is the size of a ping's slot (NT-4): the machine id (16 bytes) and the hint (1097 bytes, spec/23 AG-29) of
// an open agent request, or zeros.
const SlotSize = 16 + 1097

// ping returns the plaintext of a ping (NT-4): LABEL("push-sync") and the slot, zeros without one, so that the push
// service sees one size for every event.
func ping(slot []byte) []byte {
	label := crypto.Label("push-sync")
	out := make([]byte, len(label)+SlotSize)
	copy(out[copy(out, label):], slot)
	return out
}

// Headers of every ping (spec/17 §3). TTL: a day; Topic: a push service that supports topics keeps only the
// newest undelivered ping per subscription (RFC 8030 §5.4).
var headers = map[string]string{
	"Content-Encoding": "aes128gcm",
	"Content-Type":     "application/octet-stream",
	"TTL":              "86400",
	"Urgency":          "normal",
	"Topic":            "symbolon-sync",
}

// Store is what the notifier needs from the database (implemented by *store.Store).
type Store interface {
	ClaimPush(ctx context.Context, delay, interval time.Duration, limit int) ([]store.PushTarget, error)
	PushResult(ctx context.Context, sub store.ID, outcome string, retry time.Duration) error
}

// Config configures a Notifier. Zero values mean the defaults.
type Config struct {
	Store   Store
	Client  *http.Client // nil: NewClient(false, nil)
	Origins []string     // allowed push origins; endpoints outside them are dropped (an operator may remove one)
	Delay   time.Duration
	// Interval is the minimum time between two pings to one subscription and the deferral of a 429 without a
	// usable Retry-After.
	Interval time.Duration
	Batch    int
	Workers  int
	Log      *slog.Logger
}

// Notifier sends pings for pending subscriptions.
type Notifier struct{ cfg Config }

// New returns a notifier over cfg.
func New(cfg Config) *Notifier {
	if cfg.Client == nil {
		cfg.Client = NewClient(false, nil)
	}
	if cfg.Delay == 0 {
		cfg.Delay = DefaultDelay
	}
	if cfg.Interval == 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Batch == 0 {
		cfg.Batch = DefaultBatch
	}
	if cfg.Workers == 0 {
		cfg.Workers = DefaultWorkers
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Notifier{cfg: cfg}
}

// Run sends a round on every tick until ctx ends. A failed round is logged; the next tick tries again.
func (n *Notifier) Run(ctx context.Context, tick <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			if _, err := n.Round(ctx); err != nil {
				n.cfg.Log.ErrorContext(ctx, "push round failed", "err", err)
			}
		}
	}
}

// Round claims at most Batch pending subscriptions, sends their pings with at most Workers concurrent requests and
// records each outcome. It returns the number of pings sent and the claim's error. Each ping is sent once (NT-15).
func (n *Notifier) Round(ctx context.Context) (int, error) {
	targets, err := n.cfg.Store.ClaimPush(ctx, n.cfg.Delay, n.cfg.Interval, n.cfg.Batch)
	if err != nil {
		return 0, err
	}
	sem := make(chan struct{}, n.cfg.Workers)
	var wg sync.WaitGroup
	for _, t := range targets {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			outcome, retry := n.send(ctx, t)
			if err := n.cfg.Store.PushResult(ctx, t.ID, outcome, retry); err != nil {
				n.cfg.Log.ErrorContext(ctx, "push result not recorded", "err", err)
			}
		})
	}
	wg.Wait()
	return len(targets), nil
}

// send posts one ping and classifies the answer: 2xx ok; 404 and 410 gone (RFC 8030: the subscription expired);
// 429 deferred by Retry-After; anything else, and every transport error, failed. An endpoint outside the allowed
// origins (the operator removed one) is gone without a request.
func (n *Notifier) send(ctx context.Context, t store.PushTarget) (string, time.Duration) {
	u, err := parseEndpoint(t.Endpoint, n.cfg.Origins)
	if err != nil {
		return store.PushGone, 0
	}
	body, err := crypto.WebPushSeal(t.P256dh, t.Auth, ping(t.Slot))
	if err != nil { // keys are checked at registration; a stored invalid key cannot get better
		return store.PushGone, 0
	}
	req := (&http.Request{Method: http.MethodPost, URL: u, Host: u.Host, Header: http.Header{},
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}).WithContext(ctx)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := n.cfg.Client.Do(req)
	if err != nil {
		return store.PushFailed, 0
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxResponse))
	_ = res.Body.Close()
	if res.StatusCode/100 == 2 {
		return store.PushOK, 0
	}
	switch res.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		return store.PushGone, 0
	case http.StatusTooManyRequests:
		return store.PushDeferred, n.retryAfter(res.Header.Get("Retry-After"))
	default:
		return store.PushFailed, 0
	}
}

// retryAfter reads a Retry-After of delay-seconds (an HTTP date is not worth the parsing); missing, invalid or
// non-positive values mean Interval, larger values are capped at an hour.
func (n *Notifier) retryAfter(v string) time.Duration {
	s, err := strconv.Atoi(v)
	if err != nil {
		return n.cfg.Interval
	}
	if s <= 0 {
		return n.cfg.Interval
	}
	if s > int(maxRetryAfter/time.Second) {
		return maxRetryAfter
	}
	return time.Duration(s) * time.Second
}
