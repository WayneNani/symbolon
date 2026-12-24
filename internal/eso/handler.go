package eso

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	gosync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/machine"
)

// Path is the only endpoint (KE-5).
const Path = "/v1/secret"

// Rate limit before authentication (KE-13).
const (
	Rate  = 20
	Burst = 40
)

// Error codes of the bodies (KE-11).
const (
	codeBadRequest = "bad_request"
	codeAuth       = "unauthorized"
	codeForbidden  = "forbidden"
	codeNotFound   = "not_found"
	codeMethod     = "method_not_allowed"
	codeAmbiguous  = "ambiguous"
	codeLimited    = "rate_limited"
	codeGateway    = "bad_gateway"
	codeUnavail    = "unavailable"
)

// Handler serves GET /v1/secret (KE-5…KE-14). Ready reports whether the service accepts requests (KE-15).
type Handler struct {
	Config *Config
	Source Source
	Logger *slog.Logger
	Ready  func() bool
	Now    func() time.Time

	once   gosync.Once
	bucket *bucket
}

// outcome is the result of one request: what is answered and what is logged.
type outcome struct {
	status  int
	code    string
	value   string
	client  string
	ref     string
	offline bool
}

func fail(status int, code string) outcome { return outcome{status: status, code: code} }

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.once.Do(func() { h.bucket = newBucket(Rate, Burst, h.Now) })
	start := h.Now()
	o := h.serve(r)
	body := []byte(`{"error":"` + o.code + `"}`)
	if o.status == http.StatusOK {
		body, _ = json.Marshal(struct {
			Value string `json:"value"`
		}{o.value}) // a struct of one string always encodes
	}
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(o.status)
	_, _ = w.Write(body)
	level := slog.LevelInfo
	if o.status >= http.StatusBadGateway {
		level = slog.LevelWarn
	}
	h.Logger.Log(r.Context(), level, "request", "client", orDash(o.client), "status", o.status,
		"error", orDash(o.code), "ref", orDash(o.ref), "cached", o.offline,
		"ms", h.Now().Sub(start).Milliseconds())
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// serve decides a request in the order of KE-13, KE-5, KE-15, KE-6, KE-7, KE-8, KE-9.
func (h *Handler) serve(r *http.Request) outcome {
	if !h.bucket.allow() {
		return fail(http.StatusTooManyRequests, codeLimited)
	}
	if r.URL.Path != Path {
		return fail(http.StatusBadRequest, codeBadRequest)
	}
	if r.Method != http.MethodGet {
		return fail(http.StatusMethodNotAllowed, codeMethod)
	}
	if !h.Ready() {
		return fail(http.StatusServiceUnavailable, codeUnavail)
	}
	c := h.authenticate(r)
	if c == nil {
		return fail(http.StatusUnauthorized, codeAuth)
	}
	o := h.authorized(r, c)
	o.client = c.Name
	return o
}

// authenticate returns the client of the request's single bearer token, or nil (KE-6).
func (h *Handler) authenticate(r *http.Request) *Client {
	vs := r.Header.Values("Authorization")
	if len(vs) != 1 {
		return nil
	}
	t, ok := strings.CutPrefix(vs[0], "Bearer ")
	if !ok {
		return nil
	}
	return h.Config.Authenticate(t)
}

// authorized handles the request of an authenticated client.
func (h *Handler) authorized(r *http.Request, c *Client) outcome {
	ref, ok := request(r)
	if !ok {
		return fail(http.StatusBadRequest, codeBadRequest)
	}
	if !c.Allows(ref) {
		o := fail(http.StatusForbidden, codeForbidden)
		o.ref = ref.String()
		return o
	}
	v, err := h.Source.Vault(r.Context(), ref.Vault)
	o := outcome{ref: ref.String(), offline: v.Offline}
	if err != nil {
		o.status, o.code = sourceStatus(err)
		return o
	}
	o.status, o.code, o.value = resolve(v.Secrets, ref, c.PrivateKeys)
	return o
}

// request returns the reference of a request without a body whose query is exactly one ref (KE-5, KE-7).
func request(r *http.Request) (Ref, bool) {
	if r.ContentLength != 0 {
		return Ref{}, false
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return Ref{}, false
	}
	if len(q) != 1 {
		return Ref{}, false
	}
	vs := q["ref"]
	if len(vs) != 1 {
		return Ref{}, false
	}
	ref, err := ParseRef(vs[0])
	if err != nil {
		return Ref{}, false
	}
	return ref, true
}

// sourceStatus maps a failed fetch to its status (KE-9, KE-11): no grant, or a revoked one, 403; unreachable without a
// usable cache, a timeout or a cancelled request 503; anything else (a failed validation) 502.
func sourceStatus(err error) (int, string) {
	for _, e := range []error{machine.ErrUnknownVault, machine.ErrRevoked} {
		if errors.Is(err, e) {
			return http.StatusForbidden, codeForbidden
		}
	}
	for _, e := range []error{machine.ErrNoCache, machine.ErrExpired, machine.ErrUnreachable,
		context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, e) {
			return http.StatusServiceUnavailable, codeUnavail
		}
	}
	return http.StatusBadGateway, codeGateway
}

// resolve picks the value of a reference from a verified vault (KE-9): the item by exact name or id prefix (two
// matches are ambiguous), the field by label then kind or the item's value; 404 only for an absent item or field;
// an SSH private key only for a client allowed to receive them.
func resolve(list []machine.Secret, ref Ref, privateKeys bool) (int, string, string) {
	found := pick(list, ref.Item)
	switch len(found) {
	case 0:
		return http.StatusNotFound, codeNotFound, ""
	case 1:
	default:
		return http.StatusConflict, codeAmbiguous, ""
	}
	s := found[0]
	v, ok := s.Value()
	if ref.Field != "" {
		var f machine.Field
		f, ok = s.Field(ref.Field)
		v = f.Value
	}
	if !ok {
		return http.StatusNotFound, codeNotFound, ""
	}
	if privateKeys {
		return http.StatusOK, "", v
	}
	for _, f := range s.Fields {
		if f.Kind != items.KindSSHPrivateKey {
			continue
		}
		if f.Value == v {
			return http.StatusForbidden, codeForbidden, ""
		}
	}
	return http.StatusOK, "", v
}

// pick returns the secrets an item reference names: by exact name, or with "id:" by item-id prefix.
func pick(list []machine.Secret, item string) []machine.Secret {
	var found []machine.Secret
	prefix, byID := strings.CutPrefix(item, idPrefix)
	for _, s := range list {
		if byID {
			if strings.HasPrefix(s.Item.String(), prefix) {
				found = append(found, s)
			}
			continue
		}
		if s.Name == item {
			found = append(found, s)
		}
	}
	return found
}

// bucket is a token bucket (KE-13). It is safe for concurrent use.
type bucket struct {
	mu     gosync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newBucket(rate, burst float64, now func() time.Time) *bucket {
	return &bucket{rate: rate, burst: burst, tokens: burst, last: now(), now: now}
}

// allow takes one token if there is one.
func (b *bucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.now()
	if d := t.Sub(b.last).Seconds(); d > 0 {
		b.tokens = min(b.burst, b.tokens+d*b.rate)
		b.last = t
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
