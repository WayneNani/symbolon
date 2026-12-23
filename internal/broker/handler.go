package broker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/agent"
)

// Endpoint and limits of the service (BR-30, BR-32).
const (
	ExchangePath = "/v1/exchange"
	MaxBody      = 16 << 10
	bearerPrefix = "Bearer "
)

// Handler serves POST /v1/exchange (BR-30…BR-33) and POST /v1/agent (BR-39…BR-44).
type Handler struct {
	Broker *Broker
	Audit  *Audit
	Logger *slog.Logger
	Now    func() time.Time

	global *bucket
}

// NewHandler returns the handler with the global rate limit of BR-32.
func NewHandler(b *Broker, a *Audit, l *slog.Logger, now func() time.Time) *Handler {
	return &Handler{Broker: b, Audit: a, Logger: l, Now: now, global: newBucket(GlobalRate, GlobalBurst)}
}

// statuses maps the sentinel errors to status codes and error codes (BR-31).
var statuses = []struct {
	err    error
	status int
	code   string
}{
	{ErrRequest, http.StatusBadRequest, "bad_request"},
	{ErrToken, http.StatusUnauthorized, "unauthorized"},
	{ErrGrant, http.StatusUnauthorized, "unauthorized"},
	{ErrRestarted, http.StatusUnauthorized, agent.RedeemRestarted},
	{ErrForbidden, http.StatusForbidden, "forbidden"},
	{ErrRateLimited, http.StatusTooManyRequests, "rate_limited"},
	{ErrUpstream, http.StatusBadGateway, "bad_gateway"},
}

// status returns the status and code of an error; anything unknown is 503.
func status(err error) (int, string) {
	for _, s := range statuses {
		if errors.Is(err, s.err) {
			return s.status, s.code
		}
	}
	return http.StatusServiceUnavailable, "unavailable"
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var serve func(http.ResponseWriter, *http.Request)
	switch r.URL.Path {
	case ExchangePath:
		serve = h.serveExchange
	case agent.RedeemPath:
		serve = h.serveAgent
	default:
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	serve(w, r)
}

// serveExchange serves POST /v1/exchange.
func (h *Handler) serveExchange(w http.ResponseWriter, r *http.Request) {
	rec := &Record{}
	resp, err := h.exchange(r, rec)
	code := http.StatusOK
	if err != nil {
		var e string
		code, e = status(err)
		rec.Reason = reason(err)
		writeError(w, code, e)
	} else {
		writeJSON(w, http.StatusOK, resp)
	}
	h.audit(rec, code)
}

// exchange runs the checks of the request and the exchange itself.
func (h *Handler) exchange(r *http.Request, rec *Record) (*Response, error) {
	if !h.global.allow(h.Now()) {
		return nil, ErrRateLimited
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), bearerPrefix)
	if !ok {
		return nil, reject("no bearer token")
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, MaxBody+1)) // a read error leaves a body that does not decode
	if len(body) > MaxBody {
		return nil, ErrRequest
	}
	var req Request
	if decodeStrict(body, &req) != nil {
		return nil, ErrRequest
	}
	return h.Broker.Exchange(r.Context(), tok, req, rec)
}

// serveAgent serves POST /v1/agent (BR-39): the answer is canonical CBOR, errors are JSON (BR-31).
func (h *Handler) serveAgent(w http.ResponseWriter, r *http.Request) {
	rec := &Record{Kind: KindAgent}
	resp, err := h.agent(r, rec)
	code := http.StatusOK
	if err != nil {
		var e string
		code, e = status(err)
		rec.Reason = reason(err)
		writeError(w, code, e)
	} else {
		writeCBOR(w, resp.Encode())
	}
	h.audit(rec, code)
}

// agent runs the checks of an agent request (BR-39) and the redemption itself.
func (h *Handler) agent(r *http.Request, rec *Record) (*agent.Redeemed, error) {
	if !h.global.allow(h.Now()) {
		return nil, ErrRateLimited
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return nil, fmt.Errorf("%w: no content type", ErrRequest)
	}
	if mt != agent.RedeemType {
		return nil, fmt.Errorf("%w: content type %s", ErrRequest, mt)
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, agent.MaxRedeem+1)) // a read error leaves a body that does not decode
	red, err := agent.DecodeRedemption(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRequest, err)
	}
	return h.Broker.Agent(r.Context(), red, rec)
}

// reason returns the audit reason of an error: its message, which never holds secret material.
func reason(err error) string { return err.Error() }

func (h *Handler) audit(rec *Record, code int) {
	rec.Status = code
	rec.Outcome = "refused"
	if code == http.StatusOK {
		rec.Outcome = "issued"
	}
	if err := h.Audit.Write(rec); err != nil {
		h.Logger.Error("audit log", "error", err.Error())
	}
}

func writeError(w http.ResponseWriter, code int, e string) {
	writeJSON(w, code, map[string]string{"error": e})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v) // responses always marshal
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// writeCBOR writes a success body of /v1/agent with the headers of BR-31 (BR-39).
func writeCBOR(w http.ResponseWriter, b []byte) {
	hd := w.Header()
	hd.Set("Content-Type", agent.RedeemType)
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b) // the first Write sends 200
}

// healthHandler serves /healthz and /readyz on the loopback listener (BR-30).
func healthHandler(ready func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		case "/readyz":
			if ready() {
				writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
				return
			}
			writeError(w, http.StatusServiceUnavailable, "unavailable")
		default:
			writeError(w, http.StatusNotFound, "not_found")
		}
	})
}
