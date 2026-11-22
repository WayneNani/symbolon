// Package telemetry gives every request a request id and one access log line, and redacts log output.
//
// Logs never contain tokens, proofs, request or response bodies, handles or key material: the access log records
// method, path, status, duration and the request id only. The redacting handler is a safety net for mistakes,
// not a licence: attributes whose key names a secret and every byte slice are replaced. OpenTelemetry export is
// left out of the phase 1 skeleton (server/README.md, open points).
package telemetry

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// RequestIDHeader carries the server-generated request id in every response.
const RequestIDHeader = "X-Request-Id"

type idKey struct{}

// RequestID returns the request id of the context, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(idKey{}).(string)
	return id
}

// Middleware assigns a request id, sets defensive response headers (the server serves no HTML) and writes one
// access log line per request.
func Middleware(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := rand.Text()
		h := w.Header()
		h.Set(RequestIDHeader, id)
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		ctx := context.WithValue(r.Context(), idKey{}, id)
		next.ServeHTTP(rec, r.WithContext(ctx))
		log.InfoContext(ctx, "request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"duration_ms", time.Since(start).Milliseconds())
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Flush keeps streaming responses working through the recorder.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// secretKeys are attribute key fragments whose values are never logged.
var secretKeys = []string{"token", "authorization", "proof", "secret", "password", "cookie", "key", "signature",
	"body", "handle", "payload", "blob", "entry", "envelope"}

// Redact is a slog ReplaceAttr function: values of secret-looking keys and all byte slices become "[redacted]".
func Redact(_ []string, a slog.Attr) slog.Attr {
	k := strings.ToLower(a.Key)
	for _, s := range secretKeys {
		if strings.Contains(k, s) {
			return slog.String(a.Key, "[redacted]")
		}
	}
	if v := a.Value.Resolve(); v.Kind() == slog.KindAny {
		if _, ok := v.Any().([]byte); ok {
			return slog.String(a.Key, "[redacted]")
		}
	}
	return a
}

// contextHandler adds the request id to every record logged with a request context.
type contextHandler struct{ slog.Handler }

func (h contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := RequestID(ctx); id != "" {
		r.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, r)
}

func (h contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return contextHandler{h.Handler.WithAttrs(attrs)}
}

func (h contextHandler) WithGroup(name string) slog.Handler {
	return contextHandler{h.Handler.WithGroup(name)}
}

// NewLogger returns a JSON logger with redaction and request ids.
func NewLogger(w interface{ Write([]byte) (int, error) }) *slog.Logger {
	return slog.New(contextHandler{slog.NewJSONHandler(w, &slog.HandlerOptions{ReplaceAttr: Redact})})
}
