package telemetry

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMiddleware(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf)
	var id string
	h := Middleware(log, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id = RequestID(r.Context())
		log.InfoContext(r.Context(), "inner", "token", "secret-token", "raw", []byte("secret-bytes"), "path", "/x")
		w.WriteHeader(http.StatusTeapot)
		w.(http.Flusher).Flush()
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/symbolon.v1.AuthService/SignOut", nil))
	if rec.Code != http.StatusTeapot || id == "" || rec.Header().Get(RequestIDHeader) != id {
		t.Fatalf("status %d, id %q, header %q", rec.Code, id, rec.Header().Get(RequestIDHeader))
	}
	for _, h := range []string{"Cache-Control", "X-Content-Type-Options", "Content-Security-Policy", "Referrer-Policy"} {
		if rec.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	out := buf.String()
	if strings.Contains(out, "secret") {
		t.Errorf("secret in log: %s", out)
	}
	if !strings.Contains(out, `"request_id":"`+id+`"`) || !strings.Contains(out, `"status":418`) {
		t.Errorf("access log: %s", out)
	}
	if RequestID(context.Background()) != "" {
		t.Error("request id without request")
	}
}

func TestRedactAndHandler(t *testing.T) {
	for _, tc := range []struct {
		attr slog.Attr
		want string
	}{
		{slog.String("Authorization", "Symbolon x"), "[redacted]"},
		{slog.String("session_token", "x"), "[redacted]"},
		{slog.Any("id", []byte{1}), "[redacted]"},
		{slog.String("path", "/a"), "/a"},
		{slog.Int("status", 200), "200"},
	} {
		if got := Redact(nil, tc.attr).Value.String(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.attr.Key, got, tc.want)
		}
	}
	var buf bytes.Buffer
	NewLogger(&buf).With("component", "x").WithGroup("g").Info("m", "k", "v")
	if !strings.Contains(buf.String(), `"component":"x"`) || !strings.Contains(buf.String(), `"g":{"k":"v"}`) {
		t.Errorf("attrs and groups: %s", buf.String())
	}
}

type noFlush struct{ http.ResponseWriter }

func TestFlushWithoutFlusher(t *testing.T) {
	s := &statusRecorder{ResponseWriter: noFlush{httptest.NewRecorder()}}
	s.Flush() // must not panic
}
