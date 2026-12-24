package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// server returns a handler of the world's broker and the buffer of its audit log.
func server(t *testing.T) (*Handler, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	w, b, _ := setup(t)
	w.clock.Store(t0 + 10)
	var audit, logs bytes.Buffer
	h := NewHandler(b, NewAudit(w.now, nil, &audit), slog.New(slog.NewJSONHandler(&logs, nil)), w.now)
	return h, &audit, &logs
}

func post(h http.Handler, path, method, auth, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	ok(t, json.Unmarshal(rec.Body.Bytes(), &e))
	return e.Error
}

func TestHandler(t *testing.T) {
	h, audit, _ := server(t)
	key := jobKey(t)
	body := `{"role":"deploy","ssh_public_key":"` + key.AuthorizedKey("") + `"}`
	rec := post(h, ExchangePath, http.MethodPost, "Bearer "+token(nil), body)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for k, v := range map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store",
		"X-Content-Type-Options": "nosniff"} {
		if rec.Header().Get(k) != v {
			t.Errorf("%s: %q", k, rec.Header().Get(k))
		}
	}
	if rec.Header().Get("Server") != "" {
		t.Error("Server header")
	}
	r, err := DecodeResponse(rec.Body.Bytes(), key.PublicBlob())
	ok(t, err)
	if r.Secrets[0].Value != "k-123" || r.Postgres == nil || r.SSH == nil {
		t.Fatalf("%+v", r)
	}
	for _, c := range []struct {
		name, path, method, auth, body string
		code                           int
		err                            string
	}{
		{"other path", "/v1/exchange/x", http.MethodPost, "", "", 404, "not_found"},
		{"root", "/", http.MethodGet, "", "", 404, "not_found"},
		{"GET", ExchangePath, http.MethodGet, "", "", 405, "method_not_allowed"},
		{"no bearer", ExchangePath, http.MethodPost, "", `{"role":"deploy"}`, 401, "unauthorized"},
		{"basic auth", ExchangePath, http.MethodPost, "Basic eDp5", `{"role":"deploy"}`, 401, "unauthorized"},
		{"replayed", ExchangePath, http.MethodPost, "Bearer " + token(nil), body, 401, "unauthorized"},
		{"unknown member", ExchangePath, http.MethodPost, "Bearer " + token(nil), `{"role":"deploy","x":1}`, 400,
			"bad_request"},
		{"not JSON", ExchangePath, http.MethodPost, "Bearer " + token(nil), `{`, 400, "bad_request"},
		{"body too large", ExchangePath, http.MethodPost, "Bearer " + token(nil),
			`{"role":"` + strings.Repeat("a", MaxBody) + `"}`, 400, "bad_request"},
		{"forbidden", ExchangePath, http.MethodPost, "Bearer " + token(func(_, c map[string]any) { c["jti"] = 2 }),
			`{"role":"admin"}`, 403, "forbidden"},
	} {
		rec := post(h, c.path, c.method, c.auth, c.body)
		if rec.Code != c.code {
			t.Errorf("%s: %d", c.name, rec.Code)
			continue
		}
		if e := errorCode(t, rec); e != c.err {
			t.Errorf("%s: %s", c.name, e)
		}
	}
	n, err := VerifyChain(audit.Bytes())
	ok(t, err)
	if n != 8 { // the 404 and 405 answers are not audited
		t.Fatalf("%d audit records:\n%s", n, audit)
	}
}

// TestAuditWithoutSecrets: the audit log and the service log never contain a token, a value, a password or a key
// (BR-33, B15); refusals carry their reason.
func TestAuditWithoutSecrets(t *testing.T) {
	h, audit, logs := server(t)
	key := jobKey(t)
	tok := token(nil)
	rec := post(h, ExchangePath, http.MethodPost, "Bearer "+tok,
		`{"role":"deploy","ssh_public_key":"`+key.AuthorizedKey("")+`"}`)
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	var r Response
	ok(t, json.Unmarshal(rec.Body.Bytes(), &r))
	post(h, ExchangePath, http.MethodPost, "Bearer "+tok,
		`{"role":"deploy","ssh_public_key":"`+key.AuthorizedKey("")+`"}`)
	post(h, ExchangePath, http.MethodPost, "Bearer "+token(func(_, c map[string]any) { c["repository"] = "x\ny/z" }),
		`{"role":"deploy"}`)
	all := audit.String() + logs.String()
	noSecret(t, all)
	for _, s := range []string{tok, r.Postgres.Password, r.SSH.Certificate} {
		if strings.Contains(all, s) {
			t.Fatalf("leak of %q", s)
		}
	}
	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	var first, second, third Record
	ok(t, json.Unmarshal([]byte(lines[0]), &first))
	ok(t, json.Unmarshal([]byte(lines[1]), &second))
	ok(t, json.Unmarshal([]byte(lines[2]), &third))
	if first.Outcome != "issued" || first.Status != 200 || first.PGRole == "" || first.SSH == nil || first.ID == "" {
		t.Fatalf("%+v", first)
	}
	if second.Outcome != "refused" || second.Status != 401 || !strings.Contains(second.Reason, "replayed") {
		t.Fatalf("%+v", second)
	}
	if third.Claims["repository"] != "x?y/z" || third.Status != 403 {
		t.Fatalf("%+v", third)
	}
}

// TestRateLimitBeforeParsing: the global bucket answers 429 before the token is parsed (BR-32).
func TestRateLimitBeforeParsing(t *testing.T) {
	h, _, _ := server(t)
	codes := map[int]int{}
	for i := 0; i < GlobalBurst+5; i++ {
		codes[post(h, ExchangePath, http.MethodPost, "Bearer x", `{"role":"deploy"}`).Code]++
	}
	if codes[401] != GlobalBurst || codes[429] != 5 {
		t.Fatal(codes)
	}
}

func TestStatus(t *testing.T) {
	for err, want := range map[error]int{ErrRequest: 400, ErrToken: 401, ErrGrant: 401, ErrForbidden: 403, ErrRateLimited: 429,
		ErrUpstream: 502, ErrUnavailable: 503, errors.New("other"): 503, ErrPolicy: 503} {
		if got, _ := status(err); got != want {
			t.Errorf("%v: %d", err, got)
		}
	}
}

func TestHealthHandler(t *testing.T) {
	ready := false
	h := healthHandler(func() bool { return ready })
	for path, code := range map[string]int{"/healthz": 200, "/readyz": 503, "/x": 404} {
		if c := post(h, path, http.MethodGet, "", "").Code; c != code {
			t.Errorf("%s: %d", path, c)
		}
	}
	ready = true
	if c := post(h, "/readyz", http.MethodGet, "", "").Code; c != 200 {
		t.Error(c)
	}
}

// failWriter fails every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestAudit(t *testing.T) {
	var a, b bytes.Buffer
	now := func() time.Time { return time.Unix(t0, 0) }
	au := NewAudit(now, nil, &a, &b)
	ok(t, au.Write(&Record{Outcome: "refused"}))
	ok(t, au.Write(&Record{Outcome: "issued"}))
	if a.String() != b.String() {
		t.Fatal("writers differ")
	}
	n, err := VerifyChain(a.Bytes())
	ok(t, err)
	if n != 2 {
		t.Fatal(n)
	}
	// A new process continues the chain from the last line of the file.
	au2 := NewAudit(now, LastLine(a.Bytes()), &a)
	ok(t, au2.Write(&Record{}))
	if n, err := VerifyChain(a.Bytes()); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	// An edited or deleted line breaks the chain; the first line's prev is free (rotation).
	lines := strings.Split(strings.TrimSpace(a.String()), "\n")
	if _, err := VerifyChain([]byte(lines[0] + "\n" + lines[2] + "\n")); err == nil {
		t.Fatal("deleted line")
	}
	edited := strings.Replace(a.String(), `"refused"`, `"issued"`, 1)
	if _, err := VerifyChain([]byte(edited)); err == nil {
		t.Fatal("edited line")
	}
	if n, err := VerifyChain([]byte(lines[1] + "\n\n" + lines[2])); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if _, err := VerifyChain([]byte("x\n")); err == nil {
		t.Fatal("garbage")
	}
	if string(LastLine([]byte("a\nb\n\n"))) != "b" || string(LastLine([]byte("a"))) != "a" {
		t.Fatal("LastLine")
	}
	// Write errors are reported after every writer was tried.
	var c bytes.Buffer
	au3 := NewAudit(now, nil, failWriter{}, &c, failWriter{})
	if err := au3.Write(&Record{}); err == nil || c.Len() == 0 {
		t.Fatal(err)
	}
	if clean(strings.Repeat("é", 200)) != strings.Repeat("?", maxAuditValue) {
		t.Fatal("clean")
	}
}

// TestHandlerAuditFailure: a failing audit log is reported in the service log.
func TestHandlerAuditFailure(t *testing.T) {
	h, _, logs := server(t)
	h.Audit = NewAudit(h.Now, nil, failWriter{})
	post(h, ExchangePath, http.MethodPost, "", "")
	if !strings.Contains(logs.String(), "disk full") {
		t.Fatal(logs.String())
	}
}

// TestRotatedVault (spec/07 MS-7): the broker reads on after its vault got a new key.
func TestRotatedVault(t *testing.T) {
	w := newWorld(t)
	w.put(apiKey("API_KEY", "k-1"))
	s := NewMachineSource(w.m, w.dial, 0, w.now)
	ctx := context.Background()
	_, err := s.Vault(ctx, "broker")
	ok(t, err)
	ok(t, w.e.RotateVault(ctx, w.admin, w.vault))
	w.put(apiKey("SECOND", "k-2"))
	v, err := s.Vault(ctx, "broker")
	ok(t, err)
	if len(v.Secrets) != 2 || v.Offline {
		t.Fatalf("%d secrets, offline %v", len(v.Secrets), v.Offline)
	}
}

// TestMachineSource: live fetches are reused within the window, cache hits are not, waiting callers give up with
// their context.
func TestMachineSource(t *testing.T) {
	w := newWorld(t)
	w.put(apiKey("API_KEY", "k-1"))
	calls := 0
	dial := func(ctx context.Context) (sync.Transport, error) {
		calls++
		return w.dial(ctx)
	}
	s := NewMachineSource(w.m, Dialer(dial), 15*time.Second, w.now)
	ctx := context.Background()
	v, err := s.Vault(ctx, "broker")
	ok(t, err)
	if v.Offline || len(v.Secrets) != 1 {
		t.Fatalf("%+v", v)
	}
	w.put(apiKey("API_KEY", "k-2"))
	v, _ = s.Vault(ctx, "broker")
	if calls != 1 || v.Secrets[0].Fields[0].Value != "k-1" {
		t.Fatal("reuse")
	}
	w.clock.Add(15)
	v, _ = s.Vault(ctx, "broker")
	if calls != 2 || v.Secrets[0].Fields[0].Value != "k-2" {
		t.Fatal("window over")
	}
	// Offline: the cache serves, and it is not reused.
	w.clock.Add(15)
	w.tr = func() (sync.Transport, error) { return nil, machine.ErrUnreachable }
	v, err = s.Vault(ctx, "broker")
	ok(t, err)
	if !v.Offline {
		t.Fatal("offline")
	}
	w.tr = nil
	v, _ = s.Vault(ctx, "broker")
	if v.Offline {
		t.Fatal("cache hit reused")
	}
	// A dial error other than unreachable, a vault without grant.
	w.clock.Add(15)
	w.tr = func() (sync.Transport, error) { return nil, errors.New("refused") }
	if _, err := s.Vault(ctx, "broker"); err == nil {
		t.Fatal("dial error")
	}
	w.tr = nil
	if _, err := s.Vault(ctx, "nope"); err == nil {
		t.Fatal("no grant")
	}
	// A caller waiting for the lock gives up with its context.
	s.lock <- struct{}{}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Vault(cctx, "broker"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	<-s.lock
}
