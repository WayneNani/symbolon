package eso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/machinehost"
	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

// fakeSource serves fixed vaults or a fixed error and counts its calls.
type fakeSource struct {
	vaults map[string]machinehost.Vault
	err    error
	calls  atomic.Int32
}

func (f *fakeSource) Vault(_ context.Context, name string) (machinehost.Vault, error) {
	f.calls.Add(1)
	if f.err != nil {
		return machinehost.Vault{}, f.err
	}
	v, found := f.vaults[name]
	if !found {
		return machinehost.Vault{}, machine.ErrUnknownVault
	}
	return v, nil
}

var (
	idDB    = logs.ID{0x01, 0x23, 0xab, 0xcd, 0x01}
	idDup1  = logs.ID{0x02, 0x00, 0x00, 0x00, 0x01}
	idDup2  = logs.ID{0x02, 0x00, 0x00, 0x00, 0x02}
	idSSH   = logs.ID{0x03}
	idEmpty = logs.ID{0x04}
)

const sshValue = "-----BEGIN OPENSSH PRIVATE KEY-----test-----END OPENSSH PRIVATE KEY-----"

func prodVault() machinehost.Vault {
	return machinehost.Vault{Secrets: []machine.Secret{
		{Item: idDB, Name: "DB", Fields: []machine.Field{{Kind: items.KindUsername, Label: "user", Value: "app"},
			{Kind: items.KindPassword, Value: "s3cret-db"}}},
		{Item: idDup1, Name: "DUP", Fields: []machine.Field{{Kind: items.KindAPIKey, Value: "one"}}},
		{Item: idDup2, Name: "DUP", Fields: []machine.Field{{Kind: items.KindAPIKey, Value: "two"}}},
		{Item: idSSH, Name: "DEPLOY_KEY", Fields: []machine.Field{{Kind: items.KindSSHPrivateKey, Value: sshValue},
			{Kind: items.KindText, Label: "comment", Value: "#deploy"}, {Kind: items.KindText, Label: "host", Value: "zeta"}}},
		{Item: idEmpty, Name: "EMPTY"},
		{Item: logs.ID{0x05}, Name: "NOTE_FIRST", Fields: []machine.Field{{Kind: items.KindText, Value: "note"},
			{Kind: items.KindAPIKey, Value: "the-key"}}},
	}}
}

// rig is a handler over a source with a fixed clock and a log buffer.
type rig struct {
	h     *Handler
	src   *fakeSource
	log   *bytes.Buffer
	clock time.Time
	ready atomic.Bool
}

func newRig(t testing.TB, src machinehost.Source) *rig {
	t.Helper()
	r := &rig{log: &bytes.Buffer{}, clock: time.Unix(1_000_000, 0)}
	if f, isFake := src.(*fakeSource); isFake {
		r.src = f
	}
	r.ready.Store(true)
	cfg := mustConfig(t, configJSON(
		clientJSON("eso", tokenA, false, "symbolon://prod/*", "symbolon://stage/DB/user", "symbolon://other/*"),
		clientJSON("keys", tokenB, true, "symbolon://prod/DEPLOY_KEY")))
	r.h = &Handler{Config: cfg, Source: src, Logger: slog.New(slog.NewJSONHandler(r.log, nil)),
		Ready: r.ready.Load, Now: func() time.Time { return r.clock }}
	return r
}

func fakeProd() *fakeSource {
	return &fakeSource{vaults: map[string]machinehost.Vault{"prod": prodVault(), "stage": prodVault()}}
}

// do sends a request and returns status and body.
func (r *rig) do(method, target, token string) (int, string) {
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return r.send(req)
}

func (r *rig) send(req *http.Request) (int, string) {
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	hd := w.Result().Header
	if hd.Get("Content-Type") != "application/json" || hd.Get("Cache-Control") != "no-store" ||
		hd.Get("X-Content-Type-Options") != "nosniff" || len(hd) != 3 {
		panic(fmt.Sprintf("headers %v", hd))
	}
	return w.Code, w.Body.String()
}

func get(ref string) string { return Path + "?ref=" + ref }

func value(v string) string {
	b, _ := json.Marshal(map[string]string{"value": v})
	return string(b)
}

func errBody(code string) string { return `{"error":"` + code + `"}` }

// TestStatusCodes: KE-9, KE-11. 404 only for an item or field absent from a verified vault.
func TestStatusCodes(t *testing.T) {
	r := newRig(t, fakeProd())
	for _, tc := range []struct {
		method, target, token string
		status                int
		body                  string
	}{
		{"GET", get("symbolon://prod/DB"), tokenA, 200, value("s3cret-db")},
		{"GET", get("symbolon://prod/DB/user"), tokenA, 200, value("app")},
		{"GET", get("symbolon://prod/DB/password"), tokenA, 200, value("s3cret-db")},
		{"GET", get("symbolon://prod/id:0123abcd"), tokenA, 200, value("s3cret-db")},
		{"GET", get("symbolon://prod/id:0200000001/api-key"), tokenA, 200, value("one")},
		{"GET", get("symbolon://prod/DEPLOY_KEY/comment"), tokenA, 200, value("#deploy")},
		{"GET", get("symbolon://prod/DEPLOY_KEY/host"), tokenA, 200, value("zeta")},
		{"GET", get("symbolon://prod/NOTE_FIRST"), tokenA, 200, value("the-key")},
		{"GET", get("symbolon://prod/NOTE_FIRST/text"), tokenA, 200, value("note")},
		{"GET", get("symbolon://stage/DB/user"), tokenA, 200, value("app")},
		{"GET", get("symbolon://prod/MISSING"), tokenA, 404, errBody(codeNotFound)},
		{"GET", get("symbolon://prod/DB/nofield"), tokenA, 404, errBody(codeNotFound)},
		{"GET", get("symbolon://prod/EMPTY"), tokenA, 404, errBody(codeNotFound)},
		{"GET", get("symbolon://prod/id:ffffffff"), tokenA, 404, errBody(codeNotFound)},
		{"GET", get("symbolon://prod/DUP"), tokenA, 409, errBody(codeAmbiguous)},
		{"GET", get("symbolon://prod/id:02000000"), tokenA, 409, errBody(codeAmbiguous)},
		{"GET", get("symbolon://prod/DEPLOY_KEY"), tokenA, 403, errBody(codeForbidden)},
		{"GET", get("symbolon://prod/DEPLOY_KEY/ssh-private-key"), tokenA, 403, errBody(codeForbidden)},
		{"GET", get("symbolon://prod/DEPLOY_KEY"), tokenB, 200, value(sshValue)},
		{"GET", get("symbolon://stage/DB"), tokenA, 403, errBody(codeForbidden)},
		{"GET", get("symbolon://other/DB"), tokenA, 403, errBody(codeForbidden)}, // allowed, but no grant
		{"GET", get("symbolon://prod/DB"), "", 401, errBody(codeAuth)},
		{"GET", get("symbolon://prod/DB"), tokenB, 403, errBody(codeForbidden)},
		{"POST", get("symbolon://prod/DB"), tokenA, 405, errBody(codeMethod)},
		{"HEAD", get("symbolon://prod/DB"), tokenA, 405, errBody(codeMethod)},
		{"GET", "/v1/secrets?ref=symbolon://prod/DB", tokenA, 400, errBody(codeBadRequest)},
		{"GET", "/", tokenA, 400, errBody(codeBadRequest)},
		{"GET", "/v1/secret/", tokenA, 400, errBody(codeBadRequest)},
		{"GET", Path, tokenA, 400, errBody(codeBadRequest)},
	} {
		status, body := r.do(tc.method, tc.target, tc.token)
		if status != tc.status || body != tc.body {
			t.Fatalf("%s %s: %d %s, want %d %s", tc.method, tc.target, status, body, tc.status, tc.body)
		}
	}
}

// TestSourceErrors: KE-11 for failures of the source; never 404.
func TestSourceErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{machine.ErrUnknownVault, 403},
		{machine.ErrRevoked, 403},
		{machine.ErrNoEnvelope, 502},
		{machine.ErrNoCache, 503},
		{machine.ErrExpired, 503},
		{fmt.Errorf("wrapped: %w", machine.ErrUnreachable), 503},
		{context.DeadlineExceeded, 503},
		{context.Canceled, 503},
		{sync.ErrRollback, 502},
		{sync.ErrFork, 502},
		{machine.ErrTrust, 502},
		{sync.ErrNotFound, 502}, // the server withholds data: not a verified absence
		{errors.New("anything"), 502},
	} {
		r := newRig(t, &fakeSource{err: tc.err})
		status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA)
		if status != tc.status {
			t.Fatalf("%v: %d, want %d", tc.err, status, tc.status)
		}
	}
}

// TestAuth: KE-6. Only a single well-formed bearer token of a configured client is accepted; the source is never
// asked before.
func TestAuth(t *testing.T) {
	r := newRig(t, fakeProd())
	target := get("symbolon://prod/DB")
	for name, hdr := range map[string][]string{
		"none":         nil,
		"basic":        {"Basic " + tokenA},
		"lower bearer": {"bearer " + tokenA},
		"no space":     {"Bearer" + tokenA},
		"two spaces":   {"Bearer  " + tokenA},
		"wrong token":  {"Bearer " + strings.Repeat("Z", 50)},
		"hash":         {"Bearer " + TokenHash(tokenA)},
		"short":        {"Bearer abc"},
		"trailing":     {"Bearer " + tokenA + " "},
		"twice":        {"Bearer " + tokenA, "Bearer " + tokenA},
		"bare token":   {tokenA},
	} {
		req := httptest.NewRequest("GET", target, nil)
		for _, v := range hdr {
			req.Header.Add("Authorization", v)
		}
		if status, body := r.send(req); status != 401 || body != errBody(codeAuth) {
			t.Fatalf("%s: %d %s", name, status, body)
		}
	}
	if n := r.src.calls.Load(); n != 0 {
		t.Fatalf("source asked %d times before authentication", n)
	}
}

// TestAllowList: KE-8. A disallowed reference is refused before any fetch.
func TestAllowList(t *testing.T) {
	r := newRig(t, fakeProd())
	for _, ref := range []string{"symbolon://stage/DB", "symbolon://stage/DB/password", "symbolon://staging/DB",
		"symbolon://Prod/DB"} {
		if status, _ := r.do("GET", get(ref), tokenA); status != 403 {
			t.Fatalf("%s: %d", ref, status)
		}
	}
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenB); status != 403 {
		t.Fatal("token B reads outside its rule")
	}
	if n := r.src.calls.Load(); n != 0 {
		t.Fatalf("source asked %d times for disallowed references", n)
	}
}

// TestRequestShape: KE-5, KE-7. Bodies, extra or repeated parameters, encodings and hostile references are 400.
func TestRequestShape(t *testing.T) {
	r := newRig(t, fakeProd())
	for _, target := range []string{
		Path + "?ref=symbolon://prod/DB&ref=symbolon://prod/DB",
		Path + "?ref=symbolon://prod/DB&x=1",
		Path + "?x=symbolon://prod/DB",
		Path + "?ref=symbolon://prod/DB;x",
		Path + "?ref=symbolon://prod/DB&%zz",
		Path + "?ref=symbolon%3A%2F%2Fprod%2FDB%2F..%2F..",
		Path + "?ref=symbolon://prod/D%2542",
		Path + "?ref=symbolon://prod/DB%00",
		Path + "?ref=symbolon://prod/DB@1",
		Path + "?ref=%zz",
		Path + "?ref=",
		Path + "?ref",
	} {
		if status, body := r.do("GET", target, tokenA); status != 400 || body != errBody(codeBadRequest) {
			t.Fatalf("%s: %d %s", target, status, body)
		}
	}
	// A percent-encoded but valid reference decodes once and is fine.
	if status, _ := r.do("GET", Path+"?ref=symbolon%3A%2F%2Fprod%2FDB", tokenA); status != 200 {
		t.Fatalf("encoded reference: %d", status)
	}
	req := httptest.NewRequest("GET", get("symbolon://prod/DB"), strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	if status, _ := r.send(req); status != 400 {
		t.Fatalf("body: %d", status)
	}
	req = httptest.NewRequest("GET", get("symbolon://prod/DB"), nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	req.ContentLength = -1
	if status, _ := r.send(req); status != 400 {
		t.Fatalf("chunked body: %d", status)
	}
}

// TestReady: KE-15. Not ready is 503 for every authenticated or unauthenticated request.
func TestReady(t *testing.T) {
	r := newRig(t, fakeProd())
	r.ready.Store(false)
	if status, body := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 503 || body != errBody(codeUnavail) {
		t.Fatalf("%d %s", status, body)
	}
}

// TestRateLimit: KE-13. The bucket applies before authentication and refills with the clock.
func TestRateLimit(t *testing.T) {
	r := newRig(t, fakeProd())
	for i := range Burst {
		if status, _ := r.do("GET", get("symbolon://prod/DB"), ""); status != 401 {
			t.Fatalf("request %d: %d", i, status)
		}
	}
	if status, body := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 429 || body != errBody(codeLimited) {
		t.Fatalf("after the burst: %d %s", status, body)
	}
	r.clock = r.clock.Add(time.Second / Rate)
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 200 {
		t.Fatalf("after one refill: %d", status)
	}
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 429 {
		t.Fatalf("second after one refill: %d", status)
	}
	// A clock that goes backwards adds nothing, and the refill resumes only once it passes the last refill again.
	r.clock = r.clock.Add(-time.Hour)
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 429 {
		t.Fatal("backwards clock refilled")
	}
	r.clock = r.clock.Add(time.Second / Rate)
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 429 {
		t.Fatal("refill after a backwards clock")
	}
	r.clock = r.clock.Add(3 * time.Hour)
	// A full bucket loses nothing when the clock steps back and forth below the last refill.
	full := newRig(t, fakeProd())
	full.do("GET", "/", "") // the bucket starts here
	full.clock = full.clock.Add(-time.Second)
	full.do("GET", "/", "")
	full.clock = full.clock.Add(time.Second / 2)
	for i := range Burst - 2 {
		if status, _ := full.do("GET", "/", ""); status == 429 {
			t.Fatalf("request %d limited after a clock step", i)
		}
	}
	for i := range Burst {
		if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 200 {
			t.Fatalf("refilled request %d: %d", i, status)
		}
	}
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 429 {
		t.Fatal("refill above the burst")
	}
}

// TestLogsWithoutSecrets: KE-14. One line per request; no value, token or token hash; references only once
// validated.
func TestLogsWithoutSecrets(t *testing.T) {
	r := newRig(t, fakeProd())
	r.do("GET", get("symbolon://prod/DB"), tokenA)
	r.do("GET", get("symbolon://prod/DEPLOY_KEY"), tokenB)
	r.do("GET", get("symbolon://prod/DB/user"), tokenA)
	r.do("GET", get("symbolon://stage/DB"), tokenA)
	r.do("GET", Path+"?ref=symbolon://prod/"+strings.Repeat("Z", 20)+"%0aINJECTED", tokenA)
	r.do("GET", get("symbolon://prod/DB"), strings.Repeat("W", 50))
	out := r.log.String()
	for _, secret := range []string{"s3cret-db", sshValue, "OPENSSH", tokenA, tokenB, TokenHash(tokenA),
		TokenHash(tokenB), strings.Repeat("W", 50), "INJECTED", `"app"`} {
		if strings.Contains(out, secret) {
			t.Fatalf("log contains %q:\n%s", secret, out)
		}
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 6 {
		t.Fatalf("%d log lines", len(lines))
	}
	var first map[string]any
	ok(t, json.Unmarshal([]byte(lines[0]), &first))
	if first["level"] != "INFO" || first["client"] != "eso" || first["ref"] != "symbolon://prod/DB" || first["status"] != 200.0 ||
		first["error"] != "-" || first["cached"] != false {
		t.Fatalf("first line %v", first)
	}
	var last map[string]any
	ok(t, json.Unmarshal([]byte(lines[5]), &last))
	if last["client"] != "-" || last["ref"] != "-" || last["error"] != codeAuth {
		t.Fatalf("last line %v", last)
	}
	var forbidden map[string]any
	ok(t, json.Unmarshal([]byte(lines[3]), &forbidden))
	if forbidden["ref"] != "symbolon://stage/DB" || forbidden["error"] != codeForbidden {
		t.Fatalf("forbidden line %v", forbidden)
	}
}

// TestServerErrorsLogWarn: 5xx are logged at warning level and say whether the cache served.
func TestServerErrorsLogWarn(t *testing.T) {
	r := newRig(t, &fakeSource{err: sync.ErrRollback})
	r.do("GET", get("symbolon://prod/DB"), tokenA)
	if !strings.Contains(r.log.String(), `"level":"WARN"`) {
		t.Fatalf("log %s", r.log.String())
	}
	r = newRig(t, &fakeSource{err: machine.ErrExpired})
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 503 || !strings.Contains(r.log.String(), `"level":"WARN"`) {
		t.Fatalf("503: %d %s", status, r.log.String())
	}
	r = newRig(t, &fakeSource{vaults: map[string]machinehost.Vault{"prod": {Secrets: prodVault().Secrets, Offline: true}}})
	if status, _ := r.do("GET", get("symbolon://prod/DB"), tokenA); status != 200 {
		t.Fatal(status)
	}
	if !strings.Contains(r.log.String(), `"cached":true`) {
		t.Fatalf("log %s", r.log.String())
	}
}

// TestMaliciousServer: K1. A forged blob is a validation failure: 502 without a value, even though a cache entry
// exists, and nothing is reused.
func TestMaliciousServer(t *testing.T) {
	w := machineworld.New(t, 1_000_000, "prod", "")
	w.Put(machineworld.APIKey("API", "v1"))
	honest := true
	w.Route = func() (sync.Transport, error) {
		if honest {
			return w.Session(), nil
		}
		return hook{Transport: w.Session(), getBlobs: func(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
			bs, err := w.Session().GetBlobs(ctx, v, refs)
			for i := range bs {
				bs[i].Bytes = bytes.Clone(bs[i].Bytes)
				bs[i].Bytes[len(bs[i].Bytes)/2] ^= 1
			}
			return bs, err
		}}, nil
	}
	s := machinehost.NewMachineSource(w.Machine, w.Dial, 0, w.Now)
	_, err := s.Vault(w.Ctx, "prod")
	ok(t, err)
	honest = false
	w.Put(machineworld.APIKey("OTHER", "v2"))
	r := newRig(t, s)
	r.h.Now = w.Now
	status, body := r.do("GET", get("symbolon://prod/API"), tokenA)
	if status != 502 || body != errBody(codeGateway) {
		t.Fatalf("forged blob: %d %s", status, body)
	}
}
