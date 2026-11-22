package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

func TestTokens(t *testing.T) {
	tok, hash := NewToken()
	raw, err := ParseToken(tok)
	if err != nil || string(TokenHash(raw)) != string(hash) {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", "!!!", base64.RawURLEncoding.EncodeToString([]byte("short"))} {
		if _, err := ParseToken(bad); !errors.Is(err, ErrToken) {
			t.Errorf("ParseToken(%q) = %v", bad, err)
		}
	}
	if string(PollHash(raw)) == string(hash) || string(InviteHash(tok)) == string(hash) {
		t.Error("hashes of different purposes collide")
	}
}

func TestSignIn(t *testing.T) {
	keys := crypto.GenerateAuthorityKeys()
	msg := SignInMessage("https://a.example.org", []byte{1}, nil, []byte{2}, keys.Kid())
	sig, err := keys.Sign(LabelSignIn, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignIn(keys.Bundle(), msg, sig.Bytes()); err != nil {
		t.Fatal(err)
	}
	other := SignInMessage("https://b.example.org", []byte{1}, nil, []byte{2}, keys.Kid())
	for name, tc := range map[string]struct{ msg, sig []byte }{
		"other server":      {other, sig.Bytes()},
		"malformed":         {msg, []byte("x")},
		"label of requests": {msg, must(keys.Sign(LabelRequest, msg)).Bytes()},
	} {
		if err := VerifySignIn(keys.Bundle(), tc.msg, tc.sig); !errors.Is(err, ErrSignIn) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestVerifyRequest(t *testing.T) {
	keys := crypto.GenerateAuthorityKeys()
	tok, _ := NewToken()
	raw := must(ParseToken(tok))
	now := time.Unix(1_800_000_000, 0)
	body := []byte("{}")
	good := must(SignRequest(keys, "/p", raw, body, now))
	r := NewReplay(16)
	if err := VerifyRequest(keys.Bundle(), good, "/p", TokenHash(raw), body, now, r); err != nil {
		t.Fatal(err)
	}
	header := func(h proofHeader) string { return base64.RawURLEncoding.EncodeToString(must(cbor.Marshal(h))) }
	sig := must(keys.Sign(LabelRequest, proofMessage("/p", TokenHash(raw), uint64(now.Unix()), make([]byte, 16), body))).Bytes()
	for _, tc := range []struct{ name, header string }{
		{"replay", good},
		{"empty", ""},
		{"too long", strings.Repeat("A", maxProofText+1)},
		{"not base64", "!!"},
		{"not cbor", base64.RawURLEncoding.EncodeToString([]byte{0xff})},
		{"short nonce", header(proofHeader{Time: uint64(now.Unix()), Nonce: []byte{1}, Sig: sig})},
		{"future", header(proofHeader{Time: uint64(now.Add(time.Minute).Unix()), Nonce: make([]byte, 16), Sig: sig})},
		{"huge time", header(proofHeader{Time: 1 << 63, Nonce: make([]byte, 16), Sig: sig})},
		{"bad signature container", header(proofHeader{Time: uint64(now.Unix()), Nonce: make([]byte, 16), Sig: []byte("x")})},
	} {
		if err := VerifyRequest(keys.Bundle(), tc.header, "/p", TokenHash(raw), body, now, r); !errors.Is(err, ErrProof) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	valid := header(proofHeader{Time: uint64(now.Unix()), Nonce: make([]byte, 16), Sig: sig})
	if err := VerifyRequest(keys.Bundle(), valid, "/p", TokenHash(raw), body, now, r); err != nil {
		t.Fatalf("hand-built proof: %v", err)
	}
}

func TestReplay(t *testing.T) {
	now := time.Unix(1000, 0)
	r := NewReplay(2)
	n := func(b byte) []byte { return append(make([]byte, 15), b) }
	if !r.fresh(n(1), now.Add(time.Minute), now) || !r.fresh(n(2), now.Add(time.Minute), now) {
		t.Fatal("fresh nonces refused")
	}
	if r.fresh(n(1), now.Add(time.Minute), now) {
		t.Fatal("replay accepted")
	}
	if r.fresh(n(3), now.Add(time.Minute), now) {
		t.Fatal("full cache must fail closed")
	}
	later := now.Add(2 * time.Minute)
	if !r.fresh(n(3), later.Add(time.Minute), later) || !r.fresh(n(1), later.Add(time.Minute), later) {
		t.Fatal("expired nonces not swept")
	}
}

func TestMiddleware(t *testing.T) {
	keys := crypto.GenerateAuthorityKeys()
	tok, hash := NewToken()
	raw := must(ParseToken(tok))
	lookupErr := error(nil)
	bundle := keys.Bundle().Bytes()
	lookup := func(_ context.Context, h []byte) (store.Session, error) {
		if lookupErr != nil {
			return store.Session{}, lookupErr
		}
		if string(h) != string(hash) {
			return store.Session{}, store.ErrNotFound
		}
		return store.Session{Account: [16]byte{7}, Bundle: bundle, Privileges: []string{"account.read"}}, nil
	}
	var got Session
	var anonymous bool
	h := Middleware(lookup, NewReplay(16), time.Now, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, anonymous = SessionFrom(r.Context())
		anonymous = !anonymous
	}))
	do := func(authz, proof string) int {
		r := httptest.NewRequest(http.MethodPost, "/p", strings.NewReader("{}"))
		if authz != "" {
			r.Header.Set(HeaderAuthorization, authz)
			r.Header.Set(HeaderProof, proof)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if do("", "") != http.StatusOK || !anonymous {
		t.Fatal("anonymous request")
	}
	if do("Symbolon "+tok, must(SignRequest(keys, "/p", raw, []byte("{}"), time.Now()))) != http.StatusOK || got.Account != [16]byte{7} || !got.Has("account.read") || got.Has("vault.write") {
		t.Fatalf("authenticated request: %+v", got)
	}
	lookupErr = errors.New("database down")
	if c := do("Symbolon "+tok, must(SignRequest(keys, "/p", raw, []byte("{}"), time.Now()))); c != http.StatusUnauthorized {
		t.Errorf("lookup failure: %d", c)
	}
	lookupErr = nil
	bundle = []byte("corrupt")
	if c := do("Symbolon "+tok, must(SignRequest(keys, "/p", raw, []byte("{}"), time.Now()))); c != http.StatusUnauthorized {
		t.Errorf("corrupt stored bundle: %d", c)
	}

	r := httptest.NewRequest(http.MethodPost, "/p", errReader{})
	r.Header.Set(HeaderAuthorization, "Symbolon "+tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unreadable body: %d", w.Code)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

func TestInterceptor(t *testing.T) {
	i := NewInterceptor()
	next := func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) { return nil, nil }
	// A request without a method descriptor declares nothing: denied.
	_, err := i.WrapUnary(next)(context.Background(), connect.NewRequest(&emptypb.Empty{}))
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodePermissionDenied {
		t.Fatalf("undeclared method: %v", err)
	}
	if MethodPrivilege(connect.Spec{}) != "" {
		t.Error("privilege without descriptor")
	}
	stream := i.WrapStreamingHandler(func(context.Context, connect.StreamingHandlerConn) error { return nil })
	if err := stream(context.Background(), fakeConn{}); err == nil {
		t.Error("undeclared streaming method allowed")
	}
	if i.WrapStreamingClient(nil) != nil {
		t.Error("client wrapper changed the function")
	}
}

type fakeConn struct{ connect.StreamingHandlerConn }

func (fakeConn) Spec() connect.Spec { return connect.Spec{} }

func TestRejectPRF(t *testing.T) {
	for _, tc := range []struct {
		json string
		want error
	}{
		{`{"clientExtensionResults":{}}`, nil},
		{`{"clientExtensionResults":{"credProps":{"rk":true}}}`, nil},
		{`{"clientExtensionResults":{"prf":{"enabled":true}}}`, ErrPRFOutput},
		{`{"clientExtensionResults":{"other":{"results":{"first":"x"}}}}`, ErrPRFOutput},
		{`not json`, ErrWebAuthn},
	} {
		if err := rejectPRF([]byte(tc.json)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.json, err, tc.want)
		}
	}
}

func TestWebAuthnErrors(t *testing.T) {
	if _, err := NewWebAuthn(nil, []string{"not-an-origin"}); err == nil {
		t.Error("invalid opaque origin accepted")
	}
	w, err := NewWebAuthn([]string{DefaultOrigin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ok := []byte(`{"clientExtensionResults":{}}`)
	if _, err := w.FinishLogin([]byte{1}, nil, []byte("junk"), ok); err == nil {
		t.Error("junk session data accepted")
	}
	if _, err := w.FinishLogin([]byte{1}, nil, []byte("{}"), ok); !errors.Is(err, ErrWebAuthn) {
		t.Errorf("unparsable assertion: %v", err)
	}
	if _, err := w.FinishRegistration([]byte{1}, "h", []byte("junk"), ok); err == nil {
		t.Error("junk session data accepted")
	}
	if _, err := w.FinishLogin([]byte{1}, nil, []byte("{}"), []byte(`{"clientExtensionResults":{"prf":{}}}`)); !errors.Is(err, ErrPRFOutput) {
		t.Errorf("PRF in assertion: %v", err)
	}
	if _, err := w.FinishRegistration([]byte{1}, "h", []byte("{}"), []byte(`{"clientExtensionResults":{"prf":{}}}`)); !errors.Is(err, ErrPRFOutput) {
		t.Errorf("PRF in attestation: %v", err)
	}
	if _, err := DecodeCredentials([][]byte{[]byte("junk")}); err == nil {
		t.Error("junk credential accepted")
	}
	if _, _, err := w.BeginLogin([]byte{1}, nil, make([]byte, 32)); err == nil {
		t.Error("login without credentials")
	}
}
