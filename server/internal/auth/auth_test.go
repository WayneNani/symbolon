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
	msg := SignInMessage("https://a.example.org", []byte{1}, nil, []byte{2}, make([]byte, 32))
	sig, err := keys.Sign(LabelSignIn, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignIn(keys.Bundle(), msg, sig.Bytes()); err != nil {
		t.Fatal(err)
	}
	other := SignInMessage("https://b.example.org", []byte{1}, nil, []byte{2}, make([]byte, 32))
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

// nonces is an in-memory NonceFunc for unit tests.
type nonces struct {
	seen map[string]bool
	err  error
}

func (n *nonces) use(nonce []byte, _ time.Time) (bool, error) {
	if n.err != nil {
		return false, n.err
	}
	if n.seen[string(nonce)] {
		return false, nil
	}
	n.seen[string(nonce)] = true
	return true, nil
}

func TestVerifyRequest(t *testing.T) {
	key := crypto.GenerateSessionKey()
	tok, _ := NewToken()
	raw := must(ParseToken(tok))
	now := time.Unix(1_800_000_000, 0)
	body := []byte("{}")
	good := SignRequest(key, "/p", raw, body, now)
	n := &nonces{seen: map[string]bool{}}
	if err := VerifyRequest(key.Public(), good, "/p", TokenHash(raw), body, now, n.use); err != nil {
		t.Fatal(err)
	}
	header := func(h proofHeader) string { return base64.RawURLEncoding.EncodeToString(must(cbor.Marshal(h))) }
	sig := must(key.Sign(LabelRequest, proofMessage("/p", TokenHash(raw), uint64(now.Unix()), make([]byte, 16), body)))
	for _, tc := range []struct{ name, header string }{
		{"replay", good},
		{"empty", ""},
		{"too long", strings.Repeat("A", maxProofText+1)},
		{"not base64", "!!"},
		{"not cbor", base64.RawURLEncoding.EncodeToString([]byte{0xff})},
		{"short nonce", header(proofHeader{Time: uint64(now.Unix()), Nonce: []byte{1}, Sig: sig})},
		{"stale", header(proofHeader{Time: uint64(now.Add(-ProofMaxAge - time.Second).Unix()), Nonce: make([]byte, 16), Sig: sig})},
		{"future", header(proofHeader{Time: uint64(now.Add(time.Minute).Unix()), Nonce: make([]byte, 16), Sig: sig})},
		{"huge time", header(proofHeader{Time: 1 << 63, Nonce: make([]byte, 16), Sig: sig})},
		{"bad signature", header(proofHeader{Time: uint64(now.Unix()), Nonce: make([]byte, 16), Sig: []byte("x")})},
	} {
		// None of these verifies under the session key, so none may name the clock (SV-11): a stale time with a
		// signature over another time is an invalid proof, not a clock problem.
		if err := VerifyRequest(key.Public(), tc.header, "/p", TokenHash(raw), body, now, n.use); !errors.Is(err, ErrProof) ||
			errors.Is(err, ErrProofTime) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	valid := header(proofHeader{Time: uint64(now.Unix()), Nonce: make([]byte, 16), Sig: sig})
	if err := VerifyRequest(key.Public(), valid, "/p", TokenHash(raw), body, now, n.use); err != nil {
		t.Fatalf("hand-built proof: %v", err)
	}
	broken := &nonces{err: errors.New("database down")}
	if err := VerifyRequest(key.Public(), good, "/p", TokenHash(raw), body, now, broken.use); !errors.Is(err, ErrNonceStore) {
		t.Errorf("nonce store failure: %v", err)
	}
}

type fakeSessions struct {
	hash    []byte
	session store.Session
	err     error
	nonces
}

func (f *fakeSessions) SessionByToken(_ context.Context, h []byte) (store.Session, error) {
	if f.err != nil {
		return store.Session{}, f.err
	}
	if string(h) != string(f.hash) {
		return store.Session{}, store.ErrNotFound
	}
	return f.session, nil
}

func (f *fakeSessions) UseNonce(_ context.Context, nonce []byte, until time.Time) (bool, error) {
	return f.use(nonce, until)
}

func TestMiddleware(t *testing.T) {
	key := crypto.GenerateSessionKey()
	tok, hash := NewToken()
	raw := must(ParseToken(tok))
	f := &fakeSessions{hash: hash, nonces: nonces{seen: map[string]bool{}},
		session: store.Session{Account: [16]byte{7}, SessionKey: key.Public().Bytes(), Privileges: []string{"account.read"}}}
	var got Session
	var anonymous bool
	h := Middleware(f, time.Now, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	proof := func() string { return SignRequest(key, "/p", raw, []byte("{}"), time.Now()) }
	if do("", "") != http.StatusOK || !anonymous {
		t.Fatal("anonymous request")
	}
	if do("Symbolon "+tok, proof()) != http.StatusOK || got.Account != [16]byte{7} || !got.Has("account.read") || got.Has("vault.write") {
		t.Fatalf("authenticated request: %+v", got)
	}
	f.nonces.err = errors.New("database down")
	if c := do("Symbolon "+tok, proof()); c != http.StatusUnauthorized {
		t.Errorf("nonce store failure: %d", c)
	}
	f.nonces.err = nil
	f.err = errors.New("database down")
	if c := do("Symbolon "+tok, proof()); c != http.StatusUnauthorized {
		t.Errorf("lookup failure: %d", c)
	}
	f.err = nil
	f.session.SessionKey = []byte("corrupt")
	if c := do("Symbolon "+tok, proof()); c != http.StatusUnauthorized {
		t.Errorf("corrupt stored session key: %d", c)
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

type fakeConn struct {
	connect.StreamingHandlerConn
	spec connect.Spec
}

func (c fakeConn) Spec() connect.Spec { return c.spec }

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
	if _, err := NewWebAuthn(DefaultRPID, nil, []string{"not-an-origin"}); err == nil {
		t.Error("invalid opaque origin accepted")
	}
	w, err := NewWebAuthn(DefaultRPID, []string{DefaultOrigin}, nil)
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
