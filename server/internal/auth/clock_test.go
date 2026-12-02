package auth

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestMiddlewareClock (spec/05 SV-11): a valid proof outside the window is refused with Unauthenticated and the
// detail ProofTimeRejected carrying the server's clock; a stale proof that does not verify gets the generic refusal
// without the detail, so a token alone tells nothing about the clock.
func TestMiddlewareClock(t *testing.T) {
	key := crypto.GenerateSessionKey()
	tok, hash := NewToken()
	raw := must(ParseToken(tok))
	server := time.Unix(1_800_000_000, 0)
	f := &fakeSessions{hash: hash, nonces: nonces{seen: map[string]bool{}},
		session: store.Session{Account: [16]byte{7}, SessionKey: key.Public().Bytes()}}
	h := Middleware(f, func() time.Time { return server }, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("next handler reached")
	}))
	do := func(proof string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/p", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/proto")
		r.Header.Set(HeaderAuthorization, "Symbolon "+tok)
		r.Header.Set(HeaderProof, proof)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	type detail struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	type body struct {
		Code    string   `json:"code"`
		Details []detail `json:"details"`
	}
	for name, offset := range map[string]time.Duration{"behind": -2 * time.Minute, "ahead": 5 * time.Minute} {
		w := do(SignRequest(key, "/p", raw, []byte("{}"), server.Add(offset)))
		var b body
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			t.Fatalf("%s: %v %q", name, err, w.Body.String())
		}
		if w.Code != http.StatusUnauthorized || b.Code != "unauthenticated" || len(b.Details) != 1 ||
			b.Details[0].Type != "symbolon.v1.ProofTimeRejected" {
			t.Fatalf("%s: %d %+v", name, w.Code, b)
		}
		v, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(b.Details[0].Value, "="))
		if err != nil {
			t.Fatal(err)
		}
		var d symbolonv1.ProofTimeRejected
		if err := proto.Unmarshal(v, &d); err != nil || d.GetServerTime() != server.Unix() {
			t.Fatalf("%s: server time %d %v", name, d.GetServerTime(), err)
		}
	}
	forged := do(SignRequest(crypto.GenerateSessionKey(), "/p", raw, []byte("{}"), server.Add(-2*time.Minute)))
	if forged.Code != http.StatusUnauthorized || strings.Contains(forged.Body.String(), "ProofTimeRejected") {
		t.Fatalf("stale proof of another key: %d %s", forged.Code, forged.Body.String())
	}
}
