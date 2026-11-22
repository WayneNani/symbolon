package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// FuzzVerifyRequest feeds arbitrary Symbolon-Proof headers to the verifier: it must reject without panicking.
func FuzzVerifyRequest(f *testing.F) {
	keys := crypto.GenerateAuthorityKeys()
	tok, _ := NewToken()
	raw, _ := ParseToken(tok)
	now := time.Unix(1_800_000_000, 0)
	good, err := SignRequest(keys, "/p", raw, []byte("{}"), now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add("")
	f.Add("oWR0aW1lAA")
	r := NewReplay(1 << 10)
	f.Fuzz(func(t *testing.T, header string) {
		err := VerifyRequest(keys.Bundle(), header, "/p", TokenHash(raw), []byte("{}"), now, r)
		if err != nil && !errors.Is(err, ErrProof) {
			t.Fatalf("unexpected error type: %v", err)
		}
	})
}

// FuzzRejectPRF feeds arbitrary client responses to the PRF filter: it must never panic.
func FuzzRejectPRF(f *testing.F) {
	f.Add([]byte(`{"clientExtensionResults":{"prf":{"results":{"first":"x"}}}}`))
	f.Add([]byte(`{"clientExtensionResults":{}}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(_ *testing.T, b []byte) { _ = rejectPRF(b) })
}
