package auth_test

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/auth"
)

// TestVerifyDeletion: only a signature of the bundle's keys under "account-delete" over the exact request verifies
// (spec/05 §15.1 AD-1).
func TestVerifyDeletion(t *testing.T) {
	keys := crypto.GenerateAuthorityKeys()
	msg := auth.DeletionMessage("https://vault.example.org", make([]byte, 16), make([]byte, 16), make([]byte, 32), "alice")
	sig, err := keys.Sign(auth.LabelDeletion, msg)
	if err != nil {
		t.Fatal(err)
	}
	other, err := keys.Sign(auth.LabelSignIn, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.VerifyDeletion(keys.Bundle(), msg, sig.Bytes()); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	for name, tc := range map[string]struct {
		bundle *crypto.Bundle
		msg    []byte
		sig    []byte
	}{
		"sign-in label": {keys.Bundle(), msg, other.Bytes()},
		"other handle":  {keys.Bundle(), auth.DeletionMessage("https://vault.example.org", make([]byte, 16), make([]byte, 16), make([]byte, 32), "bob"), sig.Bytes()},
		"other key":     {crypto.GenerateAuthorityKeys().Bundle(), msg, sig.Bytes()},
		"malformed":     {keys.Bundle(), msg, []byte{1, 2, 3}},
	} {
		if err := auth.VerifyDeletion(tc.bundle, tc.msg, tc.sig); !errors.Is(err, auth.ErrDeletion) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
