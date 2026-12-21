package crypto

import (
	"bytes"
	"testing"
)

// TestAuthorityKeysWipe: Wipe clears the seed and the Ed25519 key, drops the ML-DSA and ML-KEM keys and keeps the
// public bundle; Wipe of nil does nothing.
func TestAuthorityKeysWipe(t *testing.T) {
	k := GenerateAuthorityKeys()
	kid, seed, ed := k.Kid(), k.seed, k.ed
	if bytes.Equal(seed, make([]byte, len(seed))) {
		t.Fatal("zero seed before wipe")
	}
	k.Wipe()
	if !bytes.Equal(seed, make([]byte, AuthoritySeedSize)) {
		t.Fatal("seed not cleared")
	}
	if !bytes.Equal(ed, make([]byte, len(ed))) {
		t.Fatal("ed25519 key not cleared")
	}
	if k.ml != nil || k.kem != nil {
		t.Fatal("pq keys kept")
	}
	if k.Kid() != kid {
		t.Fatal("bundle changed")
	}
	var none *AuthorityKeys
	none.Wipe()
}
