package crypto

import (
	"bytes"
	"testing"
)

// TestSLH checks the wrapper only; core/crypto/slhdsa has the vectors and the forgeries.
func TestSLH(t *testing.T) {
	if _, _, err := SLHKeyFromSeed(make([]byte, SLHSeedSize-1)); err == nil {
		t.Fatal("short seed accepted")
	}
	pub, priv, err := SLHKeyFromSeed(bytes.Repeat([]byte{3}, SLHSeedSize))
	if err != nil || len(pub) != SLHPublicKeySize {
		t.Fatal(err)
	}
	defer priv.Wipe()
	sig, err := SLHSign(priv, "symbolon-tuf", []byte("m"))
	if err != nil || len(sig) != SLHSignatureSize {
		t.Fatal(err)
	}
	if !VerifySLH(pub, "symbolon-tuf", []byte("m"), sig) {
		t.Fatal("valid signature refused")
	}
	if VerifySLH(pub, "symbolon-release", []byte("m"), sig) || VerifySLH(pub, "symbolon-tuf", []byte("n"), sig) {
		t.Fatal("namespace or message ignored")
	}
}
