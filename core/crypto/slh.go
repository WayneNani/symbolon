package crypto

import "github.com/WayneNani/symbolon/core/crypto/slhdsa"

// SLH-DSA-SHAKE-128s (FIPS 205) for the hybrid signatures of the update channel only (spec/01 §1, spec/16 §10):
// pure mode, the namespace as context, deterministic signing.
const (
	SLHSeedSize      = slhdsa.SeedSize
	SLHPublicKeySize = slhdsa.PublicKeySize
	SLHSignatureSize = slhdsa.SignatureSize
)

// SLHKeyFromSeed derives an SLH-DSA key pair from SK.seed ‖ SK.prf ‖ PK.seed (spec/16 PQ-1). The private key is
// returned as a Secret; the caller wipes it.
func SLHKeyFromSeed(seed []byte) (pub []byte, priv Secret, err error) {
	pub, sk, err := slhdsa.NewKeyFromSeed(seed)
	return pub, Secret(sk), err
}

// SLHSign signs msg in namespace ns. It verifies the signature before it returns it (spec/16 PQ-8).
func SLHSign(priv Secret, ns string, msg []byte) ([]byte, error) {
	return slhdsa.Sign(priv, msg, []byte(ns))
}

// VerifySLH reports whether sig is a valid SLH-DSA signature of msg in namespace ns by pub.
func VerifySLH(pub []byte, ns string, msg, sig []byte) bool {
	return slhdsa.Verify(pub, msg, []byte(ns), sig)
}
