package crypto

import (
	"bytes"
	"crypto/ed25519"

	"filippo.io/edwards25519"
)

// parseEd25519 parses an Ed25519 public key strictly (A5): the encoding must be a canonical encoding of a point on
// the curve, and the point must not have small order ([8]A must not be the identity).
func parseEd25519(pk []byte) (ed25519.PublicKey, error) {
	p, err := new(edwards25519.Point).SetBytes(pk)
	if err != nil {
		return nil, ErrPublicKey
	}
	if !bytes.Equal(p.Bytes(), pk) {
		return nil, ErrPublicKey
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, ErrPublicKey
	}
	return ed25519.PublicKey(bytes.Clone(pk)), nil
}

// verifyEd25519 verifies an Ed25519 signature with a key returned by parseEd25519. crypto/ed25519 already rejects
// non-canonical S (S >= L) and, by comparing encodings, non-canonical R.
func verifyEd25519(pk ed25519.PublicKey, m, sig []byte) bool {
	return ed25519.Verify(pk, m, sig)
}
