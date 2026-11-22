package crypto

import (
	"crypto/hpke"
)

// HPKE suite (A7): base mode, KEM = X-Wing (ML-KEM-768 + X25519), KDF = HKDF-SHA-256, AEAD = ChaCha20-Poly1305.
var (
	hpkeKDF  = hpke.HKDFSHA256()
	hpkeAEAD = hpke.ChaCha20Poly1305()
)

// EncSize is the size of the X-Wing encapsulated key.
const EncSize = 1120

// hpkeSeal encrypts pt to pk in HPKE base mode with a single-use context. It cannot fail for a public key that
// passed ParseBundle (low-order X25519 points are rejected there).
func hpkeSeal(pk hpke.PublicKey, info, aad, pt []byte) (enc, ct []byte) {
	enc, s, err := hpke.NewSender(pk, hpkeKDF, hpkeAEAD, info)
	sealer := must(s, err)
	return enc, must(sealer.Seal(aad, pt))
}

// hpkeOpen decrypts a single-use HPKE base-mode ciphertext. Every failure returns ErrAuth.
func hpkeOpen(sk hpke.PrivateKey, enc, info, aad, ct []byte) (Secret, error) {
	r, err := hpke.NewRecipient(enc, sk, hpkeKDF, hpkeAEAD, info)
	if err != nil {
		return nil, ErrAuth
	}
	pt, err := r.Open(aad, ct)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
