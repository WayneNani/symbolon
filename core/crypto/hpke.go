package crypto

import (
	"crypto/hpke"
	"crypto/mlkem"
)

// HPKE (A7): base mode, single shot, KDF = HKDF-SHA-256; the KEM and the AEAD are the generation's (suite): in
// generation 1 MLKEM1024-P384 (ML-KEM-1024 + P-384) and ChaCha20-Poly1305.
var hpkeKDF = hpke.HKDFSHA256()

// EncSize is the size of the encapsulated key in generation 1: ML-KEM-1024 ciphertext ‖ uncompressed P-384 point.
const EncSize = mlkem.CiphertextSize1024 + 97

// hpkeTagSize is the size of the AEAD tag that Seal appends (16 bytes for ChaCha20-Poly1305 and AES-256-GCM).
const hpkeTagSize = 16

// hpkeSeal encrypts pt to pk, a KEM key of generation s, in HPKE base mode with a single-use context. It cannot fail
// for a public key that passed ParseBundle (points off the curve are rejected there). The ephemeral secret, the
// shared secret and the key schedule exist inside Erase only (MH-1); enc and ct are not secret and are copied into
// memory allocated outside it (MH-2).
func hpkeSeal(s *suite, pk hpke.PublicKey, info, aad, pt []byte) (enc, ct []byte) {
	enc = make([]byte, 0, s.encSize)
	ct = make([]byte, 0, len(pt)+hpkeTagSize)
	Erase(func() {
		e, snd, err := hpke.NewSender(pk, hpkeKDF, s.aead, info)
		sealer := must(snd, err)
		enc = append(enc, e...) // fits: e has s.encSize bytes
		ct = append(ct, must(sealer.Seal(aad, pt))...)
	})
	return enc, ct
}

// hpkeOpen decrypts a single-use HPKE base-mode ciphertext with sk, a KEM key of generation s, inside Erase (MH-1);
// the plaintext is secret and allocated there, so it is erased when it is freed. Every failure returns ErrAuth.
func hpkeOpen(s *suite, sk hpke.PrivateKey, enc, info, aad, ct []byte) (Secret, error) {
	var pt Secret
	var err error
	Erase(func() { pt, err = hpkeOpenErased(s, sk, enc, info, aad, ct) })
	return pt, err
}

// hpkeOpenErased is the body of hpkeOpen.
func hpkeOpenErased(s *suite, sk hpke.PrivateKey, enc, info, aad, ct []byte) (Secret, error) {
	r, err := hpke.NewRecipient(enc, sk, hpkeKDF, s.aead, info)
	if err != nil {
		return nil, ErrAuth
	}
	pt, err := r.Open(aad, ct)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
