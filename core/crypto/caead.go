package crypto

import (
	"crypto/subtle"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// CAEAD sizes (A2).
const (
	// KeySize is the size of CAEAD keys and key-encryption keys.
	KeySize = 32
	// NonceSize is the size of the random XChaCha20 nonce n.
	NonceSize = chacha20poly1305.NonceSizeX
	// CommitmentSize is the size of the context commitment C.
	CommitmentSize = 32
	// TagSize is the size of the Poly1305 tag.
	TagSize = chacha20poly1305.Overhead
	// Overhead is the number of bytes CAEADSeal adds to the plaintext: g ‖ n ‖ C ‖ tag (73).
	Overhead = GenerationSize + NonceSize + CommitmentSize + TagSize
	// MaxCAEADPlaintext is the largest plaintext CAEAD accepts (16 MiB, the CBOR document limit).
	MaxCAEADPlaintext = 16 << 20
)

// CAEADSeal encrypts pt under the 32-byte key with the context-committing AEAD of A2 in generation 1 and returns
// g(1) ‖ n(24) ‖ C(32) ‖ ct, where g is the generation byte (spec 01 §1.1). label names the purpose (for example "item"); labels starting with "wrap/" are reserved for
// Wrap. ad is the canonical CBOR encoding of the associated-data map; it is bound through H(ad).
func CAEADSeal(key Secret, label string, ad, pt []byte) ([]byte, error) {
	return CAEADSealOf(Generation, key, label, ad, pt)
}

// CAEADSealOf is CAEADSeal in generation g (GN-1, GN-2): the output starts with g and the derivation uses the
// generation's labels. The writer chooses g by the account's generation (03 AL-16); a generation this build does not
// implement is ErrGeneration.
func CAEADSealOf(g uint64, key Secret, label string, ad, pt []byte) ([]byte, error) {
	if err := checkPurposeLabel(label); err != nil {
		return nil, err
	}
	return caeadSeal(g, key, label, ad, pt)
}

// CAEADOpen reverses CAEADSeal. It recomputes the commitment C and compares it in constant time before it
// decrypts. It opens every generation this build implements, with that generation's derivation (the leading byte
// g). Every failure that depends on the ciphertext, the key value, the label value or ad returns ErrAuth (CA-5);
// only a key of the wrong size (ErrKeySize), an invalid label (ErrLabel) or a generation byte this build does not
// implement (ErrGeneration, CA-2) is reported separately.
func CAEADOpen(key Secret, label string, ad, sealed []byte) (Secret, error) {
	if err := checkPurposeLabel(label); err != nil {
		return nil, err
	}
	return caeadOpen(key, label, ad, sealed)
}

// Wrap encrypts a key under a key-encryption key in generation 1: CAEAD.Seal(kek, "wrap/" ‖ label, ad, key) (A3).
// The ad must name the wrapped key's identifier, purpose, owner and epoch.
func Wrap(kek Secret, label string, ad []byte, key Secret) ([]byte, error) {
	return WrapOf(Generation, kek, label, ad, key)
}

// WrapOf is Wrap in generation g (GN-1); Unwrap opens every generation this build implements.
func WrapOf(g uint64, kek Secret, label string, ad []byte, key Secret) ([]byte, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	return caeadSeal(g, kek, wrapPrefix+label, ad, key)
}

// Unwrap reverses Wrap.
func Unwrap(kek Secret, label string, ad, wrapped []byte) (Secret, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	return caeadOpen(kek, wrapPrefix+label, ad, wrapped)
}

// checkPurposeLabel validates a CAEAD label and rejects the "wrap/" namespace, so that a CAEAD ciphertext and a
// wrapped key can never be confused through the public API.
func checkPurposeLabel(label string) error {
	if err := checkLabel(label); err != nil {
		return err
	}
	if strings.HasPrefix(label, wrapPrefix) {
		return ErrLabel
	}
	return nil
}

// caeadSeal implements CAEAD.Seal of generation g with a fresh random nonce. label may carry the "wrap/" prefix.
func caeadSeal(g uint64, key Secret, label string, ad, pt []byte) ([]byte, error) {
	s, err := suiteOf(g)
	if err != nil {
		return nil, err
	}
	return caeadSealNonce(s, key, label, ad, pt, randomBytes(NonceSize))
}

// caeadSealNonce implements CAEAD.Seal of generation s with the given 24-byte nonce (deterministic; used by tests
// and vectors).
func caeadSealNonce(s *suite, key Secret, label string, ad, pt, nonce []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if len(pt) > MaxCAEADPlaintext {
		return nil, ErrTooLarge
	}
	adHash := Hash(ad)
	// The ciphertext is not secret: it is allocated here at its final size and filled inside Erase (MH-2).
	out := make([]byte, 0, Overhead+len(pt))
	out = append(out, s.g)
	out = append(out, nonce...)
	Erase(func() {
		commit, ke := caeadDerive(s, key, nonce, label, adHash[:])
		out = append(out, commit...)
		out = xSeal(ke, nonce, adHash[:], pt, out)
	})
	return out, nil
}

// caeadOpen implements CAEAD.Open.
func caeadOpen(key Secret, label string, ad, sealed []byte) (Secret, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if len(sealed) < Overhead {
		return nil, ErrAuth
	}
	if len(sealed) > MaxCAEADPlaintext+Overhead {
		return nil, ErrAuth
	}
	s, err := suiteOf(uint64(sealed[0]))
	if err != nil {
		return nil, err
	}
	body := sealed[GenerationSize:]
	nonce := body[:NonceSize]
	commit := body[NonceSize : NonceSize+CommitmentSize]
	adHash := Hash(ad)
	var pt Secret
	Erase(func() {
		pt, err = caeadOpenBody(s, key, label, nonce, commit, adHash[:], body[NonceSize+CommitmentSize:])
	})
	return pt, err
}

// caeadOpenBody checks the commitment and decrypts; caeadOpen runs it inside Erase (MH-1). The plaintext is secret
// and allocated there, so it is erased when it is freed.
func caeadOpenBody(s *suite, key Secret, label string, nonce, commit, adHash, ct []byte) (Secret, error) {
	want, ke := caeadDerive(s, key, nonce, label, adHash)
	if subtle.ConstantTimeCompare(commit, want) != 1 {
		return nil, ErrAuth
	}
	return xOpen(ke, nonce, adHash, ct)
}

// caeadDerive computes C ‖ Ke = HKDF(ikm = K, salt = n, info = LABEL_g("caead") ‖ g ‖ len16(label) ‖ label ‖
// H(ad), 64) for the generation s (GN-2).
func caeadDerive(s *suite, key, nonce []byte, label string, adHash []byte) (commit, ke []byte) {
	info := appendLen16(append(s.label(labelCAEAD), s.g), label)
	info = append(info, adHash...)
	okm := hkdfKey(key, nonce, info, CommitmentSize+KeySize)
	return okm[:CommitmentSize], okm[CommitmentSize:]
}

// xSeal is XChaCha20-Poly1305 encryption, appending to dst. key is 32 bytes and nonce 24 bytes.
func xSeal(key, nonce, aad, pt, dst []byte) []byte {
	aead := must(chacha20poly1305.NewX(key))
	return aead.Seal(dst, nonce, pt, aad)
}

// xOpen is XChaCha20-Poly1305 decryption. key is 32 bytes and nonce 24 bytes.
func xOpen(key, nonce, aad, ct []byte) (Secret, error) {
	aead := must(chacha20poly1305.NewX(key))
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
