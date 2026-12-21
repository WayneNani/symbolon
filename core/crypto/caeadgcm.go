package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
)

// CAEAD-GCM sizes (spec 01 §4, A13).
const (
	// GCMNonceSize is the size of the random AES-GCM nonce n of CAEAD-GCM.
	GCMNonceSize = 12
	// GCMTagSize is the size of the AES-GCM tag.
	GCMTagSize = 16
	// GCMOverhead is the number of bytes CAEADGCMSeal adds to the plaintext: g ‖ n ‖ C ‖ tag (61).
	GCMOverhead = GenerationSize + GCMNonceSize + CommitmentSize + GCMTagSize
)

// PBKDF2 limits. The share-link format fixes its parameters (spec 08 §3); these bounds only keep the helper from
// being misused with absurd values.
const (
	// MaxPBKDF2Password is the longest password PBKDF2 accepts, in bytes.
	MaxPBKDF2Password = 4096
	// MaxPBKDF2Length is the longest PBKDF2 output this package derives.
	MaxPBKDF2Length = 64
)

// CAEADGCMSeal encrypts pt with CAEAD-GCM (spec 01 §4): the context-committing derivation of CAEAD with a 12-byte
// nonce and AES-256-GCM. It returns g(1) ‖ n(12) ‖ C(32) ‖ ct ‖ tag(16), g the generation byte (spec 01 §1.1). Used only for the share and request links, whose
// recipient page has WebCrypto but no XChaCha20. label and ad as for CAEADSeal.
func CAEADGCMSeal(key Secret, label string, ad, pt []byte) ([]byte, error) {
	if err := checkPurposeLabel(label); err != nil {
		return nil, err
	}
	return caeadGCMSealNonce(key, label, ad, pt, randomBytes(GCMNonceSize))
}

// CAEADGCMOpen reverses CAEADGCMSeal. It recomputes the commitment C and compares it in constant time before it
// decrypts. Every failure that depends on the ciphertext, the key value, the label value or ad returns ErrAuth
// (CA-5); a key of the wrong size is ErrKeySize, an invalid label ErrLabel and a generation byte other than
// Generation ErrGeneration (CA-2). CAEAD-GCM exists in generation 1 only: the pages know no other (01 §4), so the
// test generation of 28 CM-17 has none.
func CAEADGCMOpen(key Secret, label string, ad, sealed []byte) (Secret, error) {
	if err := checkPurposeLabel(label); err != nil {
		return nil, err
	}
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if len(sealed) < GCMOverhead {
		return nil, ErrAuth
	}
	if len(sealed) > MaxCAEADPlaintext+GCMOverhead {
		return nil, ErrAuth
	}
	if sealed[0] != Generation {
		return nil, ErrGeneration
	}
	body := sealed[GenerationSize:]
	nonce := body[:GCMNonceSize]
	commit := body[GCMNonceSize : GCMNonceSize+CommitmentSize]
	adHash := Hash(ad)
	want, ke := caeadDerive(gen1, key, nonce, label, adHash[:])
	if subtle.ConstantTimeCompare(commit, want) != 1 {
		return nil, ErrAuth
	}
	pt, err := newGCM(ke).Open(nil, nonce, body[GCMNonceSize+CommitmentSize:], adHash[:])
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}

// caeadGCMSealNonce implements CAEAD-GCM.Seal with the given 12-byte nonce (deterministic; tests and vectors).
func caeadGCMSealNonce(key Secret, label string, ad, pt, nonce []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if len(pt) > MaxCAEADPlaintext {
		return nil, ErrTooLarge
	}
	adHash := Hash(ad)
	commit, ke := caeadDerive(gen1, key, nonce, label, adHash[:])
	out := make([]byte, 0, GCMOverhead+len(pt))
	out = append(out, Generation)
	out = append(out, nonce...)
	out = append(out, commit...)
	return newGCM(ke).Seal(out, nonce, pt, adHash[:]), nil
}

// newGCM returns AES-256-GCM with the standard 12-byte nonce and 16-byte tag. key is 32 bytes.
func newGCM(key []byte) cipher.AEAD {
	return must(cipher.NewGCM(must(aes.NewCipher(key))))
}

// PBKDF2 returns PBKDF2-HMAC-SHA-256(password, salt, iterations, length) (RFC 8018). It is used only for the
// optional share-link password (spec 08 §3), where the recipient page has WebCrypto and nothing stronger. password
// is at most MaxPBKDF2Password bytes, iterations at least 1, length 1…MaxPBKDF2Length.
func PBKDF2(password, salt []byte, iterations, length int) (Secret, error) {
	if len(password) > MaxPBKDF2Password {
		return nil, ErrTooLarge
	}
	if iterations < 1 {
		return nil, ErrLength
	}
	if length < 1 {
		return nil, ErrLength
	}
	if length > MaxPBKDF2Length {
		return nil, ErrLength
	}
	return must(pbkdf2.Key(sha256.New, string(password), salt, iterations, length)), nil
}
