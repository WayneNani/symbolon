package crypto

import "encoding/hex"

// labelTPMPIN derives the authValue of a sealed object from the user's PIN (07 KS-19).
const labelTPMPIN = "tpm-pin"

// TPMAuthValue returns the authValue of a sealed object of the TPM2 key store (07 KS-19): the lowercase hex encoding
// of HKDF-SHA-256(ikm = PIN, salt = store id, info = LABEL("tpm-pin"), 16), 32 ASCII bytes. The encoding keeps zero
// bytes out of the value: go-tpm v0.9.8 cuts an authValue at its first zero byte when it computes a session's HMAC
// key (internal/tpm2, ErrAuthValue). 128 bits are ample: the PIN's guesses are limited by the TPM's
// dictionary-attack protection, not by this derivation, which only keeps the PIN itself out of the TPM. The session
// cryptography of TPM 2.0 (KDFa, the salt, HMAC, parameter encryption) is go-tpm's, in internal/tpm2.
func TPMAuthValue(storeID string, pin []byte) Secret {
	k := hkdfKey(pin, []byte(storeID), Label(labelTPMPIN), 16)
	defer k.Wipe()
	out := make(Secret, hex.EncodedLen(len(k)))
	hex.Encode(out, k)
	return out
}
