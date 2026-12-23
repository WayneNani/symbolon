package crypto

import (
	"crypto/subtle"
	"encoding/hex"
)

// Labels of the TPM2 key store (07 KS-19): the authValue of version 1 files from the PIN, and of version 2 files the
// Argon2id salt, the authValue and the mask from the stretched PIN.
const (
	labelTPMPIN        = "tpm-pin"
	labelTPMPINStretch = "tpm-pin-stretch"
	labelTPMPINAuth    = "tpm-pin-auth"
	labelTPMPINMask    = "tpm-pin-mask"
)

// Argon2id cost of a TPM PIN (07 KS-19). Fixed by the file version, never read from the file.
const (
	tpmPINMemory      = 256 << 10 // KiB
	tpmPINIterations  = 3
	tpmPINParallelism = 4
)

// TPMAuthValue returns the authValue of a sealed object of a version 1 file of the TPM2 key store (07 KS-19): the
// lowercase hex encoding of HKDF-SHA-256(ikm = PIN, salt = store id, info = LABEL("tpm-pin"), 16), 32 ASCII bytes. The
// encoding keeps zero bytes out of the value: go-tpm v0.9.8 cuts an authValue at its first zero byte when it computes a
// session's HMAC key (internal/tpm2, ErrAuthValue). New files use DeriveTPMPIN. The session cryptography of TPM 2.0
// (KDFa, the salt, HMAC, parameter encryption) is go-tpm's, in internal/tpm2.
func TPMAuthValue(storeID string, pin []byte) Secret {
	return tpmAuth(pin, storeID, labelTPMPIN)
}

// tpmAuth returns 128 bits derived from ikm as 32 hex digits.
func tpmAuth(ikm []byte, storeID, label string) Secret {
	k := hkdfKey(ikm, []byte(storeID), Label(label), 16)
	defer k.Wipe()
	out := make(Secret, hex.EncodedLen(len(k)))
	hex.Encode(out, k)
	return out
}

// TPMPIN is what a version 2 file of the TPM2 key store derives from the PIN (07 KS-19).
type TPMPIN struct {
	// Auth is the authValue of the sealed object, 32 ASCII bytes without a zero byte.
	Auth Secret
	mask Secret
}

// DeriveTPMPIN stretches a PIN of at most MaxArgon2Input bytes (else ErrKDFLimit) with Argon2id (salt =
// LABEL("tpm-pin-stretch") ‖ store id; 256 MiB, 3 passes, 4 lanes) and derives the authValue and the mask of the
// platform secret from the result with HKDF. The TPM never sees the mask, so whoever reads the TPM's secrets still has
// to guess the PIN, one Argon2id run per guess.
func DeriveTPMPIN(storeID string, pin []byte) (*TPMPIN, error) {
	k, err := Argon2(Argon2Params{Variant: Argon2id, Memory: tpmPINMemory, Iterations: tpmPINIterations,
		Parallelism: tpmPINParallelism, Salt: append(Label(labelTPMPINStretch), storeID...)}, pin, KeySize)
	if err != nil {
		return nil, err
	}
	defer k.Wipe()
	return &TPMPIN{Auth: tpmAuth(k, storeID, labelTPMPINAuth),
		mask: hkdfKey(k, []byte(storeID), Label(labelTPMPINMask), KeySize)}, nil
}

// Mask returns the 32-byte platform secret XORed with the mask, or the secret from its masked form. Another length is
// ErrLength.
func (p *TPMPIN) Mask(b []byte) (Secret, error) {
	if len(b) != len(p.mask) {
		return nil, ErrLength
	}
	out := make(Secret, len(b))
	subtle.XORBytes(out, b, p.mask)
	return out, nil
}

// Wipe overwrites the derived values.
func (p *TPMPIN) Wipe() {
	p.Auth.Wipe()
	p.mask.Wipe()
}
