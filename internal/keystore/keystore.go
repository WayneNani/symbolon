// Package keystore keeps the platform secret of a device (spec/02 §7, spec/07 §2.4): 32 random bytes from which
// core/account derives KEK_dev. It is the "small platform module" of konzept 12.4: the only code outside core/crypto
// that touches a key store.
//
// Implementations:
//   - SecretService (Linux default, 07 KS-1…KS-3): an item in a dedicated, locked collection of the Secret Service.
//     Every read unlocks the collection through the keyring daemon's own prompt (user presence, DV-3) and locks it
//     again right after. The D-Bus calls are behind the small interface SecretAPI; the desktop module implements it
//     with godbus, tests with a fake.
//   - Enclave (macOS, 07 KS-26…KS-30): the ECDH secret of a Secure Enclave key that asks for Touch ID or the login
//     password on every use. The calls are behind EnclaveAPI; the desktop module implements it with CryptoKit.
//   - File (07 KS-6): a 0600 file without user presence, like the CLI. Only for an explicit setting.
//
// Windows (TPM key with Windows Hello) implements Store later (OI-71).
package keystore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// SecretSize is the size of a platform secret (account.MinPlatformSecret).
const SecretSize = 32

// Kinds of key stores, as the device record and the UI name them.
const (
	KindSecretService = "secret-service"
	KindFile          = "file"
	// KindTPM2 is the TPM2 key store of the CLI (07 KS-17…KS-24), in internal/keystore/tpmstore.
	KindTPM2 = "tpm2"
	// KindEnclave is the key store of the macOS desktop app (07 KS-26…KS-30).
	KindEnclave = "secure-enclave"
	// KindAndroid is the Android Keystore, whose key asks for biometrics or the device credential on every use (07 §2.5).
	KindAndroid = "android-keystore"
)

// Verifies reports whether every read from a key store of this kind verifies the user with a PIN, biometrics or the device
// credential (29 PA-5). The Secret Service does not say whether it asked, and the file never does.
func Verifies(kind string) bool {
	switch kind {
	case KindTPM2, KindEnclave, KindAndroid:
		return true
	}
	return false
}

// Store keeps one platform secret per store id.
type Store interface {
	// Kind names the store (KindSecretService, KindFile, KindTPM2, KindEnclave).
	Kind() string
	// Create generates a new platform secret, stores it under id and returns it. An existing secret of id is
	// replaced.
	Create(ctx context.Context, id string) (crypto.Secret, error)
	// Load returns the platform secret of id. It may ask the user (ErrCancelled when the user refuses).
	Load(ctx context.Context, id string) (crypto.Secret, error)
	// Delete removes the platform secret of id; a missing secret is no error.
	Delete(ctx context.Context, id string) error
}

// Error is an error of this package.
type Error string

func (e Error) Error() string { return string(e) }

const (
	// ErrCancelled: the user dismissed the key store's prompt.
	ErrCancelled Error = "keystore: cancelled by the user"
	// ErrNotFound: no platform secret is stored under the id (or its collection is gone).
	ErrNotFound Error = "keystore: no platform secret stored"
	// ErrUnavailable: the key store cannot be reached (no Secret Service on the session bus).
	ErrUnavailable Error = "keystore: key store unavailable"
	// ErrCorrupt: the stored value is not a platform secret (wrong size, several items for one id).
	ErrCorrupt Error = "keystore: stored platform secret is invalid"
	// ErrInvalidID: a store id is not 32 lowercase hex digits.
	ErrInvalidID Error = "keystore: invalid store id"
)

// NewID returns a fresh store id: 16 random bytes in lowercase hex.
func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand never fails (Go >= 1.24)
	return hex.EncodeToString(b)
}

// CheckID accepts only ids of the form NewID returns, so that an id never carries a path or attribute syntax.
func CheckID(id string) error {
	if len(id) != 32 {
		return ErrInvalidID
	}
	for _, c := range id {
		if !isHexDigit(c) {
			return ErrInvalidID
		}
	}
	return nil
}

func isHexDigit(c rune) bool { return strings.ContainsRune("0123456789abcdef", c) }

// NewSecret returns SecretSize random bytes.
func NewSecret() crypto.Secret {
	s := make([]byte, SecretSize)
	_, _ = rand.Read(s)
	return crypto.Secret(s)
}
