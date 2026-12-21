package crypto

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
)

// Session key sizes (spec/01 §6.1).
const (
	// SessionSeedSize is the size of a session key seed (Ed25519 seed).
	SessionSeedSize = ed25519.SeedSize
	// SessionPublicKeySize is the size of a session public key.
	SessionPublicKeySize = ed25519.PublicKeySize
	// SessionSignatureSize is the size of a session signature.
	SessionSignatureSize = ed25519.SignatureSize
)

// labelSessionSig is the prefix of every session signature (spec/01 §6.1, §13).
const labelSessionSig = "session-sig"

// SessionKey is a short-lived Ed25519-only key that authenticates requests to the server (spec/01 §6.1, 05 §17).
// It is certified once per session by a hybrid authority signature and is never used for anything a client
// relies on. It is never printed: String, GoString and Format return Redacted.
type SessionKey struct {
	seed Secret
	priv ed25519.PrivateKey
	pub  *SessionPublicKey
}

// SessionPublicKey is a validated session public key (strict encoding, not of small order).
type SessionPublicKey struct{ pk ed25519.PublicKey }

// GenerateSessionKey creates a session key from a random seed.
func GenerateSessionKey() *SessionKey {
	var seed Secret
	Erase(func() { seed = randomBytes(SessionSeedSize) }) // MH-1: the seed is erased when it is freed
	return sessionFromSeed(seed)
}

// SessionKeyFromSeed rebuilds a session key from its 32-byte seed.
func SessionKeyFromSeed(seed Secret) (*SessionKey, error) {
	if len(seed) != SessionSeedSize {
		return nil, ErrKeySize
	}
	return sessionFromSeed(clone(seed)), nil
}

// sessionFromSeed builds the key from a 32-byte seed the caller owns. A public key derived from a clamped scalar
// is never of small order, so it needs no validation.
func sessionFromSeed(seed Secret) *SessionKey {
	k := &SessionKey{seed: seed, pub: &SessionPublicKey{pk: make(ed25519.PublicKey, ed25519.PublicKeySize)}}
	Erase(func() { // MH-1, MH-2: the private key is allocated inside, the public key outside
		k.priv = ed25519.NewKeyFromSeed(seed)
		copy(k.pub.pk, k.priv.Public().(ed25519.PublicKey))
	})
	return k
}

// Seed returns a copy of the seed.
func (k *SessionKey) Seed() Secret { return clone(k.seed) }

// Public returns the session public key.
func (k *SessionKey) Public() *SessionPublicKey { return k.pub }

// Sign signs msg under label: Ed25519 over LABEL("session-sig") ‖ len16(label) ‖ label ‖ H(msg).
func (k *SessionKey) Sign(label string, msg []byte) ([]byte, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	m := sessionMessage(label, msg)
	sig := make([]byte, ed25519.SignatureSize)
	Erase(func() { copy(sig, ed25519.Sign(k.priv, m)) }) // MH-1, MH-2
	return sig, nil
}

// String returns Redacted.
func (SessionKey) String() string { return Redacted }

// GoString returns Redacted.
func (SessionKey) GoString() string { return Redacted }

// Format writes Redacted for every verb.
func (SessionKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// ParseSessionPublicKey validates a session public key strictly (A5): canonical encoding of a curve point that is
// not of small order. Every failure returns ErrPublicKey.
func ParseSessionPublicKey(b []byte) (*SessionPublicKey, error) {
	pk, err := parseEd25519(b)
	if err != nil {
		return nil, err
	}
	return &SessionPublicKey{pk: pk}, nil
}

// Bytes returns the 32-byte encoding of the public key.
func (p *SessionPublicKey) Bytes() []byte { return bytes.Clone(p.pk) }

// VerifySession checks a session signature over msg under label. Non-canonical S and R are rejected; every
// failure of the signature returns ErrSignature.
func VerifySession(p *SessionPublicKey, label string, msg, sig []byte) error {
	if err := checkLabel(label); err != nil {
		return err
	}
	if !verifyEd25519(p.pk, sessionMessage(label, msg), sig) {
		return ErrSignature
	}
	return nil
}

// sessionMessage returns LABEL("session-sig") ‖ len16(label) ‖ label ‖ H(msg).
func sessionMessage(label string, msg []byte) []byte {
	h := Hash(msg)
	return append(appendLen16(Label(labelSessionSig), label), h[:]...)
}
