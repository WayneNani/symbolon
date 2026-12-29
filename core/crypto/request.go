package crypto

import (
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"
)

// Request links (spec 18 §2, §6, RL-20) use HPKE suite 1: base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256
// and AES-256-GCM, because their submitter page has only WebCrypto (no ML-KEM, no ChaCha20-Poly1305). It is used for
// nothing else; every other HPKE use is MLKEM1024-P384 (A7, hpke.go).

// Sizes of request-link suite 1.
const (
	// RequestKeySize is the size of an X25519 public key or private scalar.
	RequestKeySize = 32
	// RequestEncSize is the size of the encapsulated key of a submission.
	RequestEncSize = 32
)

var (
	requestKEM  = hpke.DHKEM(ecdh.X25519())
	requestKDF  = hpke.HKDFSHA256()
	requestAEAD = hpke.AES256GCM()
)

// RequestKey is the private X25519 key of one request link (18 §5). It is never printed.
type RequestKey struct{ priv *ecdh.PrivateKey }

// GenerateRequestKey returns a fresh request key.
func GenerateRequestKey() *RequestKey {
	return &RequestKey{priv: must(ecdh.X25519().NewPrivateKey(randomBytes(RequestKeySize)))}
}

// RequestKeyFromBytes returns the key with the given 32-byte scalar (the requester's stored state, test vectors).
func RequestKeyFromBytes(b Secret) (*RequestKey, error) {
	if len(b) != RequestKeySize {
		return nil, ErrKeySize
	}
	return &RequestKey{priv: must(ecdh.X25519().NewPrivateKey(b))}, nil
}

// Public returns the 32-byte public key.
func (k *RequestKey) Public() []byte { return k.priv.PublicKey().Bytes() }

// Bytes returns the 32-byte private scalar as given (for the wrapped state).
func (k *RequestKey) Bytes() Secret { return k.priv.Bytes() }

// String returns Redacted.
func (RequestKey) String() string { return Redacted }

// GoString returns Redacted.
func (RequestKey) GoString() string { return Redacted }

// Format writes Redacted for every verb.
func (RequestKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// CheckRequestPublic accepts a 32-byte X25519 public key that is not of small order (18 RL-9); anything else is
// ErrPublicKey.
func CheckRequestPublic(pub []byte) error {
	if len(pub) != RequestKeySize {
		return ErrPublicKey
	}
	if x25519LowOrder(pub) {
		return ErrPublicKey
	}
	return nil
}

// RequestSeal encrypts pt to the request key pub with HPKE suite 1 in base mode, single shot (18 §6): it returns
// the 32-byte encapsulated key and the ciphertext (pt plus a 16-byte tag). A public key of the wrong size or of small
// order is ErrPublicKey.
func RequestSeal(pub, info, aad, pt []byte) (enc, ct []byte, err error) {
	if err := CheckRequestPublic(pub); err != nil {
		return nil, nil, err
	}
	pk := must(requestKEM.NewPublicKey(pub))
	enc, s, err := hpke.NewSender(pk, requestKDF, requestAEAD, info)
	sealer := must(s, err)
	return enc, must(sealer.Seal(aad, pt)), nil
}

// RequestOpen decrypts a submission sealed by RequestSeal (or the page) to k. Every failure (a malformed or
// small-order enc, another key, info or aad, a changed ciphertext) is ErrAuth.
func RequestOpen(k *RequestKey, enc, info, aad, ct []byte) (Secret, error) {
	sk := must(hpke.NewDHKEMPrivateKey(k.priv))
	r, err := hpke.NewRecipient(enc, sk, requestKDF, requestAEAD, info)
	if err != nil {
		return nil, ErrAuth
	}
	pt, err := r.Open(aad, ct)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
