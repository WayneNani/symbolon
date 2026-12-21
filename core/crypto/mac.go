package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
)

// MACSize is the size of a MAC tag.
const MACSize = sha256.Size

// MAC returns HMAC-SHA-256(key, LABEL("mac") ‖ len16(label) ‖ label ‖ H(msg)) (spec 01 §2), where msg is normally
// the canonical CBOR encoding of a structure. key must be 32 bytes.
func MAC(key Secret, label string, msg []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	return macTag(key, label, msg), nil
}

// VerifyMAC checks a tag produced by MAC in constant time and returns ErrAuth if it does not match.
func VerifyMAC(key Secret, label string, msg, tag []byte) error {
	want, err := MAC(key, label, msg)
	if err != nil {
		return err
	}
	if !hmac.Equal(tag, want) {
		return ErrAuth
	}
	return nil
}

// macTag computes the tag for validated arguments.
func macTag(key []byte, label string, msg []byte) []byte {
	h := Hash(msg)
	in := append(appendLen16(Label(labelMAC), label), h[:]...)
	tag := make([]byte, 0, MACSize) // not secret: allocated outside Erase (MH-2)
	Erase(func() {
		m := hmac.New(sha256.New, key)
		m.Write(in)
		tag = m.Sum(tag)
	})
	return tag
}
