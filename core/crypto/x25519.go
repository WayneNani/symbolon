package crypto

import (
	"bytes"
	"crypto/ecdh"

	"filippo.io/edwards25519/field"
)

// x25519Probe is a fixed X25519 scalar used to detect low-order public keys: after clamping it is a multiple of
// the cofactor, so the shared secret with a point of small order is the all-zero value, which crypto/ecdh rejects.
var x25519Probe = must(ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x42}, 32)))

// x25519LowOrder reports whether pub (32 bytes) is a point of small order, i.e. whether every X25519 exchange with
// it yields the all-zero shared secret.
func x25519LowOrder(pub []byte) bool {
	pk := must(ecdh.X25519().NewPublicKey(pub))
	_, err := x25519Probe.ECDH(pk)
	return err != nil
}

// x25519Canonical reports whether pub (32 bytes) is the canonical encoding of a u-coordinate: bit 255 clear and
// u < 2^255 − 19 (BV-4). X25519 ignores bit 255 and reduces u, so a non-canonical encoding is a second encoding of
// the same key; the check is the re-encoding of BV-2 applied to the u-coordinate.
func x25519Canonical(pub []byte) bool {
	u := must(new(field.Element).SetBytes(pub))
	return bytes.Equal(u.Bytes(), pub)
}
