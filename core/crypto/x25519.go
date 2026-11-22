package crypto

import (
	"bytes"
	"crypto/ecdh"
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
