//go:build symbolon_testgen

package crypto

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
)

// GenerationTest is the test generation of 28 CM-17. It exists only in builds with the tag symbolon_testgen, never
// in a release (scripts/build-release.sh refuses a binary that contains TestGenerationMarker). Its number is far from
// the real generations, so that a test object can never be read as one of them.
const GenerationTest = 254

// TestGenerationMarker is the label prefix of the test generation. Every binary built with the tag contains it,
// because every derivation of the test generation uses it; scripts/build-release.sh searches release binaries for it.
const TestGenerationMarker = "symbolon/testgen-254/"

// Sizes of the test generation, all different from generation 1 so that every hard-wired length shows up.
const (
	testSeedSize  = 176 // Ed25519 (32) ‖ ML-DSA-87 (32) ‖ ML-KEM-1024 (64) ‖ P-384 (48)
	testMLKEMSeed = 64
	testEncSize   = 1568 + 97 // ML-KEM-1024 ciphertext ‖ uncompressed P-384 point
)

// genTest is the test generation: Ed25519 + ML-DSA-87, ML-KEM-1024 + P-384 with HKDF-SHA-256 and AES-256-GCM in
// HPKE, its own labels and a 176-byte seed. Ed25519 stays, so that a test generation signature is still hybrid.
var genTest = &suite{
	g:        GenerationTest,
	prefix:   TestGenerationMarker,
	mldsa:    mldsa.MLDSA87(),
	kem:      hpke.MLKEM1024P384(),
	aead:     hpke.AES256GCM(),
	seedSize: testSeedSize,
	encSize:  testEncSize,
	kemKey: func(seed []byte) hpke.PrivateKey {
		dk := must(mlkem.NewDecapsulationKey1024(seed[:testMLKEMSeed]))
		p := must(ecdh.P384().NewPrivateKey(seed[testMLKEMSeed:]))
		return must(hpke.NewHybridPrivateKey(dk, p))
	},
	weakKEM: func([]byte) bool { return false }, // P-384 points are validated by NewPublicKey
}

var extraSuites = []*suite{genTest}
