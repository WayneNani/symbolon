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
	testSeedSize = 160       // Ed25519 (32) ‖ ML-DSA-65 (32) ‖ ML-KEM-768 (64) ‖ P-256 (32)
	testEncSize  = 1088 + 65 // ML-KEM-768 ciphertext ‖ uncompressed P-256 point
)

// genTest is the test generation: Ed25519 + ML-DSA-65, ML-KEM-768 + P-256 with HKDF-SHA-256 and AES-256-GCM in
// HPKE, its own labels and a 160-byte seed. Ed25519 stays, so that a test generation signature is still hybrid.
var genTest = &suite{
	g:        GenerationTest,
	prefix:   TestGenerationMarker,
	mldsa:    mldsa.MLDSA65(),
	kem:      hpke.MLKEM768P256(),
	aead:     hpke.AES256GCM(),
	seedSize: testSeedSize,
	encSize:  testEncSize,
	kemKey: func(seed []byte) (hpke.PrivateKey, error) {
		return hybridKEMKey(must(mlkem.NewDecapsulationKey768(seed[:mlkemSeedSize])), ecdh.P256(), seed[mlkemSeedSize:])
	},
}

var extraSuites = []*suite{genTest}
