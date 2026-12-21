package crypto

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"strings"
)

// suite is the algorithm set of one generation (spec 01 §1.1, 28 CM-17): the label prefix of every derivation inside
// this package, the ML-DSA parameter set, the HPKE KEM and AEAD and the layout of the authority seed. Symmetric
// primitives (SHA-256, HKDF, HMAC, XChaCha20-Poly1305 in CAEAD) are shared; a generation that replaces them needs
// more than a suite (28 CM-13).
type suite struct {
	g      byte
	prefix string // LABEL prefix of this generation, ending in "/": "symbolon/v1/" in generation 1
	mldsa  mldsa.Parameters
	kem    hpke.KEM
	aead   hpke.AEAD
	// seedSize is the size of the authority seed: Ed25519 seed (32) ‖ ML-DSA seed (32) ‖ the KEM seed (kemSeed).
	seedSize int
	// encSize is the size of the KEM's encapsulated key (EncSize in generation 1).
	encSize int
	// kemKey builds the KEM private key from the KEM part of a seed (seed[64:seedSize]), which has the right size.
	kemKey func(seed []byte) hpke.PrivateKey
	// weakKEM reports a KEM public key that parses but must be refused (BV-4: a non-canonical encoding or a
	// low-order point of X25519).
	weakKEM func(pub []byte) bool
}

// label returns this generation's LABEL(x) (A1): the generation's prefix ‖ x.
func (s *suite) label(x string) []byte { return append([]byte(s.prefix), x...) }

// mldsaContext returns the ML-DSA context string: the prefix without its trailing "/" ("symbolon/v1").
func (s *suite) mldsaContext() string { return strings.TrimSuffix(s.prefix, "/") }

// gen1 is generation 1 (01 §1 table): Ed25519 + ML-DSA-65, X-Wing (ML-KEM-768 + X25519) with HKDF-SHA-256 and
// ChaCha20-Poly1305, labels "symbolon/v1/…", a 160-byte seed.
var gen1 = &suite{
	g:        Generation,
	prefix:   labelPrefix,
	mldsa:    mldsa.MLDSA65(),
	kem:      hpke.MLKEM768X25519(),
	aead:     hpke.ChaCha20Poly1305(),
	seedSize: AuthoritySeedSize,
	encSize:  EncSize,
	kemKey: func(seed []byte) hpke.PrivateKey {
		dk := must(mlkem.NewDecapsulationKey768(seed[:mlkemSeedEnd-mldsaSeedEnd]))
		x := must(ecdh.X25519().NewPrivateKey(seed[mlkemSeedEnd-mldsaSeedEnd:]))
		return must(hpke.NewHybridPrivateKey(dk, x))
	},
	weakKEM: func(pub []byte) bool {
		x := pub[len(pub)-x25519Size:]
		return !x25519Canonical(x) || x25519LowOrder(x)
	},
}

// suites lists the generations this build implements, generation 1 first. A build with the tag symbolon_testgen
// adds the test generation (generation_testgen.go, 28 CM-17); a release build never has it (scripts/build-release.sh
// refuses binaries that contain it).
var suites = append([]*suite{gen1}, extraSuites...)

// suiteOf returns the suite of generation g, or ErrGeneration if this build does not implement it (GN-5).
func suiteOf(g uint64) (*suite, error) {
	for _, s := range suites {
		if uint64(s.g) == g {
			return s, nil
		}
	}
	return nil, ErrGeneration
}

// Generations returns the generations this build implements, in ascending order (01 §1.1, CM-1). A release build
// implements generation 1 only.
func Generations() []uint64 {
	out := make([]uint64, 0, len(suites))
	for _, s := range suites {
		out = append(out, uint64(s.g))
	}
	return out
}

// AuthoritySeedSizeOf returns the size of the authority seed of generation g (01 §7: 160 bytes in generation 1),
// or ErrGeneration for a generation this build does not implement.
func AuthoritySeedSizeOf(g uint64) (int, error) {
	s, err := suiteOf(g)
	if err != nil {
		return 0, err
	}
	return s.seedSize, nil
}

// LabelOf returns LABEL(x) of generation g: Label(x) in generation 1, the generation's own label otherwise. Callers
// outside this package use it for derivations of a generation g ≥ 2 from a secret (GN-7: PRF input, K_bind). A
// generation this build does not implement is ErrGeneration.
func LabelOf(g uint64, x string) ([]byte, error) {
	s, err := suiteOf(g)
	if err != nil {
		return nil, err
	}
	return s.label(x), nil
}
