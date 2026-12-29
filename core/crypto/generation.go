package crypto

import (
	"crypto"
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
	// kemKey builds the KEM private key from the KEM part of a seed (seed[64:seedSize]), which has the right size. It
	// fails only for a curve scalar out of range (hybridKEMKey).
	kemKey func(seed []byte) (hpke.PrivateKey, error)
}

// label returns this generation's LABEL(x) (A1): the generation's prefix ‖ x.
func (s *suite) label(x string) []byte { return append([]byte(s.prefix), x...) }

// mldsaContext returns the ML-DSA context string: the prefix without its trailing "/" ("symbolon/v1").
func (s *suite) mldsaContext() string { return strings.TrimSuffix(s.prefix, "/") }

// gen1 is generation 1 (01 §1 table): Ed25519 + ML-DSA-87, MLKEM1024-P384 (ML-KEM-1024 + P-384) with HKDF-SHA-256 and
// ChaCha20-Poly1305, labels "symbolon/v1/…", a 176-byte seed.
var gen1 = &suite{
	g:        Generation,
	prefix:   labelPrefix,
	mldsa:    mldsa.MLDSA87(),
	kem:      hpke.MLKEM1024P384(),
	aead:     hpke.ChaCha20Poly1305(),
	seedSize: AuthoritySeedSize,
	encSize:  EncSize,
	kemKey: func(seed []byte) (hpke.PrivateKey, error) {
		return hybridKEMKey(must(mlkem.NewDecapsulationKey1024(seed[:mlkemSeedSize])), ecdh.P384(), seed[mlkemSeedSize:])
	},
}

// hybridKEMKey combines an ML-KEM key with the scalar of its NIST curve. A scalar outside [1, n−1] is ErrKeySize: a
// random or derived seed never has one (probability 2^-194 for P-384), a seed that someone else chose may.
func hybridKEMKey(pq crypto.Decapsulator, curve ecdh.Curve, scalar []byte) (hpke.PrivateKey, error) {
	t, err := curve.NewPrivateKey(scalar)
	if err != nil {
		return nil, ErrKeySize
	}
	return must(hpke.NewHybridPrivateKey(pq, t)), nil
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

// AuthoritySeedSizeOf returns the size of the authority seed of generation g (01 §7: 176 bytes in generation 1),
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
