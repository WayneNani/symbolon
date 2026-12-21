package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/hex"

	"github.com/WayneNani/symbolon/core/cbor"
)

// Key and bundle sizes (A6, A7).
const (
	// Ed25519PublicKeySize is the size of the sig_ed field.
	Ed25519PublicKeySize = ed25519.PublicKeySize
	// MLDSAPublicKeySize is the size of the sig_ml field in generation 1 (ML-DSA-65).
	MLDSAPublicKeySize = mldsa.MLDSA65PublicKeySize
	// KEMPublicKeySize is the size of the kem field in generation 1 (X-Wing: ML-KEM-768 encapsulation key ‖ X25519
	// point).
	KEMPublicKeySize = 1216
	// x25519Size is the size of the X25519 part at the end of an X-Wing public key.
	x25519Size = 32
	// MaxBundleSize bounds the CBOR encoding of a bundle before it is decoded. It leaves room for a later generation
	// with larger keys (28 CM-17: the test generation's bundle is about 4.3 KiB), so that the limit does not hard-wire
	// generation 1.
	MaxBundleSize = 8192
	// KidSize is the size of a key identifier.
	KidSize = HashSize
)

// Kid is a key identifier: H(LABEL("kid") ‖ CBOR(bundle)) (A6).
type Kid [KidSize]byte

// String returns the lowercase hex encoding of the kid.
func (k Kid) String() string { return hex.EncodeToString(k[:]) }

// bundleWire is the CBOR form of a key bundle (A6): {g, sig_ed, sig_ml, kem}.
type bundleWire struct {
	G     uint64 `cbor:"g"`
	SigEd []byte `cbor:"sig_ed"`
	SigML []byte `cbor:"sig_ml"`
	KEM   []byte `cbor:"kem"`
}

// Bundle is the validated public key bundle of a principal or authority: Ed25519 and ML-DSA verification keys and
// an HPKE encapsulation key of one generation (GN-1; ML-DSA-65 and X-Wing in generation 1). A Bundle is immutable.
type Bundle struct {
	s   *suite
	enc []byte
	kid Kid
	ed  ed25519.PublicKey
	ml  *mldsa.PublicKey
	kem hpke.PublicKey
}

// ParseBundle decodes and validates a key bundle (BV-1 to BV-5) of any generation this build implements, with the
// key types and sizes of that generation. It rejects oversized input, non-canonical CBOR, unknown fields, wrong key
// sizes, non-canonical or small-order Ed25519 keys, invalid ML-DSA keys, invalid ML-KEM keys and non-canonical or
// low-order X25519 points with ErrPublicKey, and a generation this build does not implement with ErrGeneration
// (BV-1, GN-5).
func ParseBundle(b []byte) (*Bundle, error) {
	if len(b) > MaxBundleSize {
		return nil, ErrPublicKey
	}
	var w bundleWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, ErrPublicKey
	}
	s, err := suiteOf(w.G)
	if err != nil {
		return nil, err
	}
	ed, err := parseEd25519(w.SigEd)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPublicKey(s.mldsa, w.SigML)
	if err != nil {
		return nil, ErrPublicKey
	}
	kem, err := s.kem.NewPublicKey(w.KEM)
	if err != nil {
		return nil, ErrPublicKey
	}
	if s.weakKEM(w.KEM) {
		return nil, ErrPublicKey
	}
	return &Bundle{
		s:   s,
		enc: bytes.Clone(b),
		kid: Kid(Hash(s.label(labelKid), b)),
		ed:  ed,
		ml:  ml,
		kem: kem,
	}, nil
}

// Generation returns the bundle's generation g (GN-1).
func (b *Bundle) Generation() uint64 { return uint64(b.s.g) }

// Bytes returns the canonical CBOR encoding of the bundle.
func (b *Bundle) Bytes() []byte { return bytes.Clone(b.enc) }

// Kid returns the bundle's key identifier.
func (b *Bundle) Kid() Kid { return b.kid }

// Equal reports whether two bundles contain the same keys.
func (b *Bundle) Equal(o *Bundle) bool { return b.kid == o.kid }

// Ed25519PublicKey returns the sig_ed field.
func (b *Bundle) Ed25519PublicKey() []byte { return bytes.Clone(b.ed) }

// MLDSAPublicKey returns the sig_ml field.
func (b *Bundle) MLDSAPublicKey() []byte { return b.ml.Bytes() }

// KEMPublicKey returns the kem field (the X-Wing public key in generation 1).
func (b *Bundle) KEMPublicKey() []byte { return b.kem.Bytes() }

// encodeBundle returns the canonical CBOR encoding of a bundle of generation g with the given public keys.
func encodeBundle(g byte, ed, ml, kem []byte) []byte {
	return must(cbor.Marshal(bundleWire{G: uint64(g), SigEd: ed, SigML: ml, KEM: kem}))
}
