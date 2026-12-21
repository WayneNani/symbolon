package crypto

import (
	"crypto/ed25519"
	"crypto/mldsa"

	"github.com/WayneNani/symbolon/core/cbor"
)

// Signature sizes (A4).
const (
	// Ed25519SignatureSize is the size of the ed field.
	Ed25519SignatureSize = 64
	// MLDSASignatureSize is the size of the ml field in generation 1 (ML-DSA-65).
	MLDSASignatureSize = mldsa.MLDSA65SignatureSize
	// MaxSignatureSize bounds the CBOR encoding of a signature container before it is decoded. Like MaxBundleSize it
	// leaves room for a later generation (28 CM-17: a test generation signature with ML-DSA-87 is about 4.7 KiB).
	MaxSignatureSize = 8192
)

// sigWire is the CBOR form of a hybrid signature: {g, ed: 64 B, ml} (ml: 3309 B in generation 1).
type sigWire struct {
	G  uint64 `cbor:"g"`
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

// Signature is a hybrid Ed25519 + ML-DSA signature (A4) of one generation (GN-3; ML-DSA-65 in generation 1). Both
// parts must verify.
type Signature struct {
	s  *suite
	ed []byte
	ml []byte
}

// ParseSignature decodes a signature container {g, ed, ml} strictly and checks the generation and the sizes of both
// parts for that generation (SG-1). A generation this build does not implement returns ErrGeneration, every other
// failure ErrSignature.
func ParseSignature(b []byte) (*Signature, error) {
	if len(b) > MaxSignatureSize {
		return nil, ErrSignature
	}
	var w sigWire
	if err := cbor.Unmarshal(b, &w); err != nil {
		return nil, ErrSignature
	}
	return sigFromWire(w)
}

// SignatureFromParts builds a signature from the fields g, ed and ml of a container that the caller has already
// decoded strictly as part of a larger canonical document (an item blob, a vault head), with the checks of
// ParseSignature (SG-1) but without encoding and decoding the container once more (OI-85). The signature keeps ed
// and ml.
func SignatureFromParts(g uint64, ed, ml []byte) (*Signature, error) {
	return sigFromWire(sigWire{G: g, Ed: ed, ML: ml})
}

// sigFromWire checks the generation and the part sizes of a decoded signature container.
func sigFromWire(w sigWire) (*Signature, error) {
	s, err := suiteOf(w.G)
	if err != nil {
		return nil, err
	}
	if len(w.Ed) != Ed25519SignatureSize {
		return nil, ErrSignature
	}
	if len(w.ML) != s.mldsa.SignatureSize() {
		return nil, ErrSignature
	}
	return &Signature{s: s, ed: w.Ed, ml: w.ML}, nil
}

// wire returns the CBOR form of the signature.
func (s *Signature) wire() sigWire { return sigWire{G: uint64(s.s.g), Ed: s.ed, ML: s.ml} }

// Generation returns the signature's generation g (GN-3).
func (s *Signature) Generation() uint64 { return uint64(s.s.g) }

// Bytes returns the canonical CBOR encoding of the signature container.
func (s *Signature) Bytes() []byte { return must(cbor.Marshal(s.wire())) }

// signedMessage returns m = LABEL_g("sig") ‖ g ‖ len16(label) ‖ label ‖ H(msg) (A4, GN-2), LABEL_g the label of
// generation g.
func signedMessage(s *suite, label string, msg []byte) []byte {
	h := Hash(msg)
	return append(appendLen16(append(s.label(labelSig), s.g), label), h[:]...)
}

// Sign signs msg (normally the canonical CBOR encoding of a structure) under label with both the Ed25519 and the
// ML-DSA key (A4). ML-DSA signing is hedged (randomised), so signatures are not reproducible. The signature
// has the generation of the key holder's bundle (GN-3).
func (k *AuthorityKeys) Sign(label string, msg []byte) (*Signature, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	st := k.bundle.s
	m := signedMessage(st, label, msg)
	opts := &mldsa.Options{Context: st.mldsaContext()}
	// Signing runs inside Erase (MH-1): the ML-DSA nonce and the Ed25519 scalar r never outlive it. The signature is
	// not secret and goes into memory allocated outside (MH-2).
	s := &Signature{s: st, ed: make([]byte, Ed25519SignatureSize), ml: make([]byte, st.mldsa.SignatureSize())}
	Erase(func() {
		copy(s.ed, ed25519.Sign(k.ed, m))
		copy(s.ml, must(k.ml.Sign(nil, m, opts)))
	})
	return s, nil
}

// Verify checks a hybrid signature by the bundle's keys over msg under label. Both the strict Ed25519 signature
// and the ML-DSA signature must verify, and the signature must have the bundle's generation (SG-1, GN-3);
// otherwise it returns ErrSignature.
func Verify(b *Bundle, label string, msg []byte, sig *Signature) error {
	if err := checkLabel(label); err != nil {
		return err
	}
	if sig.s != b.s {
		return ErrSignature
	}
	m := signedMessage(sig.s, label, msg)
	if !verifyEd25519(b.ed, m, sig.ed) {
		return ErrSignature
	}
	if !verifyMLDSA(b.ml, m, sig.ml, b.s.mldsaContext()) {
		return ErrSignature
	}
	return nil
}

// verifyMLDSA verifies an ML-DSA signature with the given context string.
func verifyMLDSA(pk *mldsa.PublicKey, m, sig []byte, context string) bool {
	return mldsa.Verify(pk, m, sig, &mldsa.Options{Context: context}) == nil
}
