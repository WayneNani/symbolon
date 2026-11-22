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
	// MLDSASignatureSize is the size of the ml field (ML-DSA-65).
	MLDSASignatureSize = mldsa.MLDSA65SignatureSize
	// MaxSignatureSize bounds the CBOR encoding of a signature container before it is decoded.
	MaxSignatureSize = 4096
)

// sigWire is the CBOR form of a hybrid signature: {ed: 64 B, ml: 3309 B}.
type sigWire struct {
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

// Signature is a hybrid Ed25519 + ML-DSA-65 signature (A4). Both parts must verify.
type Signature struct {
	ed []byte
	ml []byte
}

// ParseSignature decodes a signature container {ed, ml} strictly and checks the sizes of both parts (SG-1). Every
// failure returns ErrSignature.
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

// sigFromWire checks the part sizes of a decoded signature container.
func sigFromWire(w sigWire) (*Signature, error) {
	if len(w.Ed) != Ed25519SignatureSize {
		return nil, ErrSignature
	}
	if len(w.ML) != MLDSASignatureSize {
		return nil, ErrSignature
	}
	return &Signature{ed: w.Ed, ml: w.ML}, nil
}

// wire returns the CBOR form of the signature.
func (s *Signature) wire() sigWire { return sigWire{Ed: s.ed, ML: s.ml} }

// Bytes returns the canonical CBOR encoding of the signature container.
func (s *Signature) Bytes() []byte { return must(cbor.Marshal(s.wire())) }

// signedMessage returns m = LABEL("sig") ‖ len16(label) ‖ label ‖ H(msg) (A4).
func signedMessage(label string, msg []byte) []byte {
	h := Hash(msg)
	return append(appendLen16(Label(labelSig), label), h[:]...)
}

// mldsaOptions carries the fixed ML-DSA context string.
var mldsaOptions = &mldsa.Options{Context: mldsaContext}

// Sign signs msg (normally the canonical CBOR encoding of a structure) under label with both the Ed25519 and the
// ML-DSA-65 key (A4). ML-DSA signing is hedged (randomised), so signatures are not reproducible.
func (k *AuthorityKeys) Sign(label string, msg []byte) (*Signature, error) {
	if err := checkLabel(label); err != nil {
		return nil, err
	}
	m := signedMessage(label, msg)
	return &Signature{
		ed: ed25519.Sign(k.ed, m),
		ml: must(k.ml.Sign(nil, m, mldsaOptions)),
	}, nil
}

// Verify checks a hybrid signature by the bundle's keys over msg under label. Both the strict Ed25519 signature
// and the ML-DSA-65 signature must verify; otherwise it returns ErrSignature.
func Verify(b *Bundle, label string, msg []byte, sig *Signature) error {
	if err := checkLabel(label); err != nil {
		return err
	}
	m := signedMessage(label, msg)
	if !verifyEd25519(b.ed, m, sig.ed) {
		return ErrSignature
	}
	if !verifyMLDSA(b.ml, m, sig.ml, mldsaContext) {
		return ErrSignature
	}
	return nil
}

// verifyMLDSA verifies an ML-DSA signature with the given context string.
func verifyMLDSA(pk *mldsa.PublicKey, m, sig []byte, context string) bool {
	return mldsa.Verify(pk, m, sig, &mldsa.Options{Context: context}) == nil
}
