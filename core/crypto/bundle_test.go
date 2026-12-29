package crypto

import (
	"bytes"
	"crypto/mlkem"
	"testing"
)

// Ed25519 encodings used by the negative cases.
const (
	edIdentity     = "0100000000000000000000000000000000000000000000000000000000000000" // small order (identity)
	edOrder2       = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" // (0, -1), order 2
	edNonCanonical = "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" // y = p + 3, not small order
	edNotOnCurve   = "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" // y = p + 2, no x exists
)

type bundleExtra struct {
	G     uint64 `cbor:"g"`
	SigEd []byte `cbor:"sig_ed"`
	SigML []byte `cbor:"sig_ml"`
	KEM   []byte `cbor:"kem"`
	X     []byte `cbor:"x"`
}

// bundleNoGen is a bundle without the generation field (01 §7 before generations).
type bundleNoGen struct {
	SigEd []byte `cbor:"sig_ed"`
	SigML []byte `cbor:"sig_ml"`
	KEM   []byte `cbor:"kem"`
}

func TestParseBundle(t *testing.T) {
	a, b, _, _ := fixtures(t)
	good := a.Bundle()
	ed, ml, kem := good.Ed25519PublicKey(), good.MLDSAPublicKey(), good.KEMPublicKey()
	enc := func(ed, ml, kem []byte) []byte {
		return mustCBOR(t, bundleWire{G: Generation, SigEd: ed, SigML: ml, KEM: kem})
	}
	point := kem[mlkem.EncapsulationKeySize1024:]
	withPoint := func(p []byte) []byte {
		return enc(ed, ml, append(bytes.Clone(kem[:mlkem.EncapsulationKeySize1024]), p...))
	}
	offCurve := bytes.Clone(point)
	offCurve[len(offCurve)-1] ^= 1
	unreduced := bytes.Clone(point)
	copy(unreduced[1:49], bytes.Repeat([]byte{0xff}, 48)) // x ≥ p
	hybrid := bytes.Clone(point)
	hybrid[0] = 0x06 | point[96]&1 // the X9.62 hybrid form of the same point
	badML := bytes.Clone(kem)
	for i := range 8 {
		badML[i] = 0xff
	}
	nonCanonicalCBOR := append([]byte{0xb9, 0x00, 0x04}, good.Bytes()[1:]...) // map length as uint16
	tests := []struct {
		name string
		in   []byte
		err  error
	}{
		{"valid", good.Bytes(), nil},
		{"valid other", b.Bundle().Bytes(), nil},
		{"too large", make([]byte, MaxBundleSize+1), ErrPublicKey},
		{"empty", nil, ErrPublicKey},
		{"truncated", good.Bytes()[:100], ErrPublicKey},
		{"non-canonical cbor", nonCanonicalCBOR, ErrPublicKey},
		{"unknown field", mustCBOR(t, bundleExtra{G: 1, SigEd: ed, SigML: ml, KEM: kem, X: []byte{1}}), ErrPublicKey},
		{"generation missing", mustCBOR(t, bundleNoGen{SigEd: ed, SigML: ml, KEM: kem}), ErrPublicKey},
		{"generation 0", mustCBOR(t, bundleWire{G: 0, SigEd: ed, SigML: ml, KEM: kem}), ErrGeneration},
		{"generation 2", mustCBOR(t, bundleWire{G: 2, SigEd: ed, SigML: ml, KEM: kem}), ErrGeneration},
		{"generation 2 with broken keys", mustCBOR(t, bundleWire{G: 2, SigEd: ed[:1]}), ErrGeneration},
		{"ed missing", enc(nil, ml, kem), ErrPublicKey},
		{"ed short", enc(ed[:31], ml, kem), ErrPublicKey},
		{"ed identity", enc(unhex(t, edIdentity), ml, kem), ErrPublicKey},
		{"ed order 2", enc(unhex(t, edOrder2), ml, kem), ErrPublicKey},
		{"ed non-canonical", enc(unhex(t, edNonCanonical), ml, kem), ErrPublicKey},
		{"ed not on curve", enc(unhex(t, edNotOnCurve), ml, kem), ErrPublicKey},
		{"ml short", enc(ed, ml[:100], kem), ErrPublicKey},
		{"kem short", enc(ed, ml, kem[:KEMPublicKeySize-1]), ErrPublicKey},
		{"kem invalid ml-kem key", enc(ed, ml, badML), ErrPublicKey},
		{"kem point off the curve", withPoint(offCurve), ErrPublicKey},
		{"kem point not reduced", withPoint(unreduced), ErrPublicKey},
		{"kem point in hybrid form", withPoint(hybrid), ErrPublicKey},
		{"kem point zero", withPoint(make([]byte, 97)), ErrPublicKey},
		{"kem point at infinity", withPoint([]byte{0}), ErrPublicKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseBundle(tc.in)
			wantErr(t, err, tc.err)
			if err != nil {
				if got != nil {
					t.Fatal("bundle returned on error")
				}
				return
			}
			if !bytes.Equal(got.Bytes(), tc.in) {
				t.Fatal("Bytes differs from input")
			}
			if got.Kid() != Kid(Hash(Label("kid"), tc.in)) {
				t.Fatal("kid mismatch")
			}
		})
	}
}

func TestBundleAccessors(t *testing.T) {
	a, b, _, _ := fixtures(t)
	ab := a.Bundle()
	if len(ab.Ed25519PublicKey()) != Ed25519PublicKeySize {
		t.Fatal("ed size")
	}
	if len(ab.MLDSAPublicKey()) != MLDSAPublicKeySize {
		t.Fatal("ml size")
	}
	if len(ab.KEMPublicKey()) != KEMPublicKeySize {
		t.Fatal("kem size")
	}
	again, err := ParseBundle(ab.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !ab.Equal(again) {
		t.Fatal("Equal(same) = false")
	}
	if ab.Equal(b.Bundle()) {
		t.Fatal("Equal(other) = true")
	}
	if len(ab.Kid().String()) != 2*KidSize {
		t.Fatal("kid string")
	}
	// Returned slices are copies.
	ab.Bytes()[0] ^= 0xff
	ab.Ed25519PublicKey()[0] ^= 0xff
	if !bytes.Equal(ab.Bytes(), again.Bytes()) {
		t.Fatal("Bytes aliases internal state")
	}
	if !bytes.Equal(ab.Ed25519PublicKey(), again.Ed25519PublicKey()) {
		t.Fatal("Ed25519PublicKey aliases internal state")
	}
}

func TestX25519LowOrder(t *testing.T) {
	// The eight-or-so low-order points on Curve25519 and their non-canonical twins (Wycheproof covers more).
	low := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	for _, h := range low {
		if !x25519LowOrder(unhex(t, h)) {
			t.Fatalf("%s not detected", h)
		}
	}
	base := append([]byte{9}, make([]byte, 31)...)
	if x25519LowOrder(base) {
		t.Fatal("base point flagged")
	}
}
