package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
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
	lowX := bytes.Clone(kem)
	copy(lowX[KEMPublicKeySize-x25519Size:], make([]byte, x25519Size))
	highX := bytes.Clone(kem)
	highX[KEMPublicKeySize-1] |= 0x80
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
		{"kem short", enc(ed, ml, kem[:1215]), ErrPublicKey},
		{"kem invalid ml-kem key", enc(ed, ml, badML), ErrPublicKey},
		{"kem low-order x25519", enc(ed, ml, lowX), ErrPublicKey},
		{"kem non-canonical x25519", enc(ed, ml, highX), ErrPublicKey},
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
	a, _, _, _ := fixtures(t)
	kem := a.Bundle().KEMPublicKey()
	if x25519LowOrder(kem[KEMPublicKeySize-x25519Size:]) {
		t.Fatal("valid point flagged")
	}
}

// TestX25519Canonical (01 BV-4): the top bit is clear and u < p = 2^255 − 19, at the boundaries.
func TestX25519Canonical(t *testing.T) {
	u := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"zero", "0000000000000000000000000000000000000000000000000000000000000000", true},
		{"base point", "0900000000000000000000000000000000000000000000000000000000000000", true},
		{"top bit", "0900000000000000000000000000000000000000000000000000000000000080", false},
		{"0x7e top byte", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7e", true},
		{"p − 1", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", true},
		{"p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", false},
		{"p + 9", "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", false},
		{"2^255 − 1", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", false},
		{"below p, byte 1", "fffeffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", true},
		{"below p, byte 30", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffef7f", true},
	}
	for _, c := range cases {
		if got := x25519Canonical(u(c.in)); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// The same key with the top bit set parses as the same key under crypto/ecdh, but ParseBundle refuses it.
	b := GenerateAuthorityKeys().Bundle()
	kem := b.KEMPublicKey()
	kem[len(kem)-1] |= 0x80
	enc := must(cbor.Marshal(bundleWire{G: Generation, SigEd: b.Ed25519PublicKey(), SigML: b.MLDSAPublicKey(), KEM: kem}))
	if _, err := ParseBundle(enc); !errors.Is(err, ErrPublicKey) {
		t.Fatalf("top bit: %v", err)
	}
	// A non-canonical encoding of a low-order point (u = 0 with the top bit set) fails both checks of BV-4 at once;
	// ParseBundle refuses it too (the generation's weakKEM is an OR, not an exclusive OR).
	x := u("0000000000000000000000000000000000000000000000000000000000000080")
	if x25519Canonical(x) || !x25519LowOrder(x) {
		t.Fatal("u = 0 with the top bit: expected non-canonical and low order")
	}
	copy(kem[len(kem)-x25519Size:], x)
	enc = must(cbor.Marshal(bundleWire{G: Generation, SigEd: b.Ed25519PublicKey(), SigML: b.MLDSAPublicKey(), KEM: kem}))
	if _, err := ParseBundle(enc); !errors.Is(err, ErrPublicKey) {
		t.Fatalf("non-canonical low-order point: %v", err)
	}
}
