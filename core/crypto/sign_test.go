package crypto

import (
	"bytes"
	"errors"
	"testing"
)

type sigExtra struct {
	G  uint64 `cbor:"g"`
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
	X  uint64 `cbor:"x"`
}

func TestSignVerify(t *testing.T) {
	a, b, _, _ := fixtures(t)
	msg := mustCBOR(t, map[string]uint64{"seq": 1})
	sig, err := a.Sign("log/account", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(a.Bundle(), "log/account", msg, sig); err != nil {
		t.Fatal(err)
	}
	other, err := b.Sign("log/account", msg)
	if err != nil {
		t.Fatal(err)
	}
	mixEd := &Signature{ed: other.ed, ml: sig.ml}
	mixML := &Signature{ed: sig.ed, ml: other.ml}
	badML := &Signature{ed: sig.ed, ml: flip(sig.ml, 10)}
	badEd := &Signature{ed: flip(sig.ed, 40), ml: sig.ml}
	tests := []struct {
		name   string
		bundle *Bundle
		label  string
		msg    []byte
		sig    *Signature
		err    error
	}{
		{"valid", a.Bundle(), "log/account", msg, sig, nil},
		{"label confusion", a.Bundle(), "vault-head", msg, sig, ErrSignature},
		{"label prefix", a.Bundle(), "log-entr", msg, sig, ErrSignature},
		{"modified message", a.Bundle(), "log/account", append(bytes.Clone(msg), 0), sig, ErrSignature},
		{"wrong key", b.Bundle(), "log/account", msg, sig, ErrSignature},
		{"ed part from other signer", a.Bundle(), "log/account", msg, mixEd, ErrSignature},
		{"ml part from other signer", a.Bundle(), "log/account", msg, mixML, ErrSignature},
		{"ed part modified", a.Bundle(), "log/account", msg, badEd, ErrSignature},
		{"ml part modified", a.Bundle(), "log/account", msg, badML, ErrSignature},
		{"empty label", a.Bundle(), "", msg, sig, ErrLabel},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantErr(t, Verify(tc.bundle, tc.label, tc.msg, tc.sig), tc.err)
		})
	}
	if _, err := a.Sign("", msg); !errors.Is(err, ErrLabel) {
		t.Fatalf("Sign empty label: %v", err)
	}
}

// TestSignedMessage pins the A4 message layout.
func TestSignedMessage(t *testing.T) {
	h := Hash([]byte("m"))
	want := append([]byte("symbolon/v1/sig\x01\x00\x03abc"), h[:]...)
	if got := signedMessage(gen1, "abc", []byte("m")); !bytes.Equal(got, want) {
		t.Fatalf("m = %q", got)
	}
}

func TestEd25519PartIsDeterministic(t *testing.T) {
	a, _, _, _ := fixtures(t)
	s1, err := a.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := a.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s1.ed, s2.ed) {
		t.Fatal("ed25519 part differs")
	}
}

// sigNoGen is a signature container without the generation field.
type sigNoGen struct {
	Ed []byte `cbor:"ed"`
	ML []byte `cbor:"ml"`
}

// TestVerifyGenerationMismatch: a signature verifies only under a bundle of its own generation (SG-1, GN-3). With
// one implemented generation the mismatch cannot come from parsing, so the test sets the fields directly; the
// signed message itself covers g, so a signature does not verify under another generation byte either.
func TestVerifyGenerationMismatch(t *testing.T) {
	a, _, _, _ := fixtures(t)
	sig, err := a.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	other := *sig
	other.s = otherSuite(2)
	wantErr(t, Verify(a.Bundle(), "x", []byte("m"), &other), ErrSignature)
	b2 := *a.Bundle()
	b2.s = otherSuite(2)
	wantErr(t, Verify(&b2, "x", []byte("m"), sig), ErrSignature)
	wantErr(t, Verify(&b2, "x", []byte("m"), &other), ErrSignature) // same g, but m was signed with g = 1
	// A genuine signature of generation 2 (m with g = 2) verifies under the same keys of generation 2 only.
	a2 := *a
	a2.bundle = &b2
	sig2, err := a2.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if sig2.s.g != 2 {
		t.Fatal("signature generation is not the bundle's")
	}
	wantErr(t, Verify(&b2, "x", []byte("m"), sig2), nil)
	wantErr(t, Verify(a.Bundle(), "x", []byte("m"), sig2), ErrSignature)
}

func TestParseSignature(t *testing.T) {
	a, _, _, _ := fixtures(t)
	sig, err := a.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	good := sig.Bytes()
	tests := []struct {
		name string
		in   []byte
		err  error
	}{
		{"valid", good, nil},
		{"too large", make([]byte, MaxSignatureSize+1), ErrSignature},
		{"empty", nil, ErrSignature},
		{"truncated", good[:len(good)-1], ErrSignature},
		{"unknown field", mustCBOR(t, sigExtra{G: 1, Ed: sig.ed, ML: sig.ml, X: 1}), ErrSignature},
		{"ed short", mustCBOR(t, sigWire{G: 1, Ed: sig.ed[:63], ML: sig.ml}), ErrSignature},
		{"ed missing", mustCBOR(t, sigWire{G: 1, ML: sig.ml}), ErrSignature},
		{"ml short", mustCBOR(t, sigWire{G: 1, Ed: sig.ed, ML: sig.ml[1:]}), ErrSignature},
		{"ml long", mustCBOR(t, sigWire{G: 1, Ed: sig.ed, ML: append(bytes.Clone(sig.ml), 0)}), ErrSignature},
		{"generation missing", mustCBOR(t, sigNoGen{Ed: sig.ed, ML: sig.ml}), ErrSignature},
		{"generation 0", mustCBOR(t, sigWire{G: 0, Ed: sig.ed, ML: sig.ml}), ErrGeneration},
		{"generation 2", mustCBOR(t, sigWire{G: 2, Ed: sig.ed, ML: sig.ml}), ErrGeneration},
		{"generation 2 with short parts", mustCBOR(t, sigWire{G: 2, Ed: sig.ed[:1]}), ErrGeneration},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSignature(tc.in)
			wantErr(t, err, tc.err)
			if err != nil {
				return
			}
			if !bytes.Equal(got.Bytes(), tc.in) {
				t.Fatal("re-encoding differs")
			}
			if err := Verify(a.Bundle(), "x", []byte("m"), got); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestSignatureFromParts: the parts of a strictly decoded container get the checks of ParseSignature (SG-1).
func TestSignatureFromParts(t *testing.T) {
	a, _, _, _ := fixtures(t)
	sig, err := a.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		g      uint64
		ed, ml []byte
		err    error
	}{
		{"valid", 1, sig.ed, sig.ml, nil},
		{"ed short", 1, sig.ed[:63], sig.ml, ErrSignature},
		{"ed missing", 1, nil, sig.ml, ErrSignature},
		{"ml short", 1, sig.ed, sig.ml[1:], ErrSignature},
		{"ml long", 1, sig.ed, append(bytes.Clone(sig.ml), 0), ErrSignature},
		{"generation 0", 0, sig.ed, sig.ml, ErrGeneration},
		{"generation 2", 2, sig.ed, sig.ml, ErrGeneration},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SignatureFromParts(tc.g, tc.ed, tc.ml)
			wantErr(t, err, tc.err)
			if err != nil {
				return
			}
			if !bytes.Equal(got.Bytes(), sig.Bytes()) {
				t.Fatal("parts give another signature")
			}
			if err := Verify(a.Bundle(), "x", []byte("m"), got); err != nil {
				t.Fatal(err)
			}
		})
	}
}
