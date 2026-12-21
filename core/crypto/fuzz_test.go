package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"strings"
	"testing"
)

var fuzzKey = bytes.Repeat([]byte{0x11}, KeySize)

func FuzzCAEADOpen(f *testing.F) {
	ad := []byte{0xa1, 0x61, 0x76, 0x01}
	sealed, err := CAEADSeal(fuzzKey, "item", ad, []byte("plaintext"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sealed, ad)
	f.Add(sealed[:Overhead], []byte{})
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, in, ad []byte) {
		pt, err := CAEADOpen(fuzzKey, "item", ad, in)
		if err != nil {
			return
		}
		if len(pt) != len(in)-Overhead {
			t.Fatalf("plaintext length %d for input %d", len(pt), len(in))
		}
	})
}

func FuzzCAEADGCMOpen(f *testing.F) {
	ad := []byte{0xa1, 0x61, 0x76, 0x01}
	sealed, err := CAEADGCMSeal(fuzzKey, "share", ad, []byte("plaintext"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sealed, ad)
	f.Add(sealed[:GCMOverhead], []byte{})
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, in, ad []byte) {
		pt, err := CAEADGCMOpen(fuzzKey, "share", ad, in)
		if err != nil {
			return
		}
		if len(pt) != len(in)-GCMOverhead {
			t.Fatalf("plaintext length %d for input %d", len(pt), len(in))
		}
	})
}

func FuzzUnwrap(f *testing.F) {
	w, err := Wrap(fuzzKey, "ak", []byte{0xa0}, fuzzKey)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(w)
	f.Add(w[:10])
	f.Fuzz(func(t *testing.T, in []byte) {
		if k, err := Unwrap(fuzzKey, "ak", []byte{0xa0}, in); err == nil {
			if !bytes.Equal(k, fuzzKey) {
				t.Fatal("unwrapped a different key")
			}
		}
	})
}

func FuzzSCOpen(f *testing.F) {
	a, b, _, _ := fixtures(f)
	ctx := []byte{0xa1, 0x62, 0x6f, 0x70, 0x01}
	env, err := SCSeal(a, b.Bundle(), ctx, []byte("payload"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(env)
	f.Add(env[:40])
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, in []byte) {
		payload, err := SCOpen(b, a.Bundle(), ctx, in)
		if err != nil {
			return
		}
		if !bytes.Equal(payload, []byte("payload")) {
			t.Fatalf("forged payload %x", []byte(payload))
		}
	})
}

func FuzzParseBundle(f *testing.F) {
	a, _, _, _ := fixtures(f)
	f.Add(a.Bundle().Bytes())
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, in []byte) {
		b, err := ParseBundle(in)
		if err != nil {
			return
		}
		if !bytes.Equal(b.Bytes(), in) {
			t.Fatal("accepted bundle does not round-trip")
		}
	})
}

func FuzzParseSignature(f *testing.F) {
	a, _, _, _ := fixtures(f)
	sig, err := a.Sign("x", []byte("m"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sig.Bytes())
	f.Add([]byte{0xa2, 0x62, 0x65, 0x64, 0x40, 0x62, 0x6d, 0x6c, 0x40})
	f.Fuzz(func(t *testing.T, in []byte) {
		s, err := ParseSignature(in)
		if err != nil {
			return
		}
		if !bytes.Equal(s.Bytes(), in) {
			t.Fatal("accepted signature does not round-trip")
		}
	})
}

func FuzzParseCode(f *testing.F) {
	s, err := FormatCode(make([]byte, CodeSize))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(s)
	f.Add(strings.ToLower(s))
	f.Add("ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345")
	f.Fuzz(func(t *testing.T, in string) {
		code, err := ParseCode(in)
		if err != nil {
			return
		}
		out, err := FormatCode(code)
		if err != nil {
			t.Fatalf("parsed code does not format: %v", err)
		}
		again, err := ParseCode(out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again, code) {
			t.Fatal("round trip mismatch")
		}
	})
}

// FuzzCombineShares: arbitrary share sets never panic; a valid 2-of-2 split always round-trips.
func FuzzCombineShares(f *testing.F) {
	f.Add([]byte{1, 2, 0xaa, 0xbb}, uint8(2))
	f.Add([]byte{0, 0, 0}, uint8(1))
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, parts uint8) {
		n := int(parts)%5 + 1
		size := len(data) / n
		shares := make([]Share, n)
		for i := range shares {
			chunk := data[i*size : (i+1)*size]
			if len(chunk) == 0 {
				shares[i] = Share{X: byte(i)}
				continue
			}
			shares[i] = Share{X: chunk[0], Y: chunk[1:]}
		}
		_, _ = CombineShares(shares)
		if len(data) == 0 || len(data) > MaxShamirSecret {
			return
		}
		sh, err := SplitSecret(data, 2, 2)
		if err != nil {
			t.Fatal(err)
		}
		got, err := CombineShares(sh)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("2-of-2 round trip failed")
		}
	})
}

// FuzzVerifyHybrid: no signature container panics ParseSignature and Verify, and the only container that verifies for
// the fixed bundle, label and message is the one signature the key holder made: a second encoding of it (Ed25519
// S + L, ML-DSA hints with padding or out of order, CBOR variants) would be a malleability (SG-1 to SG-3).
func FuzzVerifyHybrid(f *testing.F) {
	a, b, _, _ := fixtures(f)
	msg := []byte("fuzz")
	// Deterministic ML-DSA: the fuzz workers rebuild want in their own processes, and a hedged signature would
	// differ there.
	m := signedMessage(gen1, "log/account", msg)
	sig := &Signature{s: gen1, ed: ed25519.Sign(a.ed, m), ml: must(a.ml.SignDeterministic(m, &mldsa.Options{Context: gen1.mldsaContext()}))}
	other, err := b.Sign("log/account", msg)
	if err != nil {
		f.Fatal(err)
	}
	want := sig.Bytes()
	f.Add(want)
	f.Add(other.Bytes())
	f.Fuzz(func(t *testing.T, in []byte) {
		s, err := ParseSignature(in)
		if err != nil {
			return
		}
		if Verify(a.Bundle(), "log/account", msg, s) != nil {
			return
		}
		if !bytes.Equal(in, want) {
			t.Fatalf("a second encoding verifies: %x", in)
		}
	})
}
