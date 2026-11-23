package crypto

import (
	"bytes"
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
