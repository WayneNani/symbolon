package crypto

import (
	"bytes"
	"testing"
)

// Benchmarks of the operations that run inside Erase (MH-1), to compare builds with and without
// GOEXPERIMENT=runtimesecret (spec/01 §14).

func BenchmarkUnwrap(b *testing.B) {
	kek := make(Secret, KeySize)
	w, err := Wrap(kek, "ak", []byte("ad"), make(Secret, KeySize))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Unwrap(kek, "ak", []byte("ad"), w); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCAEADOpen4K(b *testing.B) {
	key := make(Secret, KeySize)
	ct, err := CAEADSeal(key, "item", []byte("ad"), make([]byte, 4096))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := CAEADOpen(key, "item", []byte("ad"), ct); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	a, _, _, _ := fixtures(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := a.Sign("x", []byte("m")); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSCOpen(b *testing.B) {
	a, c, _, _ := fixtures(b)
	ctx := []byte{0xa0}
	env, err := SCSeal(a, c.Bundle(), ctx, make([]byte, 64))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := SCOpen(c, a.Bundle(), ctx, env); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorityFromSeed(b *testing.B) {
	seed := Secret(bytes.Repeat([]byte{1}, AuthoritySeedSize))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := authorityFromSeed(gen1, seed); err != nil {
			b.Fatal(err)
		}
	}
}
