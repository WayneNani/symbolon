package crypto

import (
	"bytes"
	"slices"
	"testing"
)

// TestGenerationsList checks the list of implemented generations: generation 1 first, then what the build adds
// (wantGenerations: generation 1 alone without the tag symbolon_testgen, 28 CM-17).
func TestGenerationsList(t *testing.T) {
	if got := Generations(); !slices.Equal(got, wantGenerations) {
		t.Fatalf("Generations() = %v, want %v", got, wantGenerations)
	}
	for _, g := range wantGenerations {
		wantErr(t, CheckGeneration(g), nil)
	}
}

// TestUnknownGeneration checks that every constructor with a generation parameter refuses a generation the build
// does not implement (GN-5) before it looks at its other arguments.
func TestUnknownGeneration(t *testing.T) {
	for _, g := range []uint64{0, 2, 253, 255, 256} {
		wantErr(t, CheckGeneration(g), ErrGeneration)
		if _, err := GenerateAuthorityKeysOf(g); err != ErrGeneration {
			t.Fatalf("GenerateAuthorityKeysOf(%d): %v", g, err)
		}
		if _, err := DeriveAuthorityKeysOf(g, nil, nil); err != ErrGeneration {
			t.Fatalf("DeriveAuthorityKeysOf(%d): %v", g, err)
		}
		if _, err := AuthorityKeysFromSeedOf(g, nil); err != ErrGeneration {
			t.Fatalf("AuthorityKeysFromSeedOf(%d): %v", g, err)
		}
		if _, err := AuthoritySeedSizeOf(g); err != ErrGeneration {
			t.Fatalf("AuthoritySeedSizeOf(%d): %v", g, err)
		}
		if _, err := CAEADSealOf(g, make([]byte, KeySize), "item", nil, nil); err != ErrGeneration {
			t.Fatalf("CAEADSealOf(%d): %v", g, err)
		}
		if _, err := WrapOf(g, make([]byte, KeySize), "identity", nil, nil); err != ErrGeneration {
			t.Fatalf("WrapOf(%d): %v", g, err)
		}
		if l, err := LabelOf(g, "prf"); err != ErrGeneration || l != nil {
			t.Fatalf("LabelOf(%d): %x, %v", g, l, err)
		}
	}
	// The label is checked before the generation is used, the generation before the key.
	if _, err := CAEADSealOf(Generation, make([]byte, KeySize), "", nil, nil); err != ErrLabel {
		t.Fatal(err)
	}
	if _, err := WrapOf(Generation, make([]byte, KeySize), "", nil, nil); err != ErrLabel {
		t.Fatal(err)
	}
	if _, err := CAEADSealOf(2, nil, "item", nil, nil); err != ErrGeneration {
		t.Fatal(err)
	}
}

// TestGenerationOne checks the generation-1 constructors and accessors: the seed size, Generation of keys,
// bundles and signatures, and that the explicit and the implicit constructors agree.
func TestGenerationOne(t *testing.T) {
	n, err := AuthoritySeedSizeOf(Generation)
	if err != nil || n != AuthoritySeedSize {
		t.Fatal(n, err)
	}
	a, _, _, _ := fixtures(t)
	k, err := DeriveAuthorityKeysOf(Generation, bytes.Repeat([]byte("alice"), 16), []byte("authority-alice"))
	if err != nil {
		t.Fatal(err)
	}
	if k.Kid() != a.Kid() {
		t.Fatal("DeriveAuthorityKeysOf(1) differs from DeriveAuthorityKeys")
	}
	if _, err := DeriveAuthorityKeysOf(Generation, make([]byte, MinAuthoritySecret-1), nil); err != ErrKeySize {
		t.Fatal(err)
	}
	r, err := AuthorityKeysFromSeedOf(Generation, a.Seed())
	if err != nil || r.Kid() != a.Kid() {
		t.Fatal("AuthorityKeysFromSeedOf", err)
	}
	if _, err := AuthorityKeysFromSeedOf(Generation, a.Seed()[1:]); err != ErrKeySize {
		t.Fatal(err)
	}
	g, err := GenerateAuthorityKeysOf(Generation)
	if err != nil || len(g.Seed()) != AuthoritySeedSize {
		t.Fatal(err)
	}
	if a.Generation() != Generation || a.Bundle().Generation() != Generation {
		t.Fatal("generation of keys or bundle")
	}
	sig, err := a.Sign("x", []byte("m"))
	if err != nil || sig.Generation() != Generation {
		t.Fatal("signature generation", err)
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	s1, err := CAEADSealOf(Generation, key, "item", nil, []byte("pt"))
	if err != nil || s1[0] != Generation {
		t.Fatal(err)
	}
	if pt, err := CAEADOpen(key, "item", nil, s1); err != nil || string(pt) != "pt" {
		t.Fatal(err)
	}
	w, err := WrapOf(Generation, key, "identity", nil, a.Seed())
	if err != nil || w[0] != Generation {
		t.Fatal(err)
	}
	if seed, err := Unwrap(key, "identity", nil, w); err != nil || !bytes.Equal(seed, a.Seed()) {
		t.Fatal(err)
	}
	if gen1.mldsaContext() != "symbolon/v1" {
		t.Fatal("generation 1 ML-DSA context changed")
	}
}

// TestSeedScalarOutOfRange: a seed whose curve scalar is not in [1, n−1] is an error in every generation, not a panic:
// a seed someone else chose may have one.
func TestSeedScalarOutOfRange(t *testing.T) {
	for _, g := range wantGenerations {
		n, err := AuthoritySeedSizeOf(g)
		wantErr(t, err, nil)
		for _, fill := range []byte{0x00, 0xff} {
			seed := bytes.Repeat([]byte{fill}, n)
			if k, err := AuthorityKeysFromSeedOf(g, seed); err != ErrKeySize || k != nil {
				t.Fatalf("generation %d, scalar %#x…: %v", g, fill, err)
			}
			seed[n-1] ^= 1 // 1 is in range, ff…fe is not
			if _, err := AuthorityKeysFromSeedOf(g, seed); (err == nil) != (fill == 0) {
				t.Fatalf("generation %d, scalar %#x… ± 1: %v", g, fill, err)
			}
		}
	}
}

// TestWrapAuthority checks WrapAuthority and UnwrapAuthority (28 CM-19) in every generation of the build: the wrap
// names the seed's generation, the keys come back with the same kid and generation, a wrong KEK or label fails as
// Unwrap does, and a wrapped key of another length than the generation's seed is ErrKeySize.
func TestWrapAuthority(t *testing.T) {
	kek := bytes.Repeat([]byte{9}, KeySize)
	for _, g := range wantGenerations {
		keys, err := GenerateAuthorityKeysOf(g)
		wantErr(t, err, nil)
		wrapped, err := WrapAuthority(kek, "authority", []byte("ad"), keys)
		wantErr(t, err, nil)
		if uint64(wrapped[0]) != g {
			t.Fatalf("generation %d: wrap names %d", g, wrapped[0])
		}
		back, err := UnwrapAuthority(kek, "authority", []byte("ad"), wrapped)
		wantErr(t, err, nil)
		if back.Generation() != g || back.Kid() != keys.Kid() {
			t.Fatalf("generation %d: keys differ after the round trip", g)
		}
		if _, err := UnwrapAuthority(bytes.Repeat([]byte{8}, KeySize), "authority", []byte("ad"), wrapped); err != ErrAuth {
			t.Fatalf("generation %d, other KEK: %v", g, err)
		}
		if _, err := UnwrapAuthority(kek, "", []byte("ad"), wrapped); err != ErrLabel {
			t.Fatalf("generation %d, bad label: %v", g, err)
		}
		short, err := WrapOf(g, kek, "authority", []byte("ad"), make([]byte, KeySize))
		wantErr(t, err, nil)
		if _, err := UnwrapAuthority(kek, "authority", []byte("ad"), short); err != ErrKeySize {
			t.Fatalf("generation %d, short seed: %v", g, err)
		}
	}
	if _, err := WrapAuthority(kek, "", nil, GenerateAuthorityKeys()); err != ErrLabel {
		t.Fatalf("WrapAuthority with a bad label: %v", err)
	}
}

// TestLabelOf checks LabelOf (GN-7): Label in generation 1, a label of its own in every other generation of the build.
func TestLabelOf(t *testing.T) {
	seen := map[string]uint64{}
	for _, g := range wantGenerations {
		l, err := LabelOf(g, "prf")
		wantErr(t, err, nil)
		if g == Generation && !bytes.Equal(l, Label("prf")) {
			t.Fatalf("LabelOf(1) = %q", l)
		}
		if !bytes.HasSuffix(l, []byte("/prf")) {
			t.Fatalf("LabelOf(%d) = %q", g, l)
		}
		if o, dup := seen[string(l)]; dup {
			t.Fatalf("generations %d and %d share the label %q", o, g, l)
		}
		seen[string(l)] = g
	}
}

// TestEncSizeOfEverySuite checks suite.encSize against the KEM of every generation this build implements, so that
// hpkeSeal fills memory allocated outside Erase without growing it (01 MH-2).
func TestEncSizeOfEverySuite(t *testing.T) {
	for _, s := range suites {
		k, err := authorityFromSeed(s, randomBytes(s.seedSize))
		wantErr(t, err, nil)
		enc, ct := hpkeSeal(s, k.kem.PublicKey(), []byte("info"), nil, []byte("pt"))
		if len(enc) != s.encSize || cap(enc) != s.encSize || len(ct) != 2+hpkeTagSize || cap(ct) != len(ct) {
			t.Fatalf("generation %d: enc %d/%d, want %d; ct %d/%d", s.g, len(enc), cap(enc), s.encSize, len(ct), cap(ct))
		}
		pt, err := hpkeOpen(s, k.kem, enc, []byte("info"), nil, ct)
		if err != nil || string(pt) != "pt" {
			t.Fatalf("generation %d: open %q %v", s.g, pt, err)
		}
	}
}
