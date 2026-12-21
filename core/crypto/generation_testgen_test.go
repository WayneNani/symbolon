//go:build symbolon_testgen

package crypto

import (
	"bytes"
	"crypto/mldsa"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
)

// wantGenerations is what a test build implements: generation 1 and the test generation (28 CM-17).
var wantGenerations = []uint64{Generation, GenerationTest}

// testgenKeys derives an authority of the test generation.
func testgenKeys(t testing.TB, name string) *AuthorityKeys {
	t.Helper()
	k, err := DeriveAuthorityKeysOf(GenerationTest, bytes.Repeat([]byte(name), 16), []byte("authority-"+name))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestTestGenerationKeys checks the test generation's keys: other sizes than generation 1 everywhere, its own labels
// (GN-7: one secret gives unrelated keys in two generations), and the round trips through seed and bundle.
func TestTestGenerationKeys(t *testing.T) {
	n, err := AuthoritySeedSizeOf(GenerationTest)
	if err != nil || n != testSeedSize || n == AuthoritySeedSize {
		t.Fatal(n, err)
	}
	k := testgenKeys(t, "alice")
	a, _, _, _ := fixtures(t)
	if k.Generation() != GenerationTest || k.Bundle().Generation() != GenerationTest {
		t.Fatal("generation")
	}
	if len(k.Seed()) != testSeedSize {
		t.Fatal("seed size")
	}
	if bytes.Equal(k.Bundle().Ed25519PublicKey(), a.Bundle().Ed25519PublicKey()) {
		t.Fatal("same Ed25519 key from one secret in two generations (GN-7)")
	}
	if len(k.Bundle().MLDSAPublicKey()) != mldsa.MLDSA87PublicKeySize {
		t.Fatal("ML-DSA-87 public key size")
	}
	if len(k.Bundle().KEMPublicKey()) == KEMPublicKeySize {
		t.Fatal("KEM key of generation 1's size")
	}
	enc := k.Bundle().Bytes()
	if len(enc) <= 4096 || len(enc) > MaxBundleSize {
		t.Fatalf("bundle of %d bytes: the old 4 KiB limit would hard-wire generation 1", len(enc))
	}
	b, err := ParseBundle(enc)
	if err != nil || b.Kid() != k.Kid() || b.Generation() != GenerationTest {
		t.Fatal("ParseBundle", err)
	}
	// The kid uses the generation's own label: the same bytes hashed with generation 1's label give another kid.
	if k.Kid() == Kid(Hash(Label(labelKid), enc)) {
		t.Fatal("kid with generation 1's label")
	}
	r, err := AuthorityKeysFromSeedOf(GenerationTest, k.Seed())
	if err != nil || r.Kid() != k.Kid() {
		t.Fatal("AuthorityKeysFromSeedOf", err)
	}
	if _, err := AuthorityKeysFromSeedOf(GenerationTest, a.Seed()); err != ErrKeySize {
		t.Fatal("a generation-1 seed rebuilt as test generation:", err)
	}
	if _, err := AuthorityKeysFromSeed(k.Seed()); err != ErrKeySize {
		t.Fatal("a test generation seed rebuilt as generation 1:", err)
	}
	g, err := GenerateAuthorityKeysOf(GenerationTest)
	if err != nil || g.Generation() != GenerationTest || g.Kid() == k.Kid() {
		t.Fatal("GenerateAuthorityKeysOf", err)
	}
	if genTest.mldsaContext() != "symbolon/testgen-254" {
		t.Fatal("ML-DSA context")
	}
	// A bundle that claims generation 1 with test generation keys is refused (sizes of generation 1).
	wrong := mustCBOR(t, bundleWire{G: Generation, SigEd: k.Bundle().Ed25519PublicKey(),
		SigML: k.Bundle().MLDSAPublicKey(), KEM: k.Bundle().KEMPublicKey()})
	if _, err := ParseBundle(wrong); err != ErrPublicKey {
		t.Fatal(err)
	}
	wrong = mustCBOR(t, bundleWire{G: GenerationTest, SigEd: a.Bundle().Ed25519PublicKey(),
		SigML: a.Bundle().MLDSAPublicKey(), KEM: a.Bundle().KEMPublicKey()})
	if _, err := ParseBundle(wrong); err != ErrPublicKey {
		t.Fatal(err)
	}
	wrong = mustCBOR(t, bundleWire{G: GenerationTest, SigEd: a.Bundle().Ed25519PublicKey(),
		SigML: k.Bundle().MLDSAPublicKey(), KEM: a.Bundle().KEMPublicKey()})
	if _, err := ParseBundle(wrong); err != ErrPublicKey {
		t.Fatal(err)
	}
}

// TestTestGenerationSignatures checks signatures of the test generation and across generations (GN-3).
func TestTestGenerationSignatures(t *testing.T) {
	k := testgenKeys(t, "alice")
	a, _, _, _ := fixtures(t)
	sig, err := k.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if sig.Generation() != GenerationTest || len(sig.ml) != mldsa.MLDSA87SignatureSize {
		t.Fatal("signature generation or size")
	}
	enc := sig.Bytes()
	if len(enc) <= 4096 || len(enc) > MaxSignatureSize {
		t.Fatalf("signature of %d bytes: the old 4 KiB limit would hard-wire generation 1", len(enc))
	}
	parsed, err := ParseSignature(enc)
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, Verify(k.Bundle(), "x", []byte("m"), parsed), nil)
	wantErr(t, Verify(k.Bundle(), "y", []byte("m"), parsed), ErrSignature)
	wantErr(t, Verify(a.Bundle(), "x", []byte("m"), parsed), ErrSignature)
	sig1, err := a.Sign("x", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, Verify(k.Bundle(), "x", []byte("m"), sig1), ErrSignature)
	// The sizes follow the container's g: ML-DSA-65 under g = test, ML-DSA-87 under g = 1.
	if _, err := ParseSignature(mustCBOR(t, sigWire{G: GenerationTest, Ed: sig1.ed, ML: sig1.ml})); err != ErrSignature {
		t.Fatal(err)
	}
	if _, err := ParseSignature(mustCBOR(t, sigWire{G: Generation, Ed: sig.ed, ML: sig.ml})); err != ErrSignature {
		t.Fatal(err)
	}
	// The signed message covers the generation's label: a generation-1 container with the same parts fails.
	other := *parsed
	other.s = gen1
	wantErr(t, Verify(k.Bundle(), "x", []byte("m"), &other), ErrSignature)
}

// TestTestGenerationEnvelopes checks signcryption across generations: the envelope has the recipient's generation,
// the signature inside the sender's (GN-3).
func TestTestGenerationEnvelopes(t *testing.T) {
	k := testgenKeys(t, "alice")
	kb := testgenKeys(t, "bob")
	a, b, _, _ := fixtures(t)
	ctx := mustCBOR(t, map[string]any{"op": "ak"})
	cases := []struct {
		name     string
		from, to *AuthorityKeys
		g        uint64
	}{
		{"generation 1 to test", a, k, GenerationTest},
		{"test to generation 1", k, b, Generation},
		{"test to test", k, kb, GenerationTest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, err := SCSeal(c.from, c.to.Bundle(), ctx, []byte("payload"))
			if err != nil {
				t.Fatal(err)
			}
			var w envelopeWire
			if err := cbor.Unmarshal(env, &w); err != nil || w.G != c.g {
				t.Fatalf("envelope generation %d, want %d (%v)", w.G, c.g, err)
			}
			if s, r, _, err := EnvelopeHeader(env); err != nil || s != c.from.Kid() || r != c.to.Kid() {
				t.Fatal("EnvelopeHeader", err)
			}
			pt, err := SCOpen(c.to, c.from.Bundle(), ctx, env)
			if err != nil || string(pt) != "payload" {
				t.Fatal(err)
			}
		})
	}
	// A test generation envelope does not open with a generation-1 key of the same kid field, and the other way.
	env, err := SCSeal(a, k.Bundle(), ctx, []byte("p"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SCOpen(b, a.Bundle(), ctx, env); err != ErrWrongRecipient {
		t.Fatal(err)
	}
}

// TestTestGenerationCAEAD checks CAEAD and Wrap of the test generation: the leading byte, the generation's labels
// in the derivation (a changed byte fails authentication, it never selects another algorithm on the same bytes,
// GN-2) and that CAEAD-GCM stays generation 1 only.
func TestTestGenerationCAEAD(t *testing.T) {
	key := bytes.Repeat([]byte{9}, KeySize)
	s, err := CAEADSealOf(GenerationTest, key, "item", []byte{0xa0}, []byte("pt"))
	if err != nil || s[0] != GenerationTest || len(s) != Overhead+2 {
		t.Fatal(err)
	}
	if pt, err := CAEADOpen(key, "item", []byte{0xa0}, s); err != nil || string(pt) != "pt" {
		t.Fatal(err)
	}
	if _, err := CAEADOpen(key, "item", []byte{0xa0}, withByte(s, 0, Generation)); err != ErrAuth {
		t.Fatal("test generation ciphertext opened as generation 1:", err)
	}
	s1, err := CAEADSeal(key, "item", []byte{0xa0}, []byte("pt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CAEADOpen(key, "item", []byte{0xa0}, withByte(s1, 0, GenerationTest)); err != ErrAuth {
		t.Fatal("generation 1 ciphertext opened as test generation:", err)
	}
	k := testgenKeys(t, "alice")
	w, err := WrapOf(GenerationTest, key, "identity", nil, k.Seed())
	if err != nil || w[0] != GenerationTest {
		t.Fatal(err)
	}
	seed, err := Unwrap(key, "identity", nil, w)
	if err != nil || !bytes.Equal(seed, k.Seed()) {
		t.Fatal(err)
	}
	g, err := CAEADGCMSeal(key, "share", nil, []byte("pt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CAEADGCMOpen(key, "share", nil, withByte(g, 0, GenerationTest)); err != ErrGeneration {
		t.Fatal("CAEAD-GCM of the test generation:", err)
	}
}
