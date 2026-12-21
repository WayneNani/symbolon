package crypto

import (
	"bytes"
	"errors"
	"testing"
)

// Guard tests: every size limit and early rejection must be observable, so that removing or weakening the check
// fails a test (mutation testing, mutonce category "bypassable checks"). Where the decoder behind a limit would
// reject the input with the same error, the test observes that nothing is decoded: a rejected oversized input
// causes no allocation, an input of exactly the limit reaches the decoder.

// allocs returns the average number of heap allocations of f.
func allocs(f func()) float64 { return testing.AllocsPerRun(20, f) }

// TestParseLimitsBeforeDecoding pins MaxBundleSize and MaxSignatureSize: oversized input is rejected with the
// typed error before the CBOR decoder runs, input of exactly the limit is decoded (and fails decoding).
func TestParseLimitsBeforeDecoding(t *testing.T) {
	parsers := []struct {
		name  string
		limit int
		parse func([]byte) error
		want  error
	}{
		{"ParseBundle", MaxBundleSize, func(b []byte) error { _, err := ParseBundle(b); return err }, ErrPublicKey},
		{"ParseSignature", MaxSignatureSize, func(b []byte) error { _, err := ParseSignature(b); return err }, ErrSignature},
	}
	for _, p := range parsers {
		t.Run(p.name, func(t *testing.T) {
			over := make([]byte, p.limit+1)
			wantErr(t, p.parse(over), p.want)
			if n := allocs(func() { _ = p.parse(over) }); n != 0 {
				t.Fatalf("oversized input: %v allocations, want 0 (decoded despite the limit)", n)
			}
			huge := make([]byte, 1<<20)
			wantErr(t, p.parse(huge), p.want)
			if n := allocs(func() { _ = p.parse(huge) }); n != 0 {
				t.Fatalf("1 MiB input: %v allocations, want 0", n)
			}
			exact := make([]byte, p.limit)
			wantErr(t, p.parse(exact), p.want)
			if n := allocs(func() { _ = p.parse(exact) }); n == 0 {
				t.Fatal("input of exactly the limit was not decoded")
			}
		})
	}
}

// TestParseSignatureDecodeErrorWins checks that a container whose fields decode but which fails strict decoding
// (unknown field, non-canonical key order) is rejected, even though the decoded parts have valid sizes.
func TestParseSignatureDecodeErrorWins(t *testing.T) {
	a, _, _, _ := fixtures(t)
	sig, err := a.Sign("test", []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSignature(sig.Bytes()); err != nil {
		t.Fatal("valid container", err)
	}
	extra := mustCBOR(t, map[string]any{"g": 1, "ed": sig.ed, "ml": sig.ml, "x": 0})
	_, err = ParseSignature(extra)
	wantErr(t, err, ErrSignature)
	// Non-canonical: "ml" before "ed" (canonical order is by encoded key, both have length 2, so "ed" < "ml").
	canon := sig.Bytes()
	swapped := append([]byte{canon[0]}, nonCanonicalSigMap(t, sig)...)
	if bytes.Equal(swapped, canon) {
		t.Fatal("test bug: swapped encoding equals canonical one")
	}
	_, err = ParseSignature(swapped)
	wantErr(t, err, ErrSignature)
}

// nonCanonicalSigMap returns the two map entries of a signature container in reverse key order.
func nonCanonicalSigMap(t *testing.T, sig *Signature) []byte {
	t.Helper()
	g := mustCBOR(t, map[string]any{"g": sig.s.g})[1:]
	ed := mustCBOR(t, map[string]any{"ed": sig.ed})[1:]
	ml := mustCBOR(t, map[string]any{"ml": sig.ml})[1:]
	return append(append(g, ml...), ed...)
}

// TestCAEADOpenRejectsAuthenticOversized builds an authentic CAEAD ciphertext of MaxCAEADPlaintext+1 plaintext
// bytes (which CAEADSeal refuses to produce) and checks that Open rejects it with ErrAuth instead of decrypting.
func TestCAEADOpenRejectsAuthenticOversized(t *testing.T) {
	key := bytes.Repeat([]byte{3}, KeySize)
	nonce := bytes.Repeat([]byte{4}, NonceSize)
	pt := make([]byte, MaxCAEADPlaintext+1)
	adHash := Hash(nil)
	commit, ke := caeadDerive(gen1, key, nonce, "item", adHash[:])
	out := make([]byte, 0, Overhead+len(pt))
	out = append(out, Generation)
	out = append(out, nonce...)
	out = append(out, commit...)
	sealed := xSeal(ke, nonce, adHash[:], pt, out)
	// Sanity: the same construction one byte shorter opens.
	short := xSeal(ke, nonce, adHash[:], pt[:MaxCAEADPlaintext], append(append([]byte{Generation}, nonce...),
		commit...))
	if got, err := CAEADOpen(key, "item", nil, short); err != nil || len(got) != MaxCAEADPlaintext {
		t.Fatal("authentic ciphertext of MaxCAEADPlaintext", err)
	}
	_, err := CAEADOpen(key, "item", nil, sealed)
	wantErr(t, err, ErrAuth)
}

// TestTOTPExactLimits pins TOTPMaxPeriod and TOTPMaxSecret: both maxima are accepted, one more is rejected.
func TestTOTPExactLimits(t *testing.T) {
	secret := bytes.Repeat([]byte{1}, TOTPMaxSecret)
	if _, err := TOTP(secret, "SHA1", 6, TOTPMaxPeriod, 1000); err != nil {
		t.Fatal("maximum period and secret", err)
	}
	if _, err := TOTP(secret, "SHA1", 6, TOTPMaxPeriod+1, 1000); !errors.Is(err, ErrLength) {
		t.Fatal("period above maximum", err)
	}
	if _, err := TOTP(append(secret, 1), "SHA1", 6, 30, 1000); !errors.Is(err, ErrLength) {
		t.Fatal("secret above maximum", err)
	}
}

// TestSCSealNilPayloadIsByteString checks that a nil payload is sealed as an empty CBOR byte string, not as null
// (sc.go copies the payload for that reason).
func TestSCSealNilPayloadIsByteString(t *testing.T) {
	s, r, _, _ := fixtures(t)
	ctx := mustCBOR(t, map[string]string{"op": "test"})
	env, err := SCSeal(s, r.Bundle(), ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var e envelopeWire
	if err := unmarshalForTest(env, &e); err != nil {
		t.Fatal(err)
	}
	sk, rk := s.Kid(), r.Kid()
	raw, err := hpkeOpen(gen1, r.kem, e.Enc, scHPKEInfo(gen1, ctx, sk[:], rk[:]), scHPKEAAD(ctx), e.Ct)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := unmarshalForTest(raw, &m); err != nil {
		t.Fatal(err)
	}
	if p, ok := m["payload"].([]byte); !ok || len(p) != 0 {
		t.Fatalf("payload encoded as %T %v, want empty byte string", m["payload"], m["payload"])
	}
}
