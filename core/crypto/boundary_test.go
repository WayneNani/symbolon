package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestExactLimits pins the exact size limits: an input of exactly the maximum size passes the size check
// (mutation testing: `>` vs `>=`). Equivalent boundary mutants are listed in docs/mutation-equivalents.md.
func TestExactLimits(t *testing.T) {
	// HKDF: one byte is a valid output length.
	out, err := HKDF(bytes.Repeat([]byte{1}, 32), nil, Label("pairing"), 1)
	if err != nil || len(out) != 1 {
		t.Fatal("HKDF length 1", err)
	}
	s, r := GenerateAuthorityKeys(), GenerateAuthorityKeys()
	// SCOpen: an envelope of exactly MaxEnvelopeSize is not too large; zero bytes fail strict decoding instead.
	if _, err := SCOpen(r, s.Bundle(), []byte{0xa0}, make([]byte, MaxEnvelopeSize)); !errors.Is(err, ErrMalformed) {
		t.Fatal("envelope of MaxEnvelopeSize", err)
	}
	if _, err := SCOpen(r, s.Bundle(), []byte{0xa0}, make([]byte, MaxEnvelopeSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal("envelope above MaxEnvelopeSize", err)
	}
	// SC: a context of exactly MaxSCContext bytes round-trips.
	ctx := bytes.Repeat([]byte{'c'}, MaxSCContext)
	env, err := SCSeal(s, r.Bundle(), ctx, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := SCOpen(r, s.Bundle(), ctx, env)
	if err != nil || string(pt) != "payload" {
		t.Fatal("context of MaxSCContext", err)
	}
	// ParseCode: exactly maxCodeInput characters (separators count).
	c := GenerateCode()
	txt, err := FormatCode(c)
	if err != nil {
		t.Fatal(err)
	}
	padded := txt + strings.Repeat(" ", maxCodeInput-len(txt))
	got, err := ParseCode(padded)
	if err != nil || !bytes.Equal(got, c) {
		t.Fatal("code of maxCodeInput characters", err)
	}
	if _, err := ParseCode(padded + " "); !errors.Is(err, ErrCodeFormat) {
		t.Fatal("code above maxCodeInput", err)
	}
	// CAEAD: a plaintext of exactly MaxCAEADPlaintext seals and opens.
	key := bytes.Repeat([]byte{2}, KeySize)
	sealed, err := CAEADSeal(key, "item", nil, make([]byte, MaxCAEADPlaintext))
	if err != nil {
		t.Fatal("seal MaxCAEADPlaintext", err)
	}
	if len(sealed) != MaxCAEADPlaintext+Overhead {
		t.Fatal("sealed size")
	}
	opened, err := CAEADOpen(key, "item", nil, sealed)
	if err != nil || len(opened) != MaxCAEADPlaintext {
		t.Fatal("open MaxCAEADPlaintext", err)
	}
}
