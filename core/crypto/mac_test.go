package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestMAC(t *testing.T) {
	key := bytes.Repeat([]byte{9}, KeySize)
	msg := mustCBOR(t, map[string]uint64{"seq": 4})
	tag, err := MAC(key, "pairing-upload", msg)
	if err != nil {
		t.Fatal(err)
	}
	// Layout: HMAC-SHA-256(key, LABEL("mac") ‖ len16(label) ‖ label ‖ H(msg)).
	h := Hash(msg)
	ref := hmac.New(sha256.New, key)
	ref.Write(append([]byte("symbolon/v1/mac\x00\x0epairing-upload"), h[:]...))
	if !bytes.Equal(tag, ref.Sum(nil)) {
		t.Fatal("MAC layout")
	}
	tests := []struct {
		name  string
		key   []byte
		label string
		msg   []byte
		tag   []byte
		err   error
	}{
		{"valid", key, "pairing-upload", msg, tag, nil},
		{"wrong key", bytes.Repeat([]byte{8}, KeySize), "pairing-upload", msg, tag, ErrAuth},
		{"label confusion", key, "pairing-confirm", msg, tag, ErrAuth},
		{"modified message", key, "pairing-upload", append(bytes.Clone(msg), 0), tag, ErrAuth},
		{"modified tag", key, "pairing-upload", msg, flip(tag, 0), ErrAuth},
		{"truncated tag", key, "pairing-upload", msg, tag[:MACSize-1], ErrAuth},
		{"short key", key[:16], "pairing-upload", msg, tag, ErrKeySize},
		{"empty label", key, "", msg, tag, ErrLabel},
		{"long label", key, strings.Repeat("x", MaxLabel+1), msg, tag, ErrLabel},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantErr(t, VerifyMAC(tc.key, tc.label, tc.msg, tc.tag), tc.err)
		})
	}
	if _, err := MAC(key, "", msg); !errors.Is(err, ErrLabel) {
		t.Fatalf("MAC empty label: %v", err)
	}
}

func TestFingerprint(t *testing.T) {
	var zero, ones, x Kid
	for i := range ones {
		ones[i] = 0xff
	}
	x[0] = 0x08 // bits 0..4 = 00001 -> '1', rest zero
	tests := []struct {
		kid  Kid
		want string
	}{
		{zero, "0000-0000-0000-0000-0000-0000-0000"},
		{ones, "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ"},
		{x, "1000-0000-0000-0000-0000-0000-0000"},
	}
	for _, tc := range tests {
		if got := Fingerprint(tc.kid); got != tc.want {
			t.Fatalf("Fingerprint = %s, want %s", got, tc.want)
		}
	}
	// Only the first 140 bits matter.
	y := x
	y[18] = 0xff
	y[17] = 0x0f
	if Fingerprint(y) != Fingerprint(x) {
		t.Fatal("bits beyond 140 changed the fingerprint")
	}
	y[17] = 0x10
	if Fingerprint(y) == Fingerprint(x) {
		t.Fatal("bit 139 ignored")
	}
}

func TestCheckPin(t *testing.T) {
	var a, b Kid
	b[5] = 1
	wantErr(t, CheckPin(a, a), nil)
	wantErr(t, CheckPin(a, b), ErrKeyChanged)
}
