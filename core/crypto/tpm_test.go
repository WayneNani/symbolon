package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestTPMAuthValue(t *testing.T) {
	a := TPMAuthValue("0123456789abcdef0123456789abcdef", []byte("123456"))
	k, err := HKDF([]byte("123456"), []byte("0123456789abcdef0123456789abcdef"), Label("tpm-pin"), 16)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != hex.EncodeToString(k) || string(a) != "2ace1dcbad80fdb23ba47d77fa726ed0" ||
		bytes.IndexByte(a, 0) >= 0 {
		t.Fatalf("authValue %s", a)
	}
	if bytes.Equal(a, TPMAuthValue("0123456789abcdef0123456789abcdee", []byte("123456"))) {
		t.Fatal("store id ignored")
	}
}

// TestDeriveTPMPIN (07 KS-19): the derivation is Argon2id with fixed parameters and HKDF of its output.
func TestDeriveTPMPIN(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	pin := []byte("123456")
	p, err := DeriveTPMPIN(id, pin)
	if err != nil {
		t.Fatal(err)
	}
	k := Secret(argon2.IDKey(pin, append([]byte("symbolon/v1/tpm-pin-stretch"), id...), 3, 256<<10, 4, 32))
	auth, err := HKDF(k, []byte(id), Label("tpm-pin-auth"), 16)
	if err != nil {
		t.Fatal(err)
	}
	mask, err := HKDF(k, []byte(id), Label("tpm-pin-mask"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Auth) != hex.EncodeToString(auth) || !bytes.Equal(p.mask, mask) || bytes.Equal(p.Auth, TPMAuthValue(id, pin)) {
		t.Fatalf("auth %s", p.Auth)
	}
	secret := bytes.Repeat([]byte{0x5a}, 32)
	masked, err := p.Mask(secret)
	if err != nil || bytes.Equal(masked, secret) {
		t.Fatalf("masked %x %v", masked, err)
	}
	if back, err := p.Mask(masked); err != nil || !bytes.Equal(back, secret) {
		t.Fatalf("unmasked %x %v", back, err)
	}
	for _, n := range []int{31, 33} {
		if _, err := p.Mask(make([]byte, n)); err != ErrLength {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
	p.Wipe()
	if !bytes.Equal(p.Auth, make([]byte, 32)) || !bytes.Equal(p.mask, make([]byte, 32)) {
		t.Fatal("not wiped")
	}
	if _, err := DeriveTPMPIN(id, make([]byte, MaxArgon2Input+1)); err != ErrKDFLimit {
		t.Fatal(err)
	}
}
