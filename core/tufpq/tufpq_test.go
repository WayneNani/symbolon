package tufpq

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tuf"
)

// Test vector of spec/16 §10.2 (PQ-1).
var (
	vectorPRF      = seq(32, 1) // 01 02 … 20
	vectorNonce    = seq(32, 0) // 00 01 … 1f
	vectorPassword = "abcdefghijklmnopqrstuvwxyz234567"
)

// The expected salts and public keys of epoch 1 (also in spec/16 §10.2).
var vectorOut = map[string][2]string{
	tuf.RoleRoot: {"888f901ef65292e5d3dab0a63267918b4a049063c0a27deb81095519505d6613",
		"88b8dd73e2a5ffa8ba548c379848fded3d72c1b19d2ee0d0691ae1676668f763"},
	tuf.RoleTargets: {"a0f5973a0ad9b26bac3db17ca5d78937da89441c5df1c02fc8232e324d025781",
		"a4a3e1ffb62f96fcc9a199f93f49484dec7ad40eb4b1acc099939bb10b1abace"},
	tuf.RoleRelease: {"65d4cfbb9def16d38faa00f6cd353862ea82f055c4b1a21d4b95dd4dfd58a761",
		"6e135ed3a467c623313da61d3f2c0d8acb31e472478804c25a05f9ce59f5bed7"},
}

func seq(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// refSalt and refSeed compute PQ-1 independently of the package (HKDF from HMAC, RFC 5869).
func refSalt(role string, e uint32, nonce, p []byte, withP bool) []byte {
	b := []byte("symbolon/v1/tuf-pq-salt")
	b = binary.BigEndian.AppendUint16(b, uint16(len(role)))
	b = append(b, role...)
	b = binary.BigEndian.AppendUint32(b, e)
	b = append(b, nonce...)
	if withP {
		b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
		b = append(b, p...)
	}
	h := sha256.Sum256(b)
	return h[:]
}

func refSeed(prf []byte, role string, e uint32) []byte {
	mac := func(k, m []byte) []byte { h := hmac.New(sha256.New, k); h.Write(m); return h.Sum(nil) }
	prk := mac(make([]byte, 32), prf)
	info := []byte("symbolon/v1/tuf-pq-key")
	info = binary.BigEndian.AppendUint16(info, uint16(len(role)))
	info = append(info, role...)
	info = binary.BigEndian.AppendUint32(info, e)
	t1 := mac(prk, append(bytes.Clone(info), 1))
	t2 := mac(prk, append(append(bytes.Clone(t1), info...), 2))
	return append(t1, t2...)[:48]
}

func TestVector(t *testing.T) {
	p, err := ParsePassword([]byte(vectorPassword))
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range Roles {
		var pw Password
		if role == tuf.RoleRoot {
			pw = p
		}
		got, err := Salt(role, 1, vectorNonce, pw)
		if err != nil {
			t.Fatal(err)
		}
		if want := refSalt(role, 1, vectorNonce, pw, role == tuf.RoleRoot); !bytes.Equal(got, want) {
			t.Fatalf("%s: salt %x, want %x", role, got, want)
		}
		pub, priv, err := DeriveKey(crypto.Secret(bytes.Clone(vectorPRF)), role, 1)
		if err != nil {
			t.Fatal(err)
		}
		wantPub, wantPriv, err := crypto.SLHKeyFromSeed(refSeed(vectorPRF, role, 1))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pub, wantPub) || !bytes.Equal(priv, wantPriv) {
			t.Fatalf("%s: key differs", role)
		}
		if hex.EncodeToString(got) != vectorOut[role][0] || hex.EncodeToString(pub) != vectorOut[role][1] {
			t.Fatalf("%s: salt %x pub %x", role, got, pub)
		}
	}
}

func TestSaltRules(t *testing.T) {
	p := Password(vectorPassword)
	for name, tc := range map[string]struct {
		role  string
		nonce []byte
		p     Password
		want  error
	}{
		"unknown role":         {"snapshot", vectorNonce, nil, ErrRole},
		"short nonce":          {tuf.RoleTargets, vectorNonce[1:], nil, ErrNonce},
		"long nonce":           {tuf.RoleTargets, append(bytes.Clone(vectorNonce), 0), nil, ErrNonce},
		"root without P":       {tuf.RoleRoot, vectorNonce, nil, ErrPasswordLength},
		"root with a short P":  {tuf.RoleRoot, vectorNonce, p[1:], ErrPasswordLength},
		"targets with P":       {tuf.RoleTargets, vectorNonce, p, ErrPassword},
		"release with empty P": {tuf.RoleRelease, vectorNonce, Password{}, ErrPassword},
	} {
		if _, err := Salt(tc.role, 1, tc.nonce, tc.p); err != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The salts are separated: salt_root with an empty P differs from salt_r with r = root (len16 of P), and the
	// epoch, the nonce and the password each change the salt.
	if bytes.Equal(salt(tuf.RoleRoot, 1, vectorNonce, nil, true), salt(tuf.RoleRoot, 1, vectorNonce, nil, false)) {
		t.Fatal("empty password not separated")
	}
	base := must(Salt(tuf.RoleRoot, 1, vectorNonce, p))
	other := Password(strings.Repeat("a", PasswordLength))
	for name, s := range map[string][]byte{
		"epoch":    must(Salt(tuf.RoleRoot, 2, vectorNonce, p)),
		"nonce":    must(Salt(tuf.RoleRoot, 1, seq(32, 1), p)),
		"password": must(Salt(tuf.RoleRoot, 1, vectorNonce, other)),
	} {
		if bytes.Equal(s, base) {
			t.Errorf("%s ignored", name)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestDeriveKeyRules(t *testing.T) {
	if _, _, err := DeriveKey(crypto.Secret(vectorPRF[1:]), tuf.RoleRoot, 1); err != ErrPRF {
		t.Fatal(err)
	}
	if _, _, err := DeriveKey(crypto.Secret(append(bytes.Clone(vectorPRF), 0)), tuf.RoleRoot, 1); err != ErrPRF {
		t.Fatal(err)
	}
	if _, _, err := DeriveKey(crypto.Secret(vectorPRF), "online", 1); err != ErrRole {
		t.Fatal(err)
	}
	a, _, _ := DeriveKey(crypto.Secret(vectorPRF), tuf.RoleRoot, 1)
	b, _, _ := DeriveKey(crypto.Secret(vectorPRF), tuf.RoleRoot, 2)
	if bytes.Equal(a, b) {
		t.Fatal("epoch ignored")
	}
}

func TestPassword(t *testing.T) {
	p := GeneratePassword()
	if len(p) != PasswordLength {
		t.Fatalf("length %d", len(p))
	}
	q, err := ParsePassword([]byte(strings.ToUpper(p.Groups())))
	if err != nil || string(q) != string(p) {
		t.Fatal(q, err)
	}
	if string(GeneratePassword()) == string(p) {
		t.Fatal("not random")
	}
	if got := Password(vectorPassword).Groups(); got != "abcd efgh ijkl mnop qrst uvwx yz23 4567" {
		t.Fatal(got)
	}
	if got := Password("abcdef").Groups(); got != "abcd ef" {
		t.Fatal(got)
	}
	if got := Password("abcd").Groups(); got != "abcd" {
		t.Fatal(got)
	}
	if q, err := ParsePassword([]byte("Abcd-efgh ijkl-MNOP qrst uvwx yz23 4567")); err != nil || string(q) != vectorPassword {
		t.Fatal(q, err)
	}
	for in, want := range map[string]error{
		vectorPassword[1:]:        ErrPasswordLength,
		vectorPassword + "a":      ErrPasswordLength,
		"":                        ErrPasswordLength,
		vectorPassword[1:] + "1":  ErrPasswordChar, // 0, 1, 8, 9 are not in the alphabet
		vectorPassword[1:] + "8":  ErrPasswordChar,
		vectorPassword[1:] + "_":  ErrPasswordChar,
		vectorPassword[1:] + "\t": ErrPasswordChar,
		vectorPassword[1:] + "ä":  ErrPasswordChar,
		vectorPassword[1:] + "@":  ErrPasswordChar, // the byte before A
		vectorPassword[1:] + "[":  ErrPasswordChar, // the byte after Z
		vectorPassword[1:] + "`":  ErrPasswordChar, // the byte before a
		vectorPassword[1:] + "{":  ErrPasswordChar, // the byte after z
	} {
		if _, err := ParsePassword([]byte(in)); err != want {
			t.Errorf("%q: %v", in, err)
		}
	}
	p.Wipe()
	if string(p) != strings.Repeat("\x00", PasswordLength) {
		t.Fatal("not wiped")
	}
}
