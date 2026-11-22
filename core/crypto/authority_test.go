package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestDeriveAuthorityKeys(t *testing.T) {
	secret := bytes.Repeat([]byte{1}, 32)
	k1, err := DeriveAuthorityKeys(secret, []byte("id-1"))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DeriveAuthorityKeys(secret, []byte("id-1"))
	if err != nil {
		t.Fatal(err)
	}
	if k1.Kid() != k2.Kid() {
		t.Fatal("not deterministic")
	}
	k3, err := DeriveAuthorityKeys(secret, []byte("id-2"))
	if err != nil {
		t.Fatal(err)
	}
	if k1.Kid() == k3.Kid() {
		t.Fatal("authority id not bound")
	}
	okm, err := HKDF(secret, []byte("id-1"), Label("authority-seed"), AuthoritySeedSize)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1.Seed(), okm) {
		t.Fatal("seed is not the A9 okm")
	}
	min, err := DeriveAuthorityKeys(secret[:MinAuthoritySecret], nil)
	if err != nil {
		t.Fatal(err)
	}
	if min.Kid() == k1.Kid() {
		t.Fatal("collision")
	}
	if _, err := DeriveAuthorityKeys(secret[:MinAuthoritySecret-1], nil); !errors.Is(err, ErrKeySize) {
		t.Fatalf("short secret: %v", err)
	}
}

func TestAuthorityKeysFromSeed(t *testing.T) {
	k := GenerateAuthorityKeys()
	if k.Kid() == GenerateAuthorityKeys().Kid() {
		t.Fatal("random authorities collide")
	}
	seed := k.Seed()
	r, err := AuthorityKeysFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if r.Kid() != k.Kid() {
		t.Fatal("seed round trip changed keys")
	}
	if !r.Bundle().Equal(k.Bundle()) {
		t.Fatal("bundle differs")
	}
	seed[0] ^= 1 // Seed returns a copy; r owns its own copy too.
	if !bytes.Equal(r.Seed(), k.Seed()) {
		t.Fatal("seed aliasing")
	}
	for _, n := range []int{0, AuthoritySeedSize - 1, AuthoritySeedSize + 1} {
		if _, err := AuthorityKeysFromSeed(make([]byte, n)); !errors.Is(err, ErrKeySize) {
			t.Fatalf("seed size %d: %v", n, err)
		}
	}
}

func TestAuthorityKeysRedacted(t *testing.T) {
	k := GenerateAuthorityKeys()
	seedHex := fmt.Sprintf("%x", []byte(k.Seed()))
	for _, o := range []string{
		k.String(), k.GoString(), fmt.Sprintf("%v %+v %#v %s %x", k, k, k, k, k),
		fmt.Sprintf("%v %+v %#v", *k, *k, *k),
	} {
		if strings.Contains(o, seedHex[:16]) {
			t.Fatalf("seed leaked: %s", o)
		}
		if !strings.Contains(o, Redacted) {
			t.Fatalf("no marker: %s", o)
		}
	}
}
