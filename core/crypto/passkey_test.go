package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"
)

// pkcs8 is the PKCS#8 form of a private key.
func pkcs8(t *testing.T, k any) []byte {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRule_PA_2_KeyKinds: a passkey is used only with a P-256 or Ed25519 key of at most MaxPasskeyKey bytes.
func TestRule_PA_2_KeyKinds(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	for _, k := range []any{p256, ed} {
		if err := CheckPasskeyKey(pkcs8(t, k)); err != nil {
			t.Fatalf("%T: %v", k, err)
		}
	}
	over := pkcs8(t, rk)
	for _, b := range [][]byte{nil, []byte("junk"), pkcs8(t, p384), pkcs8(t, p521), pkcs8(t, x), over} {
		wantErr(t, CheckPasskeyKey(b), ErrPasskeyKey)
		sig, err := SignPasskey(b, []byte("m"))
		wantErr(t, err, ErrPasskeyKey)
		if sig != nil {
			t.Fatal("signature with a refused key")
		}
	}
	// The size bound comes before the parser: an oversized key (here a valid RSA PKCS#8 key) is refused without an
	// allocation, a sequence of exactly the limit reaches the parser.
	if len(over) <= MaxPasskeyKey {
		t.Fatal("test bug: the RSA key is not above the limit")
	}
	if n := testing.AllocsPerRun(10, func() { _ = CheckPasskeyKey(over) }); n != 0 {
		t.Fatalf("oversized key: %v allocations, want 0 (parsed despite the limit)", n)
	}
	exact := append([]byte{0x30, 0x82, 0x01, 0xfc}, make([]byte, MaxPasskeyKey-4)...)
	wantErr(t, CheckPasskeyKey(exact), ErrPasskeyKey)
	if n := testing.AllocsPerRun(10, func() { _ = CheckPasskeyKey(exact) }); n == 0 {
		t.Fatal("a key of exactly the limit must reach the parser")
	}
}

// TestRule_PA_2_NewKey: a new passkey is a fresh P-256 key, and its signatures verify with the returned public key.
func TestRule_PA_2_NewKey(t *testing.T) {
	key, public := GeneratePasskey()
	if other, _ := GeneratePasskey(); bytes.Equal(other, key) {
		t.Fatal("the same key twice")
	}
	if err := CheckPasskeyKey(key); err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("public key %T", parsed)
	}
	if point, err := pub.Bytes(); err != nil || !bytes.Equal(point, public[PasskeyPublicSize-65:]) {
		t.Fatal("the public key does not end with the point")
	}
	msg := []byte("authenticator data and client data hash")
	sum := sha256.Sum256(msg)
	for range 64 { // the DER length varies with the integers
		sig, err := SignPasskey(key, msg)
		if err != nil || !ecdsa.VerifyASN1(pub, sum[:], sig) {
			t.Fatalf("signature of %d bytes: %v", len(sig), err)
		}
	}
}

func TestSignPasskeyEd25519(t *testing.T) {
	pub, ed, _ := ed25519.GenerateKey(rand.Reader)
	sig, err := SignPasskey(pkcs8(t, ed), []byte("m"))
	if err != nil || !ed25519.Verify(pub, []byte("m"), sig) {
		t.Fatalf("signature: %v", err)
	}
}
