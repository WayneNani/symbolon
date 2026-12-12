package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

func TestRS256Key(t *testing.T) { // spec/22 BR-42
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	der8, _ := x509.MarshalPKCS8PrivateKey(rk)
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der8})
	for name, b := range map[string][]byte{"pkcs1": p1, "pkcs8": p8} {
		k, err := ParseRS256Key(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		in := []byte("e30.e30")
		if err := k.Public().VerifyJWS(JWSAlgRS256, in, k.SignJWS(in)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if k.String() != Redacted || k.GoString() != Redacted || fmt.Sprintf("%x", *k) != Redacted {
			t.Fatal("key prints")
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	derEC, _ := x509.MarshalPKCS8PrivateKey(ec)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	reasons := map[string]string{"no pem": "no PEM block", "empty": "no PEM block", "trailing": "data after the PEM block",
		"other type": "PEM type", "bad pkcs1": "PKCS #1", "bad pkcs8": "PKCS #8", "ec in pkcs8": "not RSA",
		"1024 bits": "size"}
	for name, b := range map[string][]byte{
		"empty":       {},
		"no pem":      []byte("x"),
		"trailing":    append(append([]byte{}, p1...), 'x'),
		"other type":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}),
		"bad pkcs1":   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}}),
		"bad pkcs8":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
		"ec in pkcs8": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: derEC}),
		"1024 bits":   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)}),
	} {
		if _, err := ParseRS256Key(b); !errors.Is(err, ErrRS256Key) || !strings.HasSuffix(err.Error(), ": "+reasons[name]) {
			t.Errorf("%s: %v", name, err)
		}
	}
	broken := *rk
	broken.D = big.NewInt(3)
	if _, err := NewRS256Key(&broken); !errors.Is(err, ErrRS256Key) || !strings.HasSuffix(err.Error(), ": invalid") {
		t.Errorf("invalid key: %v", err)
	}
	// The bounds are checked first: a modulus of 8193 bits is refused (an invalid key of 8192 bits by Validate).
	for bits, reason := range map[int]string{8192: ": invalid", 8193: ": size"} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		if _, err := NewRS256Key(&rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 65537}, D: big.NewInt(3)}); !errors.Is(err,
			ErrRS256Key) || !strings.HasSuffix(err.Error(), reason) {
			t.Errorf("%d bits: %v", bits, err)
		}
	}
	// A valid key above the lower bound is accepted.
	k3, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRS256Key(k3); err != nil {
		t.Errorf("3072 bits: %v", err)
	}
}
