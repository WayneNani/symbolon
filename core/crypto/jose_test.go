package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
	"sync"
	"testing"
)

var (
	joseOnce sync.Once
	joseRSA  *rsa.PrivateKey
	joseEC   *ecdsa.PrivateKey
)

// joseKeys returns a cached RSA 2048 and P-256 key.
func joseKeys(t testing.TB) (*rsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	joseOnce.Do(func() {
		joseRSA = must(rsa.GenerateKey(rand.Reader, 2048))
		joseEC = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	})
	return joseRSA, joseEC
}

// oddModulus returns an odd number with exactly bits bits.
func oddModulus(bits int) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	return n.SetBit(n, 0, 1).Bytes()
}

func es256Sig(t testing.TB, k *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	h := sha256.Sum256(msg)
	r, s := must2(ecdsa.Sign(rand.Reader, k, h[:]))
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

func TestParseJWKRSA(t *testing.T) {
	rk, _ := joseKeys(t)
	n := rk.N.Bytes()
	e := []byte{1, 0, 1}
	k, err := ParseJWKRSA(n, e)
	if err != nil {
		t.Fatal(err)
	}
	if k.Alg() != JWSAlgRS256 {
		t.Fatal(k.Alg())
	}
	for _, c := range []struct {
		name string
		n, e []byte
		ok   bool
	}{
		{"exponent 3", n, []byte{3}, false},
		{"exponent with leading zero", n, []byte{0, 1, 0, 1}, false},
		{"exponent 65539", n, []byte{1, 0, 3}, false},
		{"no exponent", n, nil, false},
		{"empty modulus", nil, e, false},
		{"leading zero", append([]byte{0}, n...), e, false},
		{"even modulus", oddModulus(2048)[:255], e, false},
		{"even modulus, last bit", append(oddModulus(2048)[:255], 2), e, false},
		{"2047 bits", oddModulus(2047), e, false},
		{"2048 bits", oddModulus(2048), e, true},
		{"8192 bits", oddModulus(8192), e, true},
		{"8193 bits", oddModulus(8193), e, false},
	} {
		_, err := ParseJWKRSA(c.n, c.e)
		if c.ok {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, ErrJWK) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestParseJWKP256(t *testing.T) {
	_, ek := joseKeys(t)
	x, y := ek.X.FillBytes(make([]byte, 32)), ek.Y.FillBytes(make([]byte, 32))
	k, err := ParseJWKP256(x, y)
	if err != nil {
		t.Fatal(err)
	}
	if k.Alg() != JWSAlgES256 {
		t.Fatal(k.Alg())
	}
	offCurve := flip(y, -1)
	for _, c := range []struct {
		name string
		x, y []byte
	}{
		{"short x", x[1:], y},
		{"long x", append([]byte{0}, x...), y},
		{"short y", x, y[1:]},
		{"long y", x, append([]byte{0}, y...)},
		{"off the curve", x, offCurve},
		{"zero point", make([]byte, 32), make([]byte, 32)},
		// The same 64 bytes split differently: only the coordinate lengths tell them apart.
		{"x short, y long", x[:31], append(x[31:32:32], y...)},
		{"x long, y short", append(x[:32:32], y[0]), y[1:]},
	} {
		if _, err := ParseJWKP256(c.x, c.y); !errors.Is(err, ErrJWK) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestVerifyJWS(t *testing.T) {
	rk, ek := joseKeys(t)
	rpub := must(ParseJWKRSA(rk.N.Bytes(), []byte{1, 0, 1}))
	epub := must(ParseJWKP256(ek.X.FillBytes(make([]byte, 32)), ek.Y.FillBytes(make([]byte, 32))))
	msg := []byte("eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ4In0")
	h := sha256.Sum256(msg)
	rsig := must(rsa.SignPKCS1v15(rand.Reader, rk, stdcrypto.SHA256, h[:]))
	esig := es256Sig(t, ek, msg)
	if err := rpub.VerifyJWS(JWSAlgRS256, msg, rsig); err != nil {
		t.Fatal(err)
	}
	if err := epub.VerifyJWS(JWSAlgES256, msg, esig); err != nil {
		t.Fatal(err)
	}
	// The malleated ES256 signature (r, n − s) verifies too: replay keys must not depend on the signature (BR-22).
	s := new(big.Int).SetBytes(esig[32:])
	mal := slices.Concat(esig[:32], new(big.Int).Sub(elliptic.P256().Params().N, s).FillBytes(make([]byte, 32)))
	if err := epub.VerifyJWS(JWSAlgES256, msg, mal); err != nil {
		t.Fatal(err)
	}
	pss := must(rsa.SignPSS(rand.Reader, rk, stdcrypto.SHA256, h[:], nil))
	for _, c := range []struct {
		name string
		k    *JWKKey
		alg  string
		msg  []byte
		sig  []byte
	}{
		{"RSA key with ES256", rpub, JWSAlgES256, msg, rsig},
		{"EC key with RS256", epub, JWSAlgRS256, msg, esig},
		{"none", rpub, "none", msg, nil},
		{"HS256", rpub, "HS256", msg, rsig},
		{"RS256 other message", rpub, JWSAlgRS256, append(msg, 'x'), rsig},
		{"RS256 flipped", rpub, JWSAlgRS256, msg, flip(rsig, 7)},
		{"RS256 empty", rpub, JWSAlgRS256, msg, nil},
		{"RS256 PSS signature", rpub, JWSAlgRS256, msg, pss},
		{"ES256 other message", epub, JWSAlgES256, append(msg, 'x'), esig},
		{"ES256 flipped", epub, JWSAlgES256, msg, flip(esig, 40)},
		{"ES256 short", epub, JWSAlgES256, msg, esig[:63]},
		{"ES256 long", epub, JWSAlgES256, msg, append(esig, 0)},
		{"ES256 zero", epub, JWSAlgES256, msg, make([]byte, 64)},
		// A zero byte before s keeps the integer value: only the length check rejects it.
		{"ES256 padded s", epub, JWSAlgES256, msg, slices.Concat(esig[:32], []byte{0}, esig[32:])},
	} {
		if err := c.k.VerifyJWS(c.alg, c.msg, c.sig); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func FuzzVerifyJWS(f *testing.F) {
	rk, ek := joseKeys(f)
	rpub := must(ParseJWKRSA(rk.N.Bytes(), []byte{1, 0, 1}))
	epub := must(ParseJWKP256(ek.X.FillBytes(make([]byte, 32)), ek.Y.FillBytes(make([]byte, 32))))
	f.Add([]byte("a.b"), make([]byte, 64), true)
	f.Add([]byte("a.b"), make([]byte, 256), false)
	f.Fuzz(func(t *testing.T, msg, sig []byte, ec bool) {
		k, alg := rpub, JWSAlgRS256
		if ec {
			k, alg = epub, JWSAlgES256
		}
		if k.VerifyJWS(alg, msg, sig) == nil {
			t.Fatal("a random signature verified")
		}
	})
}

func FuzzParseJWK(f *testing.F) {
	f.Add([]byte{1, 0, 1}, oddModulus(2048), make([]byte, 32), make([]byte, 32))
	f.Fuzz(func(t *testing.T, e, n, x, y []byte) {
		if k, err := ParseJWKRSA(n, e); err == nil && k.rsa.N.BitLen() < MinJWKRSABits {
			t.Fatal("small modulus accepted")
		}
		_, _ = ParseJWKP256(x, y)
	})
}
