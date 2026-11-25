package oidc

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"sync"
	"testing"
)

const (
	testIssuer = "https://idp.example.org/realms/team"
	testClient = "symbolon"
	testNow    = 1_800_000_000
)

var (
	keysOnce sync.Once
	testRSA  *rsa.PrivateKey
	testEC   *ecdsa.PrivateKey
)

func testKeys(t testing.TB) (*rsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		if testRSA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if testEC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
	})
	return testRSA, testEC
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// rsaJWKMap and ecJWKMap return JWK members of the test keys.
func rsaJWKMap(t testing.TB, kid string) map[string]any {
	k, _ := testKeys(t)
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(k.N.Bytes()),
		"e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWKMap(t testing.TB, kid string) map[string]any {
	_, k := testKeys(t)
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": kid, "x": b64(pub[1:33]), "y": b64(pub[33:])}
}

// testSet returns the key set with the RSA key "r1" and the EC key "e1".
func testSet(t testing.TB) *KeySet {
	t.Helper()
	s, err := ParseKeySet(mustJSON(map[string]any{"keys": []any{rsaJWKMap(t, "r1"), ecJWKMap(t, "e1")}}))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testNonce is the nonce of a fixed session key.
var testNonce = Nonce(make([]byte, 32))

func testExpect() Expect {
	return Expect{Issuer: testIssuer, ClientID: testClient, Group: "team", Nonce: testNonce, Now: testNow}
}

// claims returns valid claims for testExpect.
func claims() map[string]any {
	return map[string]any{"iss": testIssuer, "aud": testClient, "azp": testClient, "exp": testNow + 300,
		"iat": testNow - 10, "nonce": testNonce, "sub": "user-1", "groups": []string{"staff", "team"}}
}

// sign returns a compact JWS of payload with header h, signed with the key named by alg ("RS256", "ES256"; "HS256"
// keys HMAC with the RSA modulus, anything else gets a one-byte signature).
func sign(t testing.TB, h map[string]any, payload []byte) string {
	t.Helper()
	rk, ek := testKeys(t)
	input := b64(mustJSON(h)) + "." + b64(payload)
	d := sha256.Sum256([]byte(input))
	var sig []byte
	switch h["alg"] {
	case "RS256":
		s, err := rsa.SignPKCS1v15(rand.Reader, rk, stdcrypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = s
	case "ES256":
		r, s, err := ecdsa.Sign(rand.Reader, ek, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256":
		m := hmac.New(sha256.New, rk.N.Bytes())
		m.Write([]byte(input))
		sig = m.Sum(nil)
	default:
		sig = []byte{0} // a non-empty signature: the header check must refuse it
	}
	return input + "." + b64(sig)
}

// token returns an RS256 token over the claims c.
func token(t testing.TB, c map[string]any) string {
	t.Helper()
	return sign(t, map[string]any{"alg": "RS256", "kid": "r1", "typ": "JWT"}, mustJSON(c))
}

// with returns a copy of the valid claims with key set to v (nil deletes it).
func with(key string, v any) map[string]any {
	c := claims()
	if v == nil {
		delete(c, key)
	} else {
		c[key] = v
	}
	return c
}

// replaceSegment returns tok with segment i replaced.
func replaceSegment(tok string, i int, s string) string {
	p := strings.Split(tok, ".")
	p[i] = s
	return strings.Join(p, ".")
}
