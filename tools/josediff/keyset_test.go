package josediff

import (
	"crypto/elliptic"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// TestMain raises go-jose's RSA limit from 4096 to the 8192 bits of BR-20 before any key is parsed (deliberate
// deviation D2), so that the signatures of larger keys are compared too.
func TestMain(m *testing.M) {
	jose.MaxRSAModulusBits = 8192
	os.Exit(m.Run())
}

// deviation is a case that Symbolon accepts and the libraries reject: each one is deliberate, with its reason. The
// test fails if a case changes, so a new deviation cannot slip in unnoticed.
type deviation struct {
	id, name, why string
	set           string
	raw           string
	// libDefault runs the libraries with go-jose's default RSA limit (4096 bits).
	libDefault bool
	// libClock runs go-oidc at the verifiers' clock instead of Skew behind it.
	libClock bool
}

func deviations(t *testing.T) []deviation {
	t.Helper()
	k := allKeys()
	h := hdr("RS256", "rsa2048", nil)
	rs := func(payload string) string { return compact(k.rsa2048, "RS256", h, payload) }
	x5c := jwks(jwk(k.rsa2048, "rsa2048", map[string]any{"x5c": []string{"AAAA"}}))
	x5t := jwks(jwk(k.rsa2048, "rsa2048", map[string]any{"x5t": 1}))
	return []deviation{
		{id: "D1", name: "expired 30 s ago, go-oidc without skew", set: mainJWKS(), libClock: true,
			raw: rs(claims(map[string]any{"exp": now - 30, "iat": now - 100})),
			why: "IP-10 and BR-19 tolerate a clock skew of 60 s on exp, nbf and iat; go-oidc has none on exp " +
				"(5 min on nbf). The other tests run go-oidc 60 s behind and add go-jose's jwt validation with 60 s"},
		{id: "D2", name: "RS256 with an RSA key of 8192 bits", set: mainJWKS(), libDefault: true,
			raw: compact(k.rsa8192, "RS256", hdr("RS256", "rsa8192", nil), claims(nil)),
			why: "BR-20/IP-10 allow 2048–8192 bits; go-jose's MaxRSAModulusBits defaults to 4096 (a configurable " +
				"bound against slow key parsing, not a validity rule; verification with e = 65537 is cheap)"},
		{id: "D3", name: "at_hash as number", set: mainJWKS(), raw: rs(claims(map[string]any{"at_hash": 1})),
			why: "Symbolon reads no claim it does not check (IP-10); go-oidc decodes at_hash into a string"},
		{id: "D3", name: "jti as number", set: mainJWKS(), raw: rs(claims(map[string]any{"jti": 1})),
			why: "jti is not read (BR-22 keys replays on the signing input); go-jose's jwt.Claims decodes it into a string"},
		{id: "D3", name: "_claim_names without a source", set: mainJWKS(),
			raw: rs(claims(map[string]any{"_claim_names": map[string]string{"groups": "src1"}})),
			why: "distributed claims are not supported: a group must be in the token itself (IP-10); go-oidc checks their syntax"},
		{id: "D5", name: "nbf in the future, spelled NBF", set: mainJWKS(),
			raw: rs(strings.Replace(claims(nil), `"nonce"`, fmt.Sprintf(`"NBF":%d,"nonce"`, now+3600), 1)),
			why: "claim names are case-sensitive (RFC 7519 §4): NBF is another claim; encoding/json in go-oidc and " +
				"go-jose matches iss, sub, aud, exp, iat, nbf and nonce case-insensitively (also ſ for s and K for k). " +
				"The same makes the broker read no sub where go-oidc reads one from suB"},
		{id: "D4", name: "JWK with a malformed x5c", set: x5c, raw: rs(claims(nil)),
			why: "x5c, x5t and x5u of a JWK are not read: the set is authenticated by TLS or pinned (BR-20, BR-21); " +
				"go-jose parses them and rejects the whole set"},
		{id: "D4", name: "JWK with x5t as number", set: x5t, raw: rs(claims(nil)),
			why: "as above"},
	}
}

// TestDeviations checks every deliberate deviation: Symbolon (core/oidc and the broker) accepts, the libraries
// reject. The other tests model D1 (go-oidc's clock 60 s behind) and D2 (go-jose's RSA limit raised to 8192 bits);
// here the libraries run without them.
func TestDeviations(t *testing.T) {
	for _, d := range deviations(t) {
		if d.libDefault {
			jose.MaxRSAModulusBits = 4096
		}
		w := newWorld(d.set)
		if d.libClock {
			w = newWorldAt(d.set, now)
		}
		o, b, l := w.oidcVerdict(d.raw), w.brokerVerdict(d.raw), w.libVerdict(d.raw)
		jose.MaxRSAModulusBits = 8192
		if !o.ok || !b.ok || l.ok {
			t.Errorf("%s %s: core/oidc %v, broker %v, libraries %v; want accepted, accepted, rejected", d.id, d.name, o, b, l)
		}
	}
}

// keyCase is a JWK set variant with a token signed by the key under kid "v".
type keyCase struct {
	name              string
	set               string
	raw               string
	oidc, broker, lib bool
	why               string
}

// keySets is the catalogue of JWK set variants (BR-20, IP-10).
func keySets(t *testing.T) []keyCase {
	t.Helper()
	k := allKeys()
	tokRSA := compact(k.rsa2048, "RS256", hdr("RS256", "v", nil), claims(nil))
	tokEC := compact(k.ec, "ES256", hdr("ES256", "v", nil), claims(nil))
	rsaPriv := map[string]any{"d": b64(k.rsa2048.rsa.D.Bytes()), "p": b64(k.rsa2048.rsa.Primes[0].Bytes()),
		"q": b64(k.rsa2048.rsa.Primes[1].Bytes()), "dp": b64(k.rsa2048.rsa.Precomputed.Dp.Bytes()),
		"dq": b64(k.rsa2048.rsa.Precomputed.Dq.Bytes()), "qi": b64(k.rsa2048.rsa.Precomputed.Qinv.Bytes())}
	ecD, err := k.ec.ec.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	ecPriv := map[string]any{"d": b64(ecD)}
	rsa := func(extra map[string]any) string { return jwks(jwk(k.rsa2048, "v", extra)) }
	ec := func(extra map[string]any) string { return jwks(jwk(k.ec, "v", extra)) }
	n := k.rsa2048.rsa.N.Bytes()
	ecShort := shortX(t)
	many := make([]map[string]any, 33)
	for i := range many {
		many[i] = jwk(k.rsa2048, "v"+strings.Repeat("x", i), nil)
	}
	many[0]["kid"] = "v"
	return []keyCase{
		{name: "RSA", set: rsa(nil), raw: tokRSA, oidc: true, broker: true, lib: true},
		{name: "EC", set: ec(nil), raw: tokEC, oidc: true, broker: true, lib: true},
		{name: "RSA with key_ops verify", set: rsa(map[string]any{"key_ops": []string{"verify"}}), raw: tokRSA, oidc: true, broker: true, lib: true},
		{name: "unknown kty next to the key", set: jwks(jwk(k.rsa2048, "v", nil), map[string]any{"kty": "foo", "kid": "f"}),
			raw: tokRSA, oidc: true, broker: true, lib: true},
		{name: "RSA with the private members", set: rsa(rsaPriv), raw: tokRSA},
		{name: "RSA with d only", set: rsa(map[string]any{"d": rsaPriv["d"]}), raw: tokRSA},
		{name: "EC with d", set: ec(ecPriv), raw: tokEC},
		{name: "RSA of 1024 bits", set: jwks(jwk(k.rsa1024, "v", nil)), raw: compact(k.rsa1024, "RS256", hdr("RS256", "v", nil), claims(nil)),
			lib: true, why: "RSA keys have at least 2048 bits (BR-20)"},
		{name: "RSA with e = 3", set: rsa(map[string]any{"e": "Aw"}), raw: tokRSA},
		{name: "RSA with n padded by a zero byte", set: rsa(map[string]any{"n": b64(append([]byte{0}, n...))}), raw: tokRSA, lib: true,
			why: "n and e are minimal big-endian octets (RFC 7518 §6.3.1, BR-20)"},
		{name: "RSA with e padded by base64 =", set: rsa(map[string]any{"e": "AQAB="}), raw: tokRSA},
		{name: "RSA with n in standard base64", set: rsa(map[string]any{"n": strings.NewReplacer("-", "+", "_", "/").Replace(b64(n))}), raw: tokRSA},
		{name: "RSA with use enc", set: rsa(map[string]any{"use": "enc"}), raw: tokRSA, lib: true,
			why: "a key with use other than sig is skipped (BR-20); go-oidc ignores use"},
		{name: "RSA with alg RS512", set: rsa(map[string]any{"alg": "RS512"}), raw: tokRSA, lib: true,
			why: "a key with an alg other than RS256/ES256 is skipped (BR-20); go-jose ignores a JWK's alg"},
		{name: "RSA with alg ES256", set: rsa(map[string]any{"alg": "ES256"}), raw: tokRSA, lib: true,
			why: "an alg that contradicts the key type rejects the set (BR-20)"},
		{name: "EC with alg RS256", set: ec(map[string]any{"alg": "RS256"}), raw: tokEC, lib: true,
			why: "an alg that contradicts the key type rejects the set (BR-20)"},
		{name: "EC with alg none", set: ec(map[string]any{"alg": "none"}), raw: tokEC},
		{name: "EC P-256 with a 31-byte x", set: ecShort.set, raw: ecShort.raw},
		{name: "EC point not on the curve", set: ec(map[string]any{"y": b64(new(big.Int).Add(k.ec.ec.Y, big.NewInt(1)).FillBytes(make([]byte, 32)))}), raw: tokEC},
		{name: "EC with crv P-384 and P-256 coordinates", set: ec(map[string]any{"crv": "P-384"}), raw: tokEC},
		{name: "kid as number", set: rsa(map[string]any{"kid": 1}), raw: tokRSA},
		{name: "duplicate kid", set: jwks(jwk(k.rsa3072, "v", nil), jwk(k.rsa2048, "v", nil)), raw: tokRSA, lib: true,
			why: "a duplicate kid rejects the set (BR-20): a kid names one key"},
		{name: "kid that differs in case", set: jwks(jwk(k.rsa2048, "V", nil)), raw: tokRSA},
		{name: "member other than keys", set: `{"keys":[` + mustJSON(jwk(k.rsa2048, "v", nil)) + `],"x":1}`, raw: tokRSA, lib: true,
			why: "a set has only the member keys (BR-20)"},
		{name: "33 keys", set: jwks(many...), raw: tokRSA, lib: true, why: "at most 32 keys (BR-20)"},
		{name: "duplicate member in a key", set: `{"keys":[{"kty":"RSA","kid":"v","kid":"w","n":"` + b64(n) + `","e":"AQAB"}]}`, raw: tokRSA},
	}
}

// shortX returns a set with a P-256 key whose x starts with a zero byte, encoded without it, and a token of it.
func shortX(t *testing.T) struct{ set, raw string } {
	t.Helper()
	for {
		s := genEC(elliptic.P256())
		x := s.ec.X.FillBytes(make([]byte, 32))
		if x[0] != 0 {
			continue
		}
		set := jwks(jwk(s, "v", map[string]any{"x": b64(x[1:])}))
		return struct{ set, raw string }{set, compact(s, "ES256", hdr("ES256", "v", nil), claims(nil))}
	}
}

// TestKeySets runs the JWK set catalogue: expected verdicts, and Symbolon never accepts what the libraries reject.
func TestKeySets(t *testing.T) {
	for _, c := range keySets(t) {
		w := newWorld(c.set)
		o, b, l := check(t, w, c.raw)
		if o.ok != c.oidc || b.ok != c.broker || l.ok != c.lib {
			t.Errorf("%s: core/oidc %v, broker %v, libraries %v; want %v %v %v", c.name, o, b, l, c.oidc, c.broker, c.lib)
		}
		if l.ok && (!o.ok || !b.ok) && c.why == "" {
			t.Errorf("%s: Symbolon is stricter without a reason in the table", c.name)
		}
	}
}
