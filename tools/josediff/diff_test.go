package josediff

import (
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// check verifies raw with the three verifiers and fails on the error of this test: Symbolon (core/oidc or the
// broker) accepts a token that the libraries reject, or both accept and read different claims.
func check(t *testing.T, w *world, raw string) (o, b, l verdict) {
	t.Helper()
	o, b, l = w.oidcVerdict(raw), w.brokerVerdict(raw), w.libVerdict(raw)
	for _, ours := range []struct {
		name string
		v    verdict
	}{{"core/oidc", o}, {"broker", b}} {
		if ours.v.ok && !l.ok {
			t.Errorf("ERROR: %s accepts a token the libraries reject (%s): %.300s", ours.name, l.err, raw)
		}
		if ours.v.ok && l.ok && !sameClaims(ours.v, l) {
			t.Errorf("ERROR: %s and the libraries read different claims: %+v vs %+v", ours.name, ours.v, l)
		}
	}
	return o, b, l
}

// TestValid: valid tokens of every key size, kid form and audience form, at the time boundaries that both sides
// accept, are accepted by core/oidc, the broker and the libraries with the same payload, subject, exp and iat.
func TestValid(t *testing.T) {
	w := theMainWorld(t)
	k := allKeys()
	type key struct {
		s        *signer
		alg, kid string
	}
	keyList := []key{
		{k.rsa2048, "RS256", "rsa2048"}, {k.rsa3072, "RS256", "rsa3072"}, {k.rsa4096, "RS256", "rsa4096"},
		{k.rsa8192, "RS256", "rsa8192"}, {k.ec, "ES256", "ec"}, {k.ec2, "ES256", "a"},
		{k.rsa2048, "RS256", kidLong}, {k.ec, "ES256", kidUnicode},
	}
	times := []map[string]any{
		{},
		{"exp": now - skew + 1, "iat": now - 100},  // expired 59 s ago: inside the skew
		{"exp": now + 7000, "iat": now - 200},      // long-lived (the broker allows two hours)
		{"iat": now + skew, "exp": now + skew + 1}, // issued at the edge of the future skew
		{"iat": now - 600},                         // MaxIssuedAge (IP-10)
		{"nbf": now + skew},                        // valid from the edge of the skew
		{"nbf": now - 1000},
		{"exp": 9_999_999_999_999_999, "iat": now - 10, "nbf": 0}, // 16 digits (IP-10), outside the broker's lifetime
	}
	auds := []any{clientID, []string{clientID}}
	headers := []map[string]any{nil, {"typ": "JWT"}, {"typ": "JWT", "x5t": "ignored"}}
	n := 0
	for _, key := range keyList {
		for ti, tm := range times {
			for ai, aud := range auds {
				over := map[string]any{"aud": aud}
				for c, v := range tm {
					over[c] = v
				}
				raw := compact(key.s, key.alg, hdr(key.alg, key.kid, headers[(ti+ai)%len(headers)]), claims(over))
				o, b, l := check(t, w, raw)
				wantBroker := ti != len(times)-1 // the 16-digit exp exceeds max_lifetime (BR-19)
				if !o.ok || b.ok != wantBroker || !l.ok {
					t.Errorf("%s times %v aud %v: core/oidc %v, broker %v, libraries %v", key.kid[:min(len(key.kid), 12)],
						tm, aud, o, b, l)
				}
				n++
			}
		}
	}
	// ES256 signatures are malleable (s and n − s): both sides accept both forms (BR-22 keys the replay cache on
	// the signing input for that reason).
	raw := compact(k.ec, "ES256", hdr("ES256", "ec", nil), claims(nil))
	if o, b, l := check(t, w, highS(t, raw)); !o.ok || !b.ok || !l.ok {
		t.Errorf("high-S ES256: core/oidc %v, broker %v, libraries %v", o, b, l)
	}
	t.Logf("%d valid tokens", n+1)
}

// highS replaces the s of an ES256 token's signature by n − s.
func highS(t *testing.T, raw string) string {
	t.Helper()
	i := strings.LastIndexByte(raw, '.')
	sig := mustDecode(t, raw[i+1:])
	s := new(big.Int).SetBytes(sig[32:])
	s.Sub(allKeys().ec.ec.Curve.Params().N, s)
	return raw[:i+1] + b64(append(sig[:32:32], s.FillBytes(make([]byte, 32))...))
}

// kase is a case of the catalogue with the expected verdicts. A case that Symbolon rejects and the libraries accept
// is allowed (IP-10 and BR-15…BR-21 are a strict subset) and carries the reason in why: this is the table of the
// cases in which Symbolon is stricter.
type kase struct {
	name string
	raw  string
	// oidc, broker and lib are the expected acceptance by core/oidc, the broker and the libraries.
	oidc, broker, lib bool
	// why explains a case in which Symbolon is stricter than the libraries.
	why string
}

// attacks is the catalogue of malicious and malformed tokens against the main JWK set.
func attacks(t *testing.T) []kase {
	t.Helper()
	k := allKeys()
	good := claims(nil)
	rs := func(header, payload string) string { return compact(k.rsa2048, "RS256", header, payload) }
	es := func(header, payload string) string { return compact(k.ec, "ES256", header, payload) }
	h := hdr("RS256", "rsa2048", nil)
	he := hdr("ES256", "ec", nil)
	valid := rs(h, good)
	segs := strings.Split(valid, ".")
	pubDER, err := x509.MarshalPKIXPublicKey(&k.rsa2048.rsa.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	hmacWith := func(alg string, secret []byte) string {
		in := b64([]byte(hdr(alg, "rsa2048", nil))) + "." + b64([]byte(good))
		return in + "." + b64(hs256(secret, in))
	}
	withSig := func(header, payload string, sig []byte) string {
		return b64([]byte(header)) + "." + b64([]byte(payload)) + "." + b64(sig)
	}
	oversize := claims(map[string]any{"pad": strings.Repeat("x", 6000)})
	attacker := genEC(elliptic.P256())
	jwkHeader := map[string]any{"jwk": jwk(attacker, "", nil)}

	return []kase{
		// alg
		{name: "alg none without signature", raw: b64([]byte(hdr("none", "rsa2048", nil))) + "." + b64([]byte(good)) + "."},
		{name: "alg none with the RS256 signature", raw: b64([]byte(hdr("none", "rsa2048", nil))) + "." + segs[1] + "." + segs[2]},
		{name: "alg None", raw: b64([]byte(hdr("None", "rsa2048", nil))) + "." + b64([]byte(good)) + "."},
		{name: "HS256 with the RSA key's PKIX DER as secret", raw: hmacWith("HS256", pubDER)},
		{name: "HS256 with the RSA key's PEM as secret", raw: hmacWith("HS256", pubPEM)},
		{name: "HS256 with the RSA modulus as secret", raw: hmacWith("HS256", k.rsa2048.rsa.N.Bytes())},
		{name: "HS256 with the JWK as secret", raw: hmacWith("HS256", []byte(mustJSON(jwk(k.rsa2048, "rsa2048", nil))))},
		{name: "RS512", raw: compact(k.rsa2048, "RS512", hdr("RS512", "rsa2048", nil), good)},
		{name: "RS512 on a key with alg RS512", raw: compact(k.rsa4096, "RS512", hdr("RS512", "rs512", nil), good)},
		{name: "PS256", raw: compact(k.rsa2048, "PS256", hdr("PS256", "rsa2048", nil), good)},
		{name: "ES384 with the P-384 key", raw: compact(k.p384, "ES384", hdr("ES384", "p384", nil), good)},
		{name: "EdDSA", raw: withSig(hdr("EdDSA", "ed", nil), good, make([]byte, 64))},
		{name: "alg absent", raw: rs(`{"kid":"rsa2048"}`, good)},
		{name: "alg empty", raw: rs(hdr("", "rsa2048", nil), good)},
		{name: "alg rs256 (case)", raw: rs(hdr("rs256", "rsa2048", nil), good)},
		{name: "alg as array", raw: rs(`{"alg":["RS256"],"kid":"rsa2048"}`, good)},
		{name: "alg twice, none last", raw: rs(`{"alg":"RS256","alg":"none","kid":"rsa2048"}`, good)},
		{name: "alg twice, RS256 last", raw: rs(`{"alg":"none","alg":"RS256","kid":"rsa2048"}`, good)},
		{name: "alg and ALG", raw: rs(`{"alg":"RS256","ALG":"none","kid":"rsa2048"}`, good), lib: true,
			why: "member names that are equal under case folding are rejected (strict JSON)"},
		{name: "alg as escaped RS256", raw: rs(`{"alg":"RS\u0032\u0035\u0036","kid":"rsa2048"}`, good), oidc: true, broker: true, lib: true},
		// kid and key confusion
		{name: "kid absent", raw: rs(hdr("RS256", "", nil), good), lib: true,
			why: "kid is required (IP-10, BR-16); go-oidc tries every key of the set"},
		{name: "kid empty", raw: rs(`{"alg":"RS256","kid":""}`, good), lib: true,
			why: "kid is 1 to 256 bytes (IP-10, BR-16); go-oidc treats an empty kid as absent"},
		{name: "kid of 257 bytes", raw: rs(hdr("RS256", kidLong+"k", nil), good)},
		{name: "kid as number", raw: rs(`{"alg":"RS256","kid":1}`, good)},
		{name: "kid unknown", raw: rs(hdr("RS256", "nope", nil), good)},
		{name: "kid of another RSA key", raw: rs(hdr("RS256", "rsa3072", nil), good)},
		{name: "kid of another EC key", raw: es(hdr("ES256", "a", nil), good)},
		{name: "kid of a key with use enc", raw: compact(k.rsa3072, "RS256", hdr("RS256", "enc", nil), good), lib: true,
			why: "keys with use other than sig are skipped (BR-20); go-oidc ignores use"},
		{name: "kid of a key with alg RS512, signed RS256", raw: compact(k.rsa4096, "RS256", hdr("RS256", "rs512", nil), good), lib: true,
			why: "keys with an alg other than RS256/ES256 are skipped (BR-20); go-jose ignores a JWK's alg"},
		{name: "ES256 header, RSA kid", raw: es(hdr("ES256", "rsa2048", nil), good)},
		{name: "RS256 header, EC kid", raw: rs(hdr("RS256", "ec", nil), good)},
		{name: "ES256 with the P-384 key (wrong curve)", raw: compact(k.p384, "ES256", hdr("ES256", "p384", nil), good)},
		{name: "ES256 signed by P-384 under a P-256 kid", raw: compact(k.p384, "ES256", hdr("ES256", "ec", nil), good)},
		{name: "embedded jwk of the signer", raw: compact(attacker, "ES256", hdr("ES256", "ec", jwkHeader), good)},
		{name: "embedded jwk, kid absent", raw: compact(attacker, "ES256", hdr("ES256", "", jwkHeader), good)},
		{name: "embedded jwk, kid in the set, signed by the set's key", raw: compact(k.ec2, "ES256", hdr("ES256", "", jwkHeader), good), lib: true,
			why: "jwk is not an allowed header member and kid is required (BR-16); go-oidc ignores jwk and tries every key"},
		{name: "jku", raw: rs(hdr("RS256", "rsa2048", map[string]any{"jku": "https://evil.example/jwks"}), good), lib: true,
			why: "jku is not an allowed header member (BR-16); go-jose keeps it as an extra header and never fetches it"},
		{name: "x5c garbage", raw: rs(hdr("RS256", "rsa2048", map[string]any{"x5c": []string{"AAAA"}}), good)},
		// signature encoding
		{name: "ES256 signature in DER", raw: compact(k.ec, "ES256-DER", he, good)},
		{name: "ES256 r ‖ s with a leading zero stripped", raw: stripFirst(t, es(he, good))},
		{name: "ES256 r ‖ s with an extra byte", raw: es(he, good) + "AA"},
		{name: "empty signature", raw: segs[0] + "." + segs[1] + "."},
		{name: "RSA signature one byte short", raw: segs[0] + "." + segs[1] + "." + b64(mustDecode(t, segs[2])[1:])},
		{name: "RSA signature with a leading zero byte", raw: segs[0] + "." + segs[1] + "." + b64(append([]byte{0}, mustDecode(t, segs[2])...))},
		{name: "RSA signature of 1025 bytes", raw: segs[0] + "." + segs[1] + "." + b64(make([]byte, 1025))},
		// base64url
		{name: "header padded", raw: pad(segs[0]) + "." + segs[1] + "." + segs[2]},
		{name: "payload padded", raw: segs[0] + "." + pad(segs[1]) + "." + segs[2]},
		{name: "signature padded", raw: segs[0] + "." + segs[1] + "." + pad(segs[2])},
		{name: "standard base64 alphabet", raw: stdAlphabet(valid)},
		{name: "newline inside the header", raw: segs[0][:5] + "\n" + segs[0][5:] + "." + segs[1] + "." + segs[2], lib: true, oidc: false,
			why: "only the base64url alphabet (BR-15); Go's base64 decoder skips newlines, go-jose re-encodes the header for the signature"},
		{name: "carriage return inside the signature", raw: segs[0] + "." + segs[1] + "." + segs[2][:7] + "\r" + segs[2][7:], lib: true,
			why: "only the base64url alphabet (BR-15); Go's base64 decoder skips \\r"},
		{name: "non-zero trailing bits in the payload", raw: trailingBits(t, valid, 1), lib: true,
			why: "strict decoding (BR-15: one encoding per byte string); go-jose decodes leniently and re-encodes"},
		{name: "non-zero trailing bits in the signature", raw: trailingBits(t, valid, 2), lib: true,
			why: "strict decoding (BR-15); the signature bytes are the same"},
		{name: "space before the token", raw: " " + valid},
		{name: "percent-encoded segment", raw: segs[0] + "." + segs[1][:4] + "%41" + segs[1][4:] + "." + segs[2]},
		{name: "four segments", raw: valid + ".AAAA"},
		{name: "JWE (five segments)", raw: b64([]byte(`{"alg":"RSA-OAEP","enc":"A256GCM","kid":"rsa2048"}`)) + ".AAAA.AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA"},
		{name: "JWS JSON serialization", raw: mustJSON(map[string]string{"protected": segs[0], "payload": segs[1], "signature": segs[2]})},
		// header members and JSON
		{name: "crit with exp", raw: rs(hdr("RS256", "rsa2048", map[string]any{"crit": []string{"exp"}, "exp": 1}), good)},
		{name: "crit with b64 true", raw: rs(hdr("RS256", "rsa2048", map[string]any{"crit": []string{"b64"}, "b64": true}), good), lib: true,
			why: "crit and b64 are not allowed header members (BR-16); go-jose understands b64"},
		{name: "b64 false without crit", raw: rs(hdr("RS256", "rsa2048", map[string]any{"b64": false}), good)},
		{name: "typ at+jwt", raw: rs(hdr("RS256", "rsa2048", map[string]any{"typ": "at+jwt"}), good), lib: true,
			why: "typ is absent or JWT (IP-10, BR-16): an access token is not an ID token; go-oidc ignores typ"},
		{name: "typ as number", raw: rs(hdr("RS256", "rsa2048", map[string]any{"typ": 1}), good), lib: true,
			why: "typ is absent or the string JWT (BR-16)"},
		{name: "zip", raw: rs(hdr("RS256", "rsa2048", map[string]any{"zip": "DEF"}), good), lib: true,
			why: "zip is not an allowed header member (BR-16); go-jose ignores it on a JWS"},
		{name: "header with a duplicate kid", raw: rs(`{"alg":"RS256","kid":"rsa3072","kid":"rsa2048"}`, good)},
		{name: "header not an object", raw: rs(`["RS256"]`, good)},
		{name: "header with a byte order mark", raw: rs("\ufeff"+h, good)},
		{name: "header with trailing data", raw: rs(h+"x", good)},
		{name: "header nested 20 levels", raw: rs(hdr("RS256", "rsa2048", map[string]any{"x5t": nested(20)}), good), lib: true,
			why: "nesting deeper than 16 levels is rejected (strict JSON)"},
		// nested tokens and size
		{name: "nested token (cty JWT, payload a JWT)", raw: rs(hdr("RS256", "rsa2048", map[string]any{"cty": "JWT"}), valid)},
		{name: "cty JWT with a claims payload", raw: rs(hdr("RS256", "rsa2048", map[string]any{"cty": "JWT"}), good), lib: true,
			why: "cty is not an allowed header member (BR-16): no nested tokens"},
		{name: "token over 8 KiB", raw: rs(h, oversize), lib: true,
			why: "a token is at most 8 KiB, its payload at most 6 KiB (IP-10, BR-15)"},
		// claims: issuer and audience
		{name: "iss other", raw: rs(h, claims(map[string]any{"iss": "https://evil.example"}))},
		{name: "iss with a trailing slash", raw: rs(h, claims(map[string]any{"iss": issuer + "/"}))},
		{name: "iss in upper case", raw: rs(h, claims(map[string]any{"iss": strings.ToUpper(issuer)}))},
		{name: "iss as array", raw: rs(h, claims(map[string]any{"iss": []string{issuer}}))},
		{name: "iss absent", raw: rs(h, claims(map[string]any{"iss": nil}))},
		{name: "iss twice, ours last", raw: rs(h, strings.Replace(good, `"iss":`, `"iss":"https://evil.example","iss":`, 1)), lib: true,
			why: "duplicate member names are rejected (strict JSON); encoding/json takes the last"},
		{name: "iss and ISS", raw: rs(h, strings.Replace(good, `"iss":`, `"ISS":"https://evil.example","iss":`, 1)), lib: true,
			why: "names equal under case folding are rejected (strict JSON); encoding/json matches them case-insensitively"},
		{name: "Iss only", raw: rs(h, strings.Replace(good, `"iss":`, `"Iss":`, 1)), lib: true,
			why: "claim names are exact; encoding/json fills iss from Iss"},
		{name: "aud other", raw: rs(h, claims(map[string]any{"aud": "other"}))},
		{name: "aud of two with ours", raw: rs(h, claims(map[string]any{"aud": []string{clientID, "other"}})), lib: true,
			why: "aud has exactly one element (BR-18, IP-10): a token for several relying parties is refused"},
		{name: "aud ours twice", raw: rs(h, claims(map[string]any{"aud": []string{clientID, clientID}})), lib: true,
			why: "aud has exactly one element (BR-18)"},
		{name: "aud empty array", raw: rs(h, claims(map[string]any{"aud": []string{}}))},
		{name: "aud empty string", raw: rs(h, claims(map[string]any{"aud": ""}))},
		{name: "aud absent", raw: rs(h, claims(map[string]any{"aud": nil}))},
		{name: "aud as number", raw: rs(h, claims(map[string]any{"aud": 1}))},
		{name: "azp other", raw: rs(h, claims(map[string]any{"azp": "other"})), broker: true, lib: true,
			why: "azp is absent or the client id (IP-10); go-oidc does not check azp, the broker has no azp rule"},
		// claims: time
		{name: "exp at the skew boundary", raw: rs(h, claims(map[string]any{"exp": now - skew})), lib: true,
			why: "now < exp + 60 s (BR-19); with the skew, go-oidc and go-jose accept exp = now − 60 s"},
		{name: "expired", raw: rs(h, claims(map[string]any{"exp": now - skew - 1}))},
		{name: "expired long ago", raw: rs(h, claims(map[string]any{"exp": now - 86400, "iat": now - 86500}))},
		{name: "exp absent", raw: rs(h, claims(map[string]any{"exp": nil}))},
		{name: "exp as float", raw: rs(h, strings.Replace(good, fmt.Sprintf(`"exp":%d`, now+300), fmt.Sprintf(`"exp":%d.5`, now+300), 1)), lib: true,
			why: "integers only (IP-10); go-oidc and go-jose accept NumericDate fractions"},
		{name: "exp in exponent notation", raw: rs(h, strings.Replace(good, fmt.Sprintf(`"exp":%d`, now+300), `"exp":1.8e9`, 1)), lib: true,
			why: "integers only (IP-10)"},
		{name: "exp as string", raw: rs(h, claims(map[string]any{"exp": fmt.Sprint(now + 300)}))},
		{name: "exp negative", raw: rs(h, claims(map[string]any{"exp": -1}))},
		{name: "exp of 17 digits", raw: rs(h, claims(map[string]any{"exp": int64(10_000_000_000_000_000)})), lib: true,
			why: "integers have at most 16 digits (IP-10)"},
		{name: "iat in the future beyond the skew", raw: rs(h, claims(map[string]any{"iat": now + skew + 1, "exp": now + 600}))},
		{name: "iat absent", raw: rs(h, claims(map[string]any{"iat": nil})), lib: true,
			why: "iat is required (IP-10, BR-19); go-oidc does not require it"},
		{name: "iat equal to exp", raw: rs(h, claims(map[string]any{"iat": now, "exp": now})), lib: true,
			why: "iat before exp (IP-10, BR-19)"},
		{name: "iat 601 s ago", raw: rs(h, claims(map[string]any{"iat": now - 601})), broker: true, lib: true,
			why: "IP-10: a login that just happened (at most 600 s); the broker bounds exp − iat instead"},
		{name: "lifetime over the broker's max_lifetime", raw: rs(h, claims(map[string]any{"iat": now - 10, "exp": now + 7200})), oidc: true, lib: true,
			why: "exp − iat ≤ max_lifetime (BR-19)"},
		{name: "iat before the restart fence", raw: rs(h, claims(map[string]any{"iat": now - 86400 + skew - 1, "exp": now + 10})), lib: true,
			why: "IP-10: iat at most 600 s ago; BR-19: restart fence"},
		{name: "nbf beyond the skew", raw: rs(h, claims(map[string]any{"nbf": now + skew + 1}))},
		{name: "nbf as string", raw: rs(h, claims(map[string]any{"nbf": "0"}))},
		// claims: binding
		{name: "nonce other", raw: rs(h, claims(map[string]any{"nonce": "other"})), broker: true, lib: true,
			why: "nonce binds the token to the session (IP-6, IP-10); the broker has no nonce, go-oidc leaves it to the caller"},
		{name: "nonce absent", raw: rs(h, claims(map[string]any{"nonce": nil})), broker: true, lib: true,
			why: "nonce is required (IP-10)"},
		{name: "sub absent", raw: rs(h, claims(map[string]any{"sub": nil})), broker: true, lib: true,
			why: "sub is required (IP-12); the broker matches claims by pattern instead (BR-14)"},
		{name: "sub of 256 bytes", raw: rs(h, claims(map[string]any{"sub": strings.Repeat("s", 256)})), broker: true, lib: true,
			why: "sub has at most 255 bytes (IP-10)"},
		// payload
		{name: "payload an array", raw: rs(h, `[`+good+`]`)},
		{name: "payload with trailing data", raw: rs(h, good+"x")},
		{name: "payload with trailing whitespace", raw: rs(h, good+" \n"), oidc: true, broker: true, lib: true},
		{name: "payload nested 20 levels", raw: rs(h, claims(map[string]any{"x": nested(20)})), lib: true,
			why: "nesting deeper than 16 levels is rejected (strict JSON)"},
		// tampering
		{name: "signature over another header", raw: b64([]byte(hdr("RS256", "rsa2048", map[string]any{"typ": "JWT"}))) + "." + segs[1] + "." + segs[2]},
		{name: "signature over another payload", raw: segs[0] + "." + b64([]byte(claims(map[string]any{"sub": "admin"}))) + "." + segs[2]},
		{name: "signature of another token", raw: segs[0] + "." + segs[1] + "." + strings.Split(rs(h, claims(map[string]any{"sub": "x"})), ".")[2]},
		{name: "signature by the wrong key", raw: compact(k.rsa3072, "RS256", h, good)},
	}
}

// TestAttacks runs the catalogue: every case gets the expected verdict of each side, and Symbolon never accepts a
// token the libraries reject.
func TestAttacks(t *testing.T) {
	w := theMainWorld(t)
	for _, c := range attacks(t) {
		o, b, l := check(t, w, c.raw)
		if o.ok != c.oidc || b.ok != c.broker || l.ok != c.lib {
			t.Errorf("%s: core/oidc %v, broker %v, libraries %v; want %v %v %v", c.name, o, b, l, c.oidc, c.broker, c.lib)
		}
		if l.ok && (!o.ok || !b.ok) && c.why == "" {
			t.Errorf("%s: Symbolon is stricter without a reason in the table", c.name)
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pad appends base64 padding (one "=" to a segment that needs none, which is never valid either).
func pad(s string) string { return s + strings.Repeat("=", max((4-len(s)%4)%4, 1)) }

func stdAlphabet(raw string) string {
	r := strings.NewReplacer("-", "+", "_", "/").Replace(raw)
	if r == raw {
		panic("token without - or _")
	}
	return r
}

// trailingBits sets the lowest bit of the last character of segment i if the segment has unused trailing bits.
func trailingBits(t *testing.T, raw string, i int) string {
	t.Helper()
	segs := strings.Split(raw, ".")
	s := segs[i]
	if len(s)%4 == 0 {
		t.Fatalf("segment %d has no trailing bits", i)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, s[len(s)-1])
	segs[i] = s[:len(s)-1] + string(alphabet[last|1])
	return strings.Join(segs, ".")
}

// stripFirst removes the first byte of r in an ES256 signature (r ‖ s of 63 bytes).
func stripFirst(t *testing.T, raw string) string {
	t.Helper()
	i := strings.LastIndexByte(raw, '.')
	return raw[:i+1] + b64(mustDecode(t, raw[i+1:])[1:])
}

func nested(depth int) any {
	var v any = 1
	for range depth {
		v = []any{v}
	}
	return v
}
