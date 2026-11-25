package broker

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// verifier returns the verifier of the test policy at t0 + 10 s (GitHub pinned, Forgejo fetched from f).
func verifier(t testing.TB) *Verifier {
	t.Helper()
	p, err := ParsePolicy([]byte(policyJSON(nil)))
	ok(t, err)
	f := &fetcher{body: jwks2()}
	now := func() time.Time { return time.Unix(t0+10, 0) }
	return &Verifier{Audience: p.Audience, Issuers: p.Issuers, Keys: &KeySets{Fetch: f.fetch, Now: now}, Now: now,
		Start: time.Unix(t0-3600, 0)}
}

func TestVerifyValid(t *testing.T) {
	v := verifier(t)
	ctx := context.Background()
	for name, raw := range map[string]string{
		"RS256": token(nil),
		"ES256": token(func(h, _ map[string]any) { h["alg"], h["kid"] = "ES256", "e1" }),
		"no typ, x5t, no nbf": token(func(h, c map[string]any) {
			delete(h, "typ")
			h["x5t"] = "abc"
			delete(c, "nbf")
		}),
		"aud array of one": token(func(_, c map[string]any) { c["aud"] = []string{audience} }),
		"forgejo without jti": sign(map[string]any{"alg": "RS256", "kid": "f1"}, func() map[string]any {
			c := claims()
			c["iss"] = fjIssuer
			delete(c, "jti")
			return c
		}(), "RS256-2"),
	} {
		tok, err := v.Verify(ctx, raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		input := raw[:strings.LastIndexByte(raw, '.')]
		if tok.Replay != sha256.Sum256([]byte(input)) {
			t.Fatalf("%s: replay key", name)
		}
		if tok.Exp.Unix() != t0+300 {
			t.Fatalf("%s: exp %v", name, tok.Exp)
		}
	}
}

// TestVerifyAttacks: forged and confused tokens of B1 and B3 (22 §8) are rejected with ErrToken.
func TestVerifyAttacks(t *testing.T) {
	testKeys()
	v := verifier(t)
	ctx := context.Background()
	h := map[string]any{"alg": "RS256", "kid": "r1"}
	c := claims()
	hj, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "r1"})
	cj, _ := json.Marshal(c)
	input := b64(hj) + "." + b64(cj)
	// HS256 with the issuer's public key (its modulus and its JWK) as the HMAC secret.
	mac := func(key []byte) string {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(input))
		return input + "." + b64(m.Sum(nil))
	}
	valid := token(nil)
	parts := strings.Split(valid, ".")
	for _, c := range []struct{ name, raw string }{
		{"alg none, signed", signRaw([]byte(`{"alg":"none","kid":"r1"}`), cj, "RS256")},
		{"alg none", sign(map[string]any{"alg": "none", "kid": "r1"}, claims(), "none")},
		{"alg none without signature", strings.Join(parts[:2], ".") + "."},
		{"HS256 with the modulus", mac(rsaKey.N.Bytes())},
		{"HS256 with the JWK", mac(jwks())},
		{"PS256", signRaw([]byte(`{"alg":"PS256","kid":"r1"}`), cj, "RS256")},
		{"jwk in the header", token(func(h, _ map[string]any) { h["jwk"] = rsaJWKJSON("r1", rsaKey) })},
		{"jku in the header", token(func(h, _ map[string]any) { h["jku"] = "https://evil.example.org/jwks" })},
		{"x5c in the header", token(func(h, _ map[string]any) { h["x5c"] = []string{"MII"} })},
		{"x5u in the header", token(func(h, _ map[string]any) { h["x5u"] = "https://evil.example.org/c" })},
		{"crit", token(func(h, _ map[string]any) { h["crit"] = []string{"exp"} })},
		{"unknown kid", token(func(h, _ map[string]any) { h["kid"] = "nope" })},
		{"kid of another issuer", token(func(h, _ map[string]any) { h["kid"] = "f1" })},
		{"forgejo token with a github kid", sign(map[string]any{"alg": "RS256", "kid": "r1"},
			func() map[string]any { c := claims(); c["iss"] = fjIssuer; return c }(), "RS256")},
		{"RSA kid with ES256", sign(map[string]any{"alg": "ES256", "kid": "r1"}, claims(), "ES256")},
		{"EC kid with RS256", sign(map[string]any{"alg": "RS256", "kid": "e1"}, claims(), "RS256")},
		{"ES256 not allowed for forgejo", sign(map[string]any{"alg": "ES256", "kid": "f1"},
			func() map[string]any { c := claims(); c["iss"] = fjIssuer; return c }(), "ES256")},
		{"other key", sign(h, claims(), "RS256-2")},
		{"flipped payload", parts[0] + "." + b64(append([]byte(`{"x":1,`), []byte(cj)[1:]...)) + "." + parts[2]},
		{"wrong issuer", token(func(_, c map[string]any) { c["iss"] = "https://evil.example.org" })},
		{"issuer with trailing slash", token(func(_, c map[string]any) { c["iss"] = ghIssuer + "/" })},
		{"issuer not a string", token(func(_, c map[string]any) { c["iss"] = 1 })},
		{"no issuer", token(func(_, c map[string]any) { delete(c, "iss") })},
		{"wrong audience", token(func(_, c map[string]any) { c["aud"] = "https://other.example.org" })},
		{"two audiences", token(func(_, c map[string]any) { c["aud"] = []string{audience, "other"} })},
		{"empty audience list", token(func(_, c map[string]any) { c["aud"] = []string{} })},
		{"audience number", token(func(_, c map[string]any) { c["aud"] = 1 })},
		{"audience list of a number", token(func(_, c map[string]any) { c["aud"] = []int{1} })},
		{"audience list of another", token(func(_, c map[string]any) { c["aud"] = []string{"other"} })},
		{"no audience", token(func(_, c map[string]any) { delete(c, "aud") })},
		{"typ JOSE", token(func(h, _ map[string]any) { h["typ"] = "JOSE" })},
		{"typ number", token(func(h, _ map[string]any) { h["typ"] = 1 })},
		{"empty kid", token(func(h, _ map[string]any) { h["kid"] = "" })},
		{"long kid", token(func(h, _ map[string]any) { h["kid"] = strings.Repeat("k", maxKid+1) })},
		{"kid number", token(func(h, _ map[string]any) { h["kid"] = 1 })},
		{"no kid", token(func(h, _ map[string]any) { delete(h, "kid") })},
		{"alg number", token(func(h, _ map[string]any) { h["alg"] = 1 })},
		{"alg number, signed", signRaw([]byte(`{"alg":1,"kid":"r1"}`), cj, "RS256")},
		{"duplicate alg", signRaw([]byte(`{"alg":"RS256","kid":"r1","alg":"none"}`), cj, "RS256")},
		{"duplicate aud", signRaw([]byte(`{"alg":"RS256","kid":"r1"}`),
			append([]byte(`{"aud":"other",`), cj[1:]...), "RS256")},
		{"case-folded duplicate", signRaw([]byte(`{"alg":"RS256","kid":"r1","ALG":"none"}`), cj, "RS256")},
		{"header array", signRaw([]byte(`[1]`), cj, "RS256")},
		{"header null", signRaw([]byte(`null`), cj, "RS256")},
		{"payload array", signRaw([]byte(`{"alg":"RS256","kid":"r1"}`), []byte(`[1]`), "RS256")},
		{"payload trailing data", signRaw([]byte(`{"alg":"RS256","kid":"r1"}`), append(cj, '{', '}'), "RS256")},
		{"payload invalid", signRaw([]byte(`{"alg":"RS256","kid":"r1"}`), []byte(`{"a":`), "RS256")},
		{"two segments", parts[0] + "." + parts[1]},
		{"four segments", valid + "." + parts[2]},
		{"padding", parts[0] + "=." + parts[1] + "." + parts[2]},
		{"newline", parts[0] + "\n." + parts[1] + "." + parts[2]},
		{"standard alphabet", parts[0] + "." + parts[1] + ".+" + parts[2][1:]},
		{"non-zero trailing bits", parts[0] + "." + parts[1] + "." + trailingBits(parts[2])},
		{"empty header", "." + parts[1] + "." + parts[2]},
		{"empty", ""},
		{"too large", valid + strings.Repeat("A", MaxToken)},
		{"header too large", b64([]byte(strings.Repeat(" ", maxHeader+1))) + "." + parts[1] + "." + parts[2]},
		{"signature too large", parts[0] + "." + parts[1] + "." + b64(make([]byte, maxSignature+1))},
	} {
		_, err := v.Verify(ctx, c.raw)
		if !IsTokenError(err) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if want := verifyReasons[c.name]; err.Error() != ErrToken.Error()+": "+want {
			t.Errorf("%s: %v, want reason %q", c.name, err, want)
		}
	}
}

// verifyReasons are the reasons of the cases of TestVerifyAttacks (each check is the one that rejects).
var verifyReasons = map[string]string{
	"alg none":                        "encoding",
	"alg none without signature":      "encoding",
	"HS256 with the modulus":          "algorithm",
	"HS256 with the JWK":              "algorithm",
	"PS256":                           "algorithm",
	"jwk in the header":               "header member",
	"jku in the header":               "header member",
	"x5c in the header":               "header member",
	"x5u in the header":               "header member",
	"crit":                            "header member",
	"unknown kid":                     "unknown kid",
	"kid of another issuer":           "unknown kid",
	"forgejo token with a github kid": "unknown kid",
	"RSA kid with ES256":              "signature",
	"EC kid with RS256":               "signature",
	"ES256 not allowed for forgejo":   "algorithm not allowed for the issuer",
	"other key":                       "signature",
	"flipped payload":                 "signature",
	"wrong issuer":                    "unknown issuer",
	"issuer with trailing slash":      "unknown issuer",
	"issuer not a string":             "iss",
	"no issuer":                       "iss",
	"wrong audience":                  "aud",
	"two audiences":                   "aud",
	"empty audience list":             "aud",
	"audience number":                 "aud",
	"audience list of a number":       "aud",
	"audience list of another":        "aud",
	"no audience":                     "aud",
	"typ JOSE":                        "header typ",
	"typ number":                      "header typ",
	"empty kid":                       "header kid",
	"long kid":                        "header kid",
	"kid number":                      "header kid",
	"no kid":                          "header kid",
	"alg number":                      "encoding",
	"alg number, signed":              "header alg",
	"duplicate alg":                   "header",
	"duplicate aud":                   "payload",
	"case-folded duplicate":           "header",
	"header array":                    "header",
	"header null":                     "header",
	"payload array":                   "payload",
	"payload trailing data":           "payload",
	"payload invalid":                 "payload",
	"two segments":                    "shape",
	"four segments":                   "shape",
	"padding":                         "encoding",
	"newline":                         "encoding",
	"standard alphabet":               "encoding",
	"non-zero trailing bits":          "encoding",
	"empty header":                    "encoding",
	"empty":                           "shape",
	"too large":                       "too large",
	"header too large":                "segment too large",
	"signature too large":             "segment too large",
	"alg none, signed":                "algorithm",
}

// trailingBits changes the last character of a base64url segment so that its unused low bits are not zero.
func trailingBits(s string) string {
	last := s[len(s)-1]
	i := strings.IndexByte(b64urlAlphabet, last)
	return s[:len(s)-1] + string(b64urlAlphabet[i|1])
}

// TestVerifyTime: BR-19 with its boundaries (B4).
func TestVerifyTime(t *testing.T) {
	v := verifier(t)
	ctx := context.Background()
	at := func(now int64) { v.Now = func() time.Time { return time.Unix(now, 0) } }
	skew := int64(Skew / time.Second)
	for _, c := range []struct {
		name string
		now  int64
		mod  func(c map[string]any)
		ok   bool
	}{
		{"just before exp + skew", t0 + 300 + skew - 1, nil, true},
		{"at exp + skew", t0 + 300 + skew, nil, false},
		{"iat at now + skew", t0 - skew, func(c map[string]any) { c["nbf"] = t0 - skew }, true},
		{"iat after now + skew", t0 - skew - 1, func(c map[string]any) { delete(c, "nbf") }, false},
		{"nbf at now + skew", t0, func(c map[string]any) { c["nbf"] = t0 + skew }, true},
		{"nbf after now + skew", t0, func(c map[string]any) { c["nbf"] = t0 + skew + 1 }, false},
		{"nbf not an integer", t0, func(c map[string]any) { c["nbf"] = "1" }, false},
		{"iat equal to exp", t0, func(c map[string]any) { c["exp"] = t0 }, false},
		{"lifetime of an hour", t0, func(c map[string]any) { c["exp"] = t0 + 3600 }, true},
		{"lifetime above an hour", t0, func(c map[string]any) { c["exp"] = t0 + 3601 }, false},
		{"no exp", t0, func(c map[string]any) { delete(c, "exp") }, false},
		{"no iat", t0, func(c map[string]any) { delete(c, "iat") }, false},
		{"exp as float", t0, func(c map[string]any) { c["exp"] = float64(t0) + 300.5 }, false},
		{"exp as string", t0, func(c map[string]any) { c["exp"] = "2000000300" }, false},
		{"negative iat", t0, func(c map[string]any) { c["iat"] = -1 }, false},
		{"exp with 17 digits", t0, func(c map[string]any) { c["exp"] = int64(1e16) }, false},
	} {
		at(c.now)
		_, err := v.Verify(ctx, token(func(_, cl map[string]any) {
			if c.mod != nil {
				c.mod(cl)
			}
		}))
		if c.ok != (err == nil) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil {
			if err.Error() != ErrToken.Error()+": "+timeReasons[c.name] {
				t.Errorf("%s: %v", c.name, err)
			}
		}
	}
	// The restart fence: a token issued before start + skew is rejected, one issued at it is accepted.
	at(t0 + 10)
	v.Start = time.Unix(t0-skew, 0)
	_, err := v.Verify(ctx, token(nil))
	ok(t, err)
	v.Start = time.Unix(t0-skew+1, 0)
	_, err = v.Verify(ctx, token(nil))
	if err == nil || err.Error() != ErrToken.Error()+": issued before the restart fence" {
		t.Fatalf("fence: %v", err)
	}
}

// timeReasons are the reasons of the rejected cases of TestVerifyTime.
var timeReasons = map[string]string{
	"at exp + skew":          "expired",
	"iat after now + skew":   "issued in the future",
	"nbf after now + skew":   "not yet valid",
	"nbf not an integer":     "nbf",
	"iat equal to exp":       "iat after exp",
	"lifetime above an hour": "lifetime",
	"no exp":                 "exp",
	"no iat":                 "iat",
	"exp as float":           "exp",
	"exp as string":          "exp",
	"negative iat":           "iat",
	"exp with 17 digits":     "exp",
}

func TestClaimText(t *testing.T) {
	for raw, want := range map[string]string{`"x"`: "x", `42`: "42", `true`: "true", `false`: "false"} {
		if got, ok := ClaimText(json.RawMessage(raw)); !ok || got != want {
			t.Errorf("%s: %q %v", raw, got, ok)
		}
	}
	for _, raw := range []string{``, `null`, `1.5`, `-1`, `{}`, `[]`, `"` + strings.Repeat("a", maxClaimValue+1) + `"`} {
		if _, ok := ClaimText(json.RawMessage(raw)); ok {
			t.Errorf("%s accepted", raw)
		}
	}
	if _, ok := ClaimText(json.RawMessage(`"` + strings.Repeat("a", maxClaimValue) + `"`)); !ok {
		t.Error("value of the limit")
	}
}

// FuzzVerify: no input but the valid token (and nothing that differs from it) is accepted, and nothing panics.
func FuzzVerify(f *testing.F) {
	v := verifier(f)
	valid := token(nil)
	f.Add(valid)
	f.Add(token(func(h, _ map[string]any) { h["alg"] = "none" }))
	f.Add("e30.e30.")
	f.Fuzz(func(t *testing.T, raw string) {
		tok, err := v.Verify(context.Background(), raw)
		if err != nil {
			return
		}
		if raw != valid {
			t.Fatalf("accepted %q", raw)
		}
		if tok.Issuer.Name != "github" {
			t.Fatal(tok.Issuer.Name)
		}
	})
}
