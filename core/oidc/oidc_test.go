package oidc

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestCheckJSON(t *testing.T) {
	deep := strings.Repeat("[", maxDepth+2) + strings.Repeat("]", maxDepth+2)
	ok := strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1)
	for _, c := range []struct {
		name string
		in   string
		ok   bool
	}{
		{"object", `{"a":1,"b":[true,null,"x",{"c":2}]}`, true},
		{"scalar", `"x"`, true},
		{"depth at the limit", ok, true},
		{"too deep", deep, false},
		{"duplicate", `{"a":1,"a":2}`, false},
		{"duplicate under case folding", `{"aud":1,"AUD":2}`, false},
		{"duplicate under the folding of encoding/json (long s)", "{\"sub\":1,\"\u017fub\":2}", false},
		{"duplicate under the folding of encoding/json (Kelvin sign)", "{\"kid\":1,\"\u212aid\":2}", false},
		{"duplicate under the folding of encoding/json (dotless i)", "{\"iss\":1,\"\u0131ss\":2}", false},
		{"duplicate nested", `{"x":{"a":1,"a":2}}`, false},
		{"duplicate in an array", `[{"a":1,"a":2}]`, false},
		{"objects too deep", strings.Repeat(`{"a":`, maxDepth+2) + "1" + strings.Repeat("}", maxDepth+2), false},
		{"bad element", `[1,}`, false},
		{"invalid", `{`, false},
		{"empty", ``, false},
		{"trailing data", `{} {}`, false},
	} {
		if err := CheckJSON([]byte(c.in), nil); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestObject(t *testing.T) {
	for _, in := range []string{`[]`, `null`, `1`, `{"a":1,"a":1}`} {
		if _, err := JSONObject([]byte(in)); !errors.Is(err, ErrJSON) {
			t.Errorf("%s: %v", in, err)
		}
	}
	m, err := JSONObject([]byte(`{"a":"b"}`))
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := JSONString(m["a"]); !ok || s != "b" {
		t.Fatal(s, ok)
	}
}

func TestScalars(t *testing.T) {
	if _, ok := JSONString([]byte(`1`)); ok {
		t.Fatal("number as string")
	}
	if _, ok := JSONString(nil); ok {
		t.Fatal("absent as string")
	}
	for _, c := range []struct {
		in string
		n  uint64
		ok bool
	}{
		{"0", 0, true}, {"9999999999999999", 9999999999999999, true}, {"10000000000000000", 0, false},
		{"-1", 0, false}, {"1.5", 0, false}, {"1e3", 0, false}, {`"1"`, 0, false}, {"", 0, false},
	} {
		n, ok := JSONInteger([]byte(c.in))
		if ok != c.ok || n != c.n {
			t.Errorf("%q: %d %v", c.in, n, ok)
		}
	}
	for _, c := range []struct {
		in    string
		limit int
		n     int
		ok    bool
	}{
		{`["a","b"]`, 2, 2, true}, {`[]`, 0, 0, true}, {`["a","b"]`, 1, 0, false}, {`["a",1]`, 2, 0, false},
		{`"a"`, 2, 0, false}, {``, 2, 0, false},
	} {
		l, ok := stringList([]byte(c.in), c.limit)
		if ok != c.ok || len(l) != c.n {
			t.Errorf("%s: %v %v", c.in, l, ok)
		}
	}
	if inAlphabet("", "a") || inAlphabet("ab", "a") || !inAlphabet("aa", "a") {
		t.Fatal("inAlphabet")
	}
}

func TestCheckIssuer(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		{testIssuer, true},
		{"https://idp.example.org", true},
		{"https://idp.example.org:8443/application/o/symbolon/", true},
		{"https://" + strings.Repeat("a", MaxText-8), true},
		{"https://" + strings.Repeat("a", MaxText-7), false},
		{"", false},
		{"https://idp.example.org/a b", false},
		{"https://idp.example.org/ä", false},
		{"https://[::1", false},
		{"http://idp.example.org", false},
		{"wss://idp.example.org", false},
		{"https:///path", false},
		{"https://user@idp.example.org", false},
		{"https://idp.example.org/#x", false},
		{"https://idp.example.org/?x=1", false},
		{"https://idp.example.org/?", false},
	} {
		if err := CheckIssuer(c.in); (err == nil) != c.ok {
			t.Errorf("%q: %v", c.in, err)
		}
	}
	if checkURL("https://idp.example.org/auth?x=1", true) != nil {
		t.Fatal("query refused where allowed")
	}
	if checkURL("https://idp.example.org/auth?x=1#f", true) == nil {
		t.Fatal("fragment accepted")
	}
}

func TestCheckClientIDGroupMaxAge(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		{"symbolon", true}, {"a~!", true}, {strings.Repeat("x", MaxText), true}, {strings.Repeat("x", MaxText+1), false},
		{"", false}, {"a b", false}, {"ä", false},
	} {
		if err := CheckClientID(c.in); (err == nil) != c.ok {
			t.Errorf("client %q: %v", c.in, err)
		}
	}
	for _, c := range []struct {
		in string
		ok bool
	}{
		{"", true}, {"team", true}, {"Équipe sécurité", true}, {strings.Repeat("x", MaxText), true},
		{strings.Repeat("x", MaxText+1), false}, {"a\nb", false}, {"\xff", false},
	} {
		if err := CheckGroup(c.in); (err == nil) != c.ok {
			t.Errorf("group %q: %v", c.in, err)
		}
	}
	for _, c := range []struct {
		in uint64
		ok bool
	}{{MinMaxAge - 1, false}, {MinMaxAge, true}, {43200, true}, {MaxMaxAge, true}, {MaxMaxAge + 1, false}} {
		if err := CheckMaxAge(c.in); (err == nil) != c.ok {
			t.Errorf("max_age %d: %v", c.in, err)
		}
	}
}

func TestDerivations(t *testing.T) {
	// RFC 7636 appendix B.
	if got := Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal(got)
	}
	if len(testNonce) != 43 || Nonce([]byte{1}) == testNonce {
		t.Fatal("nonce", testNonce)
	}
	if Subject(testIssuer, "a") == Subject(testIssuer, "b") || Subject("https://a.example", "bc") == Subject("https://a.exampleb", "c") {
		t.Fatal("subject binding not injective")
	}
	if Encode([]byte{0xfb, 0xff}) != "-_8" {
		t.Fatal(Encode([]byte{0xfb, 0xff}))
	}
	if DiscoveryURL(testIssuer+"/") != testIssuer+"/.well-known/openid-configuration" || DiscoveryURL(testIssuer) != DiscoveryURL(testIssuer+"/") {
		t.Fatal(DiscoveryURL(testIssuer))
	}
	got := AuthorizationURL("https://idp.example.org/auth?tenant=a", AuthRequest{ClientID: "c", RedirectURI: "http://127.0.0.1:5/callback",
		Scope: "openid groups", State: "s", Nonce: "n", Challenge: "ch"})
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, v := range map[string]string{"tenant": "a", "response_type": "code", "client_id": "c", "redirect_uri": "http://127.0.0.1:5/callback",
		"scope": "openid groups", "state": "s", "nonce": "n", "code_challenge": "ch", "code_challenge_method": "S256"} {
		if q.Get(k) != v {
			t.Errorf("%s = %q", k, q.Get(k))
		}
	}
	f := TokenForm("c", "code", "http://127.0.0.1:5/callback", "v")
	if f.Get("grant_type") != "authorization_code" || f.Get("code_verifier") != "v" || f.Get("client_id") != "c" ||
		f.Get("code") != "code" || f.Get("redirect_uri") != "http://127.0.0.1:5/callback" || f.Has("client_secret") {
		t.Fatal(f)
	}
}

func TestParseKeySet(t *testing.T) {
	r := func(m map[string]any, k string, v any) map[string]any {
		c := map[string]any{}
		for a, b := range m {
			c[a] = b
		}
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	rsa, ec := rsaJWKMap(t, "r"), ecJWKMap(t, "e")
	many := make([]any, maxKeys+1)
	for i := range many {
		many[i] = map[string]any{"kty": "oct"}
	}
	set := func(keys ...any) []byte { return mustJSON(map[string]any{"keys": keys}) }
	big := append(set(ec), []byte(strings.Repeat(" ", MaxDocument))...) // valid JSON, only the size refuses it
	other := ecJWKMap(t, "e2")                                          // a usable key next to a broken one
	for _, c := range []struct {
		name   string
		in     []byte
		n      int
		reason string
	}{
		{"rsa and ec", set(rsa, ec), 2, ""},
		{"skips: no kid, oct, P-384, P-1, enc, zz, HS256 alg", set(r(rsa, "kid", nil), map[string]any{"kty": "oct", "kid": "o"},
			r(r(ec, "crv", "P-384"), "kid", "p"), r(r(ec, "crv", "P-1"), "kid", "q"), r(r(ec, "kid", "x"), "use", "enc"),
			r(r(ec, "kid", "z"), "use", "zz"), r(r(rsa, "kid", "h"), "alg", "HS256"),
			map[string]any{"kty": "oct", "kid": "o2", "alg": "RS256"}, ec), 1, ""},
		{"kid empty skipped", set(r(rsa, "kid", ""), ec), 1, ""},
		{"kid too long skipped", set(r(rsa, "kid", strings.Repeat("k", maxKid+1)), ec), 1, ""},
		{"kid of maximum length", set(r(rsa, "kid", strings.Repeat("k", maxKid))), 1, ""},
		{"no use, no alg", set(r(r(ec, "use", nil), "alg", nil)), 1, ""},
		{"use sig", set(r(ec, "use", "sig")), 1, ""},
		{"exactly 32 keys", set(append(many[:maxKeys-1:maxKeys-1], ec)...), 1, ""},
		{"exactly the size limit", append(set(ec), []byte(strings.Repeat(" ", MaxDocument-len(set(ec))))...), 1, ""},
		{"too large", big, 0, "too large"},
		{"not an object", []byte(`[]`), 0, "not a JSON object"},
		{"extra member", mustJSON(map[string]any{"keys": []any{ec}, "x": 1}), 0, "members other than keys"},
		{"empty object", []byte(`{}`), 0, "members other than keys"},
		{"keys not an array", mustJSON(map[string]any{"keys": 1}), 0, "keys"},
		{"too many keys", set(many...), 0, "too many keys"},
		{"key not an object", set(other, 1), 0, "key not an object"},
		{"duplicate kid", set(ec, r(rsa, "kid", "e")), 0, "duplicate kid"},
		{"duplicate kid of a skipped key", set(r(ec, "use", "enc"), ec), 0, "duplicate kid"},
		{"no usable key", set(r(ec, "kty", "OKP")), 0, "no usable key"},
		{"alg contradicts type (EC)", set(other, r(ec, "alg", "RS256")), 0, "alg contradicts"},
		{"alg contradicts type (RSA)", set(other, r(rsa, "alg", "ES256")), 0, "alg contradicts"},
		{"rsa bad n", set(other, r(rsa, "n", b64([]byte{2}))), 0, "RSA key"},
		{"rsa n not base64", set(other, r(rsa, "n", "A")), 0, "member n"},
		{"rsa n missing", set(other, r(rsa, "n", nil)), 0, "member n"},
		{"rsa bad e", set(other, r(rsa, "e", 3)), 0, "member e"},
		{"rsa weak e", set(other, r(rsa, "e", b64([]byte{3}))), 0, "RSA key"},
		{"ec bad x", set(other, r(ec, "x", "+")), 0, "member x"},
		{"ec x with a newline", set(other, r(ec, "x", "AAAA\nAAAA")), 0, "member x"},
		{"ec bad y", set(other, r(ec, "y", nil)), 0, "member y"},
		{"ec off curve", set(other, r(ec, "y", b64(make([]byte, 32)))), 0, "EC key"},
		{"trailing bits", set(other, r(ec, "x", "AB")), 0, "member x"},
		{"rsa with d", set(other, r(rsa, "d", "AQAB")), 0, "private key"},
		{"rsa with p", set(other, r(rsa, "p", "AQAB")), 0, "private key"},
		{"rsa with q", set(other, r(rsa, "q", "AQAB")), 0, "private key"},
		{"rsa with dp", set(other, r(rsa, "dp", "AQAB")), 0, "private key"},
		{"rsa with dq", set(other, r(rsa, "dq", "AQAB")), 0, "private key"},
		{"rsa with qi", set(other, r(rsa, "qi", "AQAB")), 0, "private key"},
		{"rsa with oth", set(other, r(rsa, "oth", []any{})), 0, "private key"},
		{"rsa with d null", set(other, r(rsa, "d", json.RawMessage("null"))), 0, "private key"},
		{"ec with d", set(other, r(ec, "d", "AQAB")), 0, "private key"},
		{"ec with p (no EC member)", set(r(ec, "p", "AQAB")), 1, ""},
		{"rsa with k (no RSA member)", set(r(rsa, "k", "AQAB")), 1, ""},
		{"skipped key with d", set(r(r(ec, "crv", "P-384"), "d", "AQAB"), other), 1, ""},
	} {
		s, err := ParseKeySet(c.in)
		if c.n == 0 {
			if !errors.Is(err, ErrKeySet) || !strings.Contains(err.Error(), c.reason) {
				t.Errorf("%s: %v, want %q", c.name, err, c.reason)
			}
			continue
		}
		if err != nil || s.Len() != c.n {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestVerify(t *testing.T) {
	keys := testSet(t)
	ok := token(t, claims())
	c, err := Verify(ok, keys, testExpect())
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-1" || c.IssuedAt != testNow-10 || c.Expiry != testNow+300 {
		t.Fatal(c)
	}
	es := sign(t, map[string]any{"alg": "ES256", "kid": "e1"}, mustJSON(claims()))
	if _, err := Verify(es, keys, testExpect()); err != nil {
		t.Fatal("ES256:", err)
	}
	noGroup := testExpect()
	noGroup.Group = ""
	if _, err := Verify(token(t, with("groups", nil)), keys, noGroup); err != nil {
		t.Fatal("no group required:", err)
	}
	if _, err := Verify(token(t, with("azp", nil)), keys, testExpect()); err != nil {
		t.Fatal("no azp:", err)
	}
	if _, err := Verify(token(t, with("aud", []string{testClient})), keys, testExpect()); err != nil {
		t.Fatal("aud array:", err)
	}
	if _, err := Verify(token(t, with("nbf", testNow+Skew)), keys, testExpect()); err != nil {
		t.Fatal("nbf:", err)
	}
	if _, err := Verify(sign(t, map[string]any{"alg": "RS256", "kid": "r1"}, mustJSON(claims())), keys, testExpect()); err != nil {
		t.Fatal("no typ:", err)
	}
	if _, err := Verify(sign(t, map[string]any{"alg": "RS256", "kid": "r9"}, mustJSON(claims())), keys, testExpect()); !errors.Is(err, ErrUnknownKey) {
		t.Fatal("unknown kid:", err)
	}
	two := func(a string, av any, b string, bv any) map[string]any {
		c := with(a, av)
		c[b] = bv
		return c
	}
	sig := strings.Split(ok, ".")[2]
	refused := []struct {
		name, tok, reason string
	}{
		{"too large", ok + strings.Repeat("A", MaxToken), "too large"},
		{"two segments", ok[:strings.LastIndexByte(ok, '.')], "shape"},
		{"four segments", ok + "." + sig, "shape"},
		{"bad encoding", replaceSegment(ok, 2, "a+b"), "encoding"},
		{"newline in a segment", replaceSegment(ok, 2, sig[:8]+"\n"+sig[8:]), "encoding"},
		{"header not object", replaceSegment(ok, 0, b64([]byte(`[]`))), "header"},
		{"header member", sign(t, map[string]any{"alg": "RS256", "kid": "r1", "jku": "https://evil.example"}, mustJSON(claims())), "header member"},
		{"alg none", sign(t, map[string]any{"alg": "none", "kid": "r1"}, mustJSON(claims())), "algorithm"},
		{"alg none without signature", replaceSegment(sign(t, map[string]any{"alg": "none", "kid": "r1"}, mustJSON(claims())), 2, ""), "encoding"},
		{"alg HS256 keyed with the RSA key", sign(t, map[string]any{"alg": "HS256", "kid": "r1"}, mustJSON(claims())), "algorithm"},
		{"alg missing", sign(t, map[string]any{"kid": "r1"}, mustJSON(claims())), "algorithm"},
		{"kid missing", sign(t, map[string]any{"alg": "RS256"}, mustJSON(claims())), "kid"},
		{"kid not a string", sign(t, map[string]any{"alg": "RS256", "kid": 1}, mustJSON(claims())), "kid"},
		{"typ greater", sign(t, map[string]any{"alg": "RS256", "kid": "r1", "typ": "at+jwt"}, mustJSON(claims())), "typ"},
		{"typ smaller", sign(t, map[string]any{"alg": "RS256", "kid": "r1", "typ": "AT"}, mustJSON(claims())), "typ"},
		{"ES256 header for the RSA key", sign(t, map[string]any{"alg": "ES256", "kid": "r1"}, mustJSON(claims())), "signature"},
		{"signature", replaceSegment(ok, 1, b64(mustJSON(with("sub", "user-2")))), "signature"},
		{"payload not an object", sign(t, map[string]any{"alg": "RS256", "kid": "r1"}, []byte(`[]`)), "payload"},
		{"iss missing", token(t, with("iss", nil)), "iss"},
		{"iss smaller", token(t, with("iss", "https://evil.example")), "iss"},
		{"iss greater", token(t, with("iss", "https://zz.example")), "iss"},
		{"aud smaller", token(t, with("aud", "other")), "aud"},
		{"aud greater", token(t, with("aud", "zzz")), "aud"},
		{"aud empty", token(t, with("aud", "")), "aud"},
		{"aud array empty string", token(t, with("aud", []string{""})), "aud"},
		{"aud array smaller", token(t, with("aud", []string{"aaa"})), "aud"},
		{"aud array greater", token(t, with("aud", []string{"zzz"})), "aud"},
		{"aud two", token(t, with("aud", []string{testClient, "other"})), "aud"},
		{"aud number", token(t, with("aud", 1)), "aud"},
		{"aud missing", token(t, with("aud", nil)), "aud"},
		{"azp smaller", token(t, with("azp", "other")), "azp"},
		{"azp greater", token(t, with("azp", "zzz")), "azp"},
		{"exp missing", token(t, with("exp", nil)), "exp"},
		{"iat missing", token(t, with("iat", nil)), "iat"},
		{"expired at exp + skew", token(t, two("exp", testNow-Skew, "iat", testNow-100)), "expired"},
		{"expired long ago", token(t, two("exp", testNow-200, "iat", testNow-300)), "expired"},
		{"issued in the future", token(t, two("iat", testNow+Skew+1, "exp", testNow+600)), "issued in the future"},
		{"issued too long ago", token(t, with("iat", testNow-MaxIssuedAge-1)), "issued too long ago"},
		{"iat at exp", token(t, with("exp", testNow-10)), "iat after exp"},
		{"iat after exp", token(t, with("exp", testNow-20)), "iat after exp"},
		{"nbf not an integer", token(t, with("nbf", "x")), "nbf"},
		{"nbf in the future", token(t, with("nbf", testNow+Skew+1)), "not yet valid"},
		{"nonce missing", token(t, with("nonce", nil)), "nonce"},
		{"nonce smaller", token(t, with("nonce", "AAA")), "nonce"},
		{"nonce greater", token(t, with("nonce", "~~~")), "nonce"},
		{"sub missing", token(t, with("sub", nil)), "sub"},
		{"sub too long", token(t, with("sub", strings.Repeat("s", MaxText+1))), "sub"},
		{"group missing", token(t, with("groups", nil)), "group"},
		{"group not contained", token(t, with("groups", []string{"staff"})), "group"},
		{"groups too many", token(t, with("groups", append(make([]string, maxGroups), "team"))), "group"},
	}
	for _, c := range refused {
		_, err := Verify(c.tok, keys, testExpect())
		if !errors.Is(err, ErrToken) || !strings.HasSuffix(err.Error(), ": "+c.reason) {
			t.Errorf("%s: %v, want reason %q", c.name, err, c.reason)
		}
	}
	// Empty expectations never match absent claims.
	for name, c := range map[string]struct {
		x      Expect
		claims map[string]any
		reason string
	}{
		"empty issuer":    {Expect{ClientID: testClient, Nonce: testNonce, Now: testNow}, with("iss", nil), "iss"},
		"empty client id": {Expect{Issuer: testIssuer, Nonce: testNonce, Now: testNow}, two("aud", "", "azp", nil), "aud"},
		"empty nonce":     {Expect{Issuer: testIssuer, ClientID: testClient, Now: testNow}, with("nonce", nil), "nonce"},
	} {
		_, err := Verify(token(t, c.claims), keys, c.x)
		if !errors.Is(err, ErrToken) || !strings.HasSuffix(err.Error(), ": "+c.reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A token of exactly MaxToken bytes is accepted (a base64 length is never 1 mod 4, so the header is chosen
	// to make the payload's length reachable).
	var exact string
	for _, h := range []map[string]any{{"alg": "RS256", "kid": "r1"}, {"alg": "RS256", "kid": "r1", "x5t": "a"},
		{"alg": "RS256", "kid": "r1", "x5t": "ab"}, {"alg": "RS256", "kid": "r1", "x5t": "abc"}} {
		c := with("pad", "")
		for {
			tok := sign(t, h, mustJSON(c))
			if len(tok) >= MaxToken {
				if len(tok) == MaxToken {
					exact = tok
				}
				break
			}
			c["pad"] = c["pad"].(string) + strings.Repeat("p", max(1, (MaxToken-len(tok))*3/4-2))
		}
		if exact != "" {
			break
		}
	}
	if exact == "" {
		t.Fatal("no token of exactly MaxToken bytes")
	}
	if _, err := Verify(exact, keys, testExpect()); err != nil {
		t.Fatal("token of MaxToken bytes:", err)
	}
	// Boundaries that still pass.
	for name, c := range map[string]map[string]any{
		"exp + skew just ahead": with("exp", testNow-Skew+1),
		"iat at now + skew":     with("iat", testNow+Skew),
		"iat at the age limit":  with("iat", testNow-MaxIssuedAge),
		"sub of maximum length": with("sub", strings.Repeat("s", MaxText)),
		"nbf in the past":       with("nbf", testNow-1000),
	} {
		switch name {
		case "iat at now + skew":
			c["exp"] = testNow + Skew + 1
		case "exp + skew just ahead":
			c["iat"] = testNow - 100
		}
		if _, err := Verify(token(t, c), keys, testExpect()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseDiscovery(t *testing.T) {
	doc := func(k string, v any) []byte {
		m := map[string]any{"issuer": testIssuer, "authorization_endpoint": testIssuer + "/auth?kc=1",
			"token_endpoint": testIssuer + "/token", "jwks_uri": testIssuer + "/certs",
			"code_challenge_methods_supported": []string{"plain", "S256"}, "response_types_supported": []string{"code"}}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return mustJSON(m)
	}
	p, err := ParseDiscovery(doc("", nil), testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if p.AuthorizationEndpoint != testIssuer+"/auth?kc=1" || p.TokenEndpoint != testIssuer+"/token" || p.JWKSURI != testIssuer+"/certs" {
		t.Fatal(p)
	}
	good := doc("", nil)
	for name, c := range map[string]struct {
		in     []byte
		reason string
	}{
		"too large":         {append(good, []byte(strings.Repeat(" ", MaxDocument))...), "too large"},
		"not an object":     {[]byte(`[]`), "not a JSON object"},
		"issuer other":      {doc("issuer", testIssuer+"/"), "issuer"},
		"issuer missing":    {doc("issuer", nil), "issuer"},
		"auth http":         {doc("authorization_endpoint", "http://idp.example.org/auth"), "authorization_endpoint"},
		"token fragment":    {doc("token_endpoint", testIssuer+"/token#x"), "token_endpoint"},
		"jwks query":        {doc("jwks_uri", testIssuer+"/certs?x=1"), "jwks_uri"},
		"jwks missing":      {doc("jwks_uri", nil), "jwks_uri"},
		"no S256":           {doc("code_challenge_methods_supported", []string{"plain"}), "no PKCE S256"},
		"methods missing":   {doc("code_challenge_methods_supported", nil), "no PKCE S256"},
		"methods not array": {doc("code_challenge_methods_supported", "S256"), "no PKCE S256"},
	} {
		if _, err := ParseDiscovery(c.in, testIssuer); !errors.Is(err, ErrDiscovery) || !strings.HasSuffix(err.Error(), ": "+c.reason) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
	if _, err := ParseDiscovery(append(good, []byte(strings.Repeat(" ", MaxDocument-len(good)))...), testIssuer); err != nil {
		t.Fatal("document of exactly the limit:", err)
	}
}

func TestParseTokenResponse(t *testing.T) {
	got, err := ParseTokenResponse([]byte(`{"access_token":"a","refresh_token":"r","id_token":"x.y.z","token_type":"Bearer"}`))
	if err != nil || got != "x.y.z" {
		t.Fatal(got, err)
	}
	if got, err := ParseTokenResponse(mustJSON(map[string]string{"id_token": strings.Repeat("a", MaxToken)})); err != nil || len(got) != MaxToken {
		t.Fatal("maximum length:", err)
	}
	small := []byte(`{"id_token":"a"}`)
	if _, err := ParseTokenResponse(append(small, []byte(strings.Repeat(" ", MaxDocument-len(small)))...)); err != nil {
		t.Fatal("response of exactly the limit:", err)
	}
	for name, c := range map[string]struct {
		in     []byte
		reason string
	}{
		"too large":     {append(small, []byte(strings.Repeat(" ", MaxDocument))...), "too large"},
		"not an object": {[]byte(`"x"`), "not a JSON object"},
		"missing":       {[]byte(`{"error":"invalid_grant"}`), "id_token"},
		"not a string":  {[]byte(`{"id_token":1}`), "id_token"},
		"too long":      {mustJSON(map[string]string{"id_token": strings.Repeat("a", MaxToken+1)}), "id_token too large"},
	} {
		if _, err := ParseTokenResponse(c.in); !errors.Is(err, ErrResponse) || !strings.HasSuffix(err.Error(), ": "+c.reason) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
}

func TestErrorString(t *testing.T) {
	if ErrToken.Error() != string(ErrToken) {
		t.Fatal(ErrToken.Error())
	}
}
