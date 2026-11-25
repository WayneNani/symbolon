package oidc

import "testing"

func FuzzVerify(f *testing.F) {
	keys := testSet(f)
	f.Add(token(f, claims()))
	f.Add(sign(f, map[string]any{"alg": "ES256", "kid": "e1"}, mustJSON(claims())))
	f.Add("a.b.c")
	f.Fuzz(func(t *testing.T, raw string) {
		c, err := Verify(raw, keys, testExpect())
		if err == nil {
			if c.Subject == "" {
				t.Fatal("accepted without subject")
			}
		}
	})
}

func FuzzParseKeySet(f *testing.F) {
	f.Add(mustJSON(map[string]any{"keys": []any{rsaJWKMap(f, "r1"), ecJWKMap(f, "e1")}}))
	f.Add([]byte(`{"keys":[{"kty":"EC","kid":"k","crv":"P-256","x":"AA","y":"AA"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseKeySet(b)
		if err == nil {
			if s.Len() == 0 {
				t.Fatal("empty set accepted")
			}
		}
	})
}

func FuzzParseDiscovery(f *testing.F) {
	f.Add([]byte(`{"issuer":"https://idp.example.org/realms/team","authorization_endpoint":"https://idp.example.org/a",` +
		`"token_endpoint":"https://idp.example.org/t","jwks_uri":"https://idp.example.org/k",` +
		`"code_challenge_methods_supported":["S256"]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseDiscovery(b, testIssuer)
		if err == nil {
			if checkURL(p.JWKSURI, false) != nil {
				t.Fatal("key-set URL accepted that is not a plain https URL")
			}
		}
	})
}

func FuzzParseTokenResponse(f *testing.F) {
	f.Add([]byte(`{"id_token":"a.b.c","access_token":"x"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		tok, err := ParseTokenResponse(b)
		if err == nil {
			if tok == "" {
				t.Fatal("empty token accepted")
			}
		}
	})
}
