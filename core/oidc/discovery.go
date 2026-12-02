package oidc

import "slices"

// Provider is the part of a discovery document a client uses (IP-5).
type Provider struct {
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
}

// badDoc wraps ErrDiscovery with a fixed reason; badResponse ErrResponse.
func badDoc(reason string) error      { return &Refusal{Kind: ErrDiscovery, Reason: reason} }
func badResponse(reason string) error { return &Refusal{Kind: ErrResponse, Reason: reason} }

// maxMethods bounds code_challenge_methods_supported.
const maxMethods = 16

// ParseDiscovery parses a discovery document (OpenID Connect Discovery 1.0 §3) for the pinned issuer (IP-5): a
// strict JSON object of at most 64 KiB whose issuer equals the pinned one byte for byte, whose endpoints are https
// URLs without user info or fragment (the authorization and token endpoints may carry a query, the key-set URL not),
// and whose code_challenge_methods_supported lists S256. Other members are ignored.
func ParseDiscovery(b []byte, issuer string) (*Provider, error) {
	if len(b) > MaxDocument {
		return nil, badDoc("too large")
	}
	m, err := JSONObject(b)
	if err != nil {
		return nil, badDoc("not a JSON object")
	}
	if iss, _ := JSONString(m["issuer"]); iss != issuer {
		return nil, badDoc("issuer")
	}
	p := &Provider{}
	for _, f := range []struct {
		name  string
		out   *string
		query bool
	}{
		{"authorization_endpoint", &p.AuthorizationEndpoint, true},
		{"token_endpoint", &p.TokenEndpoint, true},
		{"jwks_uri", &p.JWKSURI, false},
	} {
		s, _ := JSONString(m[f.name])
		if checkURL(s, f.query) != nil {
			return nil, badDoc(f.name)
		}
		*f.out = s
	}
	methods, _ := stringList(m["code_challenge_methods_supported"], maxMethods)
	if !slices.Contains(methods, "S256") {
		return nil, badDoc("no PKCE S256")
	}
	return p, nil
}

// ParseTokenResponse returns the ID token of a token response (IP-7): a strict JSON object of at most 64 KiB with a
// non-empty string id_token of at most MaxToken bytes. Every other member (access and refresh tokens included) is
// ignored and never returned.
func ParseTokenResponse(b []byte) (string, error) {
	if len(b) > MaxDocument {
		return "", badResponse("too large")
	}
	m, err := JSONObject(b)
	if err != nil {
		return "", badResponse("not a JSON object")
	}
	t, _ := JSONString(m["id_token"])
	if t == "" {
		return "", badResponse("id_token")
	}
	if len(t) > MaxToken {
		return "", badResponse("id_token too large")
	}
	return t, nil
}
