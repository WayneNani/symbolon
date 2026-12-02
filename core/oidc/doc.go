// Package oidc implements the OpenID Connect parts of the org policy "IdP required" (spec/24-idp.md): the
// syntax of the policy's issuer, client id and group (IP-4), the nonce that binds an ID token to a server session
// key (IP-6) and the subject binding (IP-12), PKCE (RFC 7636 S256) and the authorization URL, the strict parsers of
// the discovery document and the token response (IP-5, IP-7), JWK sets and the verification of ID tokens (IP-10)
// shared by the server and the clients, and by internal/broker (spec/22 §4: one parser for both verifiers, OI-254).
// It does no I/O: the documents come from the caller.
//
// Everything parsed here is untrusted (an IdP, the network, a client presenting a token): documents are bounded
// before they are decoded, JSON must be strict (no duplicate member names, also under case folding, bounded
// nesting, no trailing data), signatures are verified before the claims are read, and failures carry a fixed reason,
// never token content. Keys and JWS signatures are in core/crypto (jose.go): only RS256 and ES256 exist there.
//
// The IdP gates access only (IP-1): nothing returned here is key material.
//
// Errors: ErrToken (an ID token that fails IP-10), ErrUnknownKey (a token whose kid is not in the key set),
// ErrKeySet (a JWK set that is malformed or has no usable key), ErrDiscovery (a discovery document that fails
// IP-5), ErrResponse (a token response without an ID token, IP-7), ErrPolicy (an issuer, client id or group outside
// IP-4).
package oidc
