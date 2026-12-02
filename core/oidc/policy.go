package oidc

import (
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Error is the type of the sentinel errors of this package. Callers compare with errors.Is.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// Refusal is an error of this package with a fixed reason: Kind is the sentinel it matches under errors.Is
// (ErrToken, ErrKeySet, ErrDiscovery, ErrResponse), Reason a fixed text, never input content. Every error of
// ParseJWS, (*JWS).Verify, Times and ParseKeySet is a *Refusal, so that internal/broker can report the same reason
// under its own sentinel (OI-254).
type Refusal struct {
	Kind   Error
	Reason string
}

// Error implements the error interface: the sentinel's text, ": " and the reason.
func (r *Refusal) Error() string { return string(r.Kind) + ": " + r.Reason }

// Unwrap returns the sentinel.
func (r *Refusal) Unwrap() error { return r.Kind }

// Sentinel errors (spec/24-idp.md).
const (
	// ErrToken: an ID token fails IP-10 (shape, header, signature or a claim).
	ErrToken Error = "oidc: ID token refused" //nolint:gosec // G101: an error message
	// ErrUnknownKey: the token's kid is not in the issuer's key set (IP-13: the operator refreshes the set).
	ErrUnknownKey Error = "oidc: ID token signed with an unknown key"
	// ErrKeySet: a JWK set is malformed, too large or has no usable key.
	ErrKeySet Error = "oidc: unusable JWK set"
	// ErrDiscovery: a discovery document fails IP-5.
	ErrDiscovery Error = "oidc: unusable discovery document"
	// ErrResponse: a token response has no ID token (IP-7).
	ErrResponse Error = "oidc: token response without an ID token"
	// ErrPolicy: an issuer, client id or group outside the schema of IP-4.
	ErrPolicy Error = "oidc: invalid IdP policy value"
)

// Bounds of IP-4.
const (
	// MaxText bounds the issuer, the client id, the group and the subject in bytes.
	MaxText = 255
	// MinMaxAge and MaxMaxAge bound the policy's max_age in seconds (1 hour to 7 days).
	MinMaxAge = 3600
	MaxMaxAge = 604800
)

// Labels of the nonce and the subject binding (spec/01 §13).
const (
	labelNonce   = "idp-nonce"
	labelSubject = "idp-subject"
)

// printable is the alphabet of a client id: printable ASCII without space (0x21–0x7e).
var printable = func() string {
	var b strings.Builder
	for c := byte(0x21); c <= 0x7e; c++ {
		b.WriteByte(c)
	}
	return b.String()
}()

// CheckIssuer checks the issuer of IP-4: an https URL of at most 255 printable ASCII bytes with a host and without
// user info, query or fragment.
func CheckIssuer(s string) error {
	if len(s) > MaxText {
		return ErrPolicy
	}
	return checkURL(s, false)
}

// checkURL checks an https URL of printable ASCII with a host, without user info and fragment, and without a query
// unless query is true.
func checkURL(s string, query bool) error {
	if !inAlphabet(s, printable) {
		return ErrPolicy
	}
	u, err := url.Parse(s)
	if err != nil {
		return ErrPolicy
	}
	if u.Scheme != "https" {
		return ErrPolicy
	}
	if u.Host == "" {
		return ErrPolicy
	}
	if u.User != nil {
		return ErrPolicy
	}
	if strings.Contains(s, "#") {
		return ErrPolicy
	}
	if query {
		return nil
	}
	if strings.Contains(s, "?") {
		return ErrPolicy
	}
	return nil
}

// CheckClientID checks the client id of IP-4: 1 to 255 printable ASCII bytes.
func CheckClientID(s string) error {
	if len(s) > MaxText {
		return ErrPolicy
	}
	if !inAlphabet(s, printable) {
		return ErrPolicy
	}
	return nil
}

// CheckGroup checks the group of IP-4: empty, or at most 255 bytes of valid UTF-8 without control characters.
func CheckGroup(s string) error {
	if len(s) > MaxText {
		return ErrPolicy
	}
	if !utf8.ValidString(s) {
		return ErrPolicy
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return ErrPolicy
		}
	}
	return nil
}

// CheckMaxAge checks max_age of IP-4: 3600 to 604800 seconds.
func CheckMaxAge(v uint64) error {
	if v < MinMaxAge {
		return ErrPolicy
	}
	if v > MaxMaxAge {
		return ErrPolicy
	}
	return nil
}

// Nonce returns the nonce of IP-6 for a server session key: base64url(H(LABEL("idp-nonce") ‖ session_key)).
func Nonce(sessionKey []byte) string {
	h := crypto.Hash(crypto.Label(labelNonce), sessionKey)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Subject returns the subject binding of IP-12: H(LABEL("idp-subject") ‖ len16(issuer) ‖ issuer ‖ sub). The issuer
// is at most 255 bytes (CheckIssuer), so its length fits.
func Subject(issuer, sub string) [32]byte {
	n := binary.BigEndian.AppendUint16(nil, uint16(len(issuer))) //nolint:gosec // G115: issuers are at most 255 bytes
	return crypto.Hash(crypto.Label(labelSubject), n, []byte(issuer), []byte(sub))
}

// Challenge returns the PKCE S256 challenge of a code verifier: base64url(SHA-256(verifier)) (RFC 7636 §4.2).
func Challenge(verifier string) string {
	h := crypto.Hash([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Encode returns b in unpadded base64url (state and code verifier, IP-6).
func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// AuthRequest is an authorization request of IP-6.
type AuthRequest struct {
	ClientID, RedirectURI, Scope, State, Nonce, Challenge string
}

// AuthorizationURL returns the authorization endpoint with the parameters of IP-6 added to its query.
func AuthorizationURL(endpoint string, r AuthRequest) string {
	u, _ := url.Parse(endpoint) // checked by ParseDiscovery
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", r.ClientID)
	q.Set("redirect_uri", r.RedirectURI)
	q.Set("scope", r.Scope)
	q.Set("state", r.State)
	q.Set("nonce", r.Nonce)
	q.Set("code_challenge", r.Challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String()
}

// TokenForm returns the form of the token request of IP-7 (a public client: no secret).
func TokenForm(clientID, code, redirectURI, verifier string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	}
}

// DiscoveryURL returns the discovery URL of an issuer (IP-5): the issuer without a trailing "/" followed by
// "/.well-known/openid-configuration".
func DiscoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}
