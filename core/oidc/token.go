package oidc

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits and clock tolerances of IP-10 and 22 BR-15, BR-16, BR-19.
const (
	// MaxToken bounds a compact ID token.
	MaxToken = 8 << 10
	// MaxHeader, MaxPayload and MaxSignature bound the decoded segments of a token.
	MaxHeader    = 1 << 10
	MaxPayload   = 6 << 10
	MaxSignature = 1 << 10
	// Skew is the tolerated clock difference in seconds.
	Skew = 60
	// MaxIssuedAge is how old (by iat) a presented token may be in seconds: a login that just happened.
	MaxIssuedAge = 600
	// maxGroups bounds the groups claim.
	maxGroups = 256
)

// headerMembers are the only members a token header may have.
var headerMembers = map[string]bool{"alg": true, "kid": true, "typ": true, "x5t": true}

// Expect is what a token must state (IP-10): the policy's issuer, client id and group, the nonce of the presenting
// session and the verifier's clock in Unix seconds.
type Expect struct {
	Issuer, ClientID, Group, Nonce string
	Now                            uint64
}

// Claims are the claims of a verified token that callers use.
type Claims struct {
	Subject  string
	IssuedAt uint64
	Expiry   uint64
}

// refuse returns a refusal of ErrToken with a fixed reason (never token content).
func refuse(reason string) error { return &Refusal{Kind: ErrToken, Reason: reason} }

// Verify checks a compact JWS ID token against a key set and the expectations of IP-10: shape and size, header,
// signature (before any claim is read), issuer, audience, authorized party, times, nonce, subject and group. Every
// failure is ErrToken with a reason, except a kid outside the set (ErrUnknownKey).
func Verify(raw string, keys *KeySet, x Expect) (*Claims, error) {
	j, err := ParseJWS(raw)
	if err != nil {
		return nil, err
	}
	key, ok := keys.Key(j.Kid)
	if !ok {
		return nil, ErrUnknownKey
	}
	if err := j.Verify(key); err != nil {
		return nil, err
	}
	claims, err := JSONObject(j.Payload)
	if err != nil {
		return nil, refuse("payload")
	}
	if err := x.party(claims); err != nil {
		return nil, err
	}
	c, err := x.times(claims)
	if err != nil {
		return nil, err
	}
	if err := x.binding(claims, c); err != nil {
		return nil, err
	}
	return c, nil
}

// JWS is a compact JWS whose shape and header passed the checks that IP-10 and 22 BR-15, BR-16 share; its
// signature is not verified yet and its payload is untrusted until Verify succeeded.
type JWS struct {
	// Alg is RS256 or ES256; Kid the key id, 1 to 256 bytes.
	Alg, Kid string
	// Payload is the decoded payload (at most MaxPayload bytes).
	Payload []byte

	signature []byte
	input     []byte
}

// ParseJWS checks the shape and header of a compact JWS (IP-10, 22 BR-15, BR-16): at most MaxToken bytes, exactly
// three segments of strict unpadded base64url (only the alphabet, no padding, no non-zero trailing bits) that decode
// to at most MaxHeader, MaxPayload and MaxSignature bytes; a strict JSON header with only alg, kid, typ and x5t; alg
// RS256 or ES256; kid a string of 1 to 256 bytes; typ absent or "JWT". Every failure is a *Refusal of ErrToken.
func ParseJWS(raw string) (*JWS, error) {
	parts, err := split(raw)
	if err != nil {
		return nil, err
	}
	alg, kid, err := header(parts[0])
	if err != nil {
		return nil, err
	}
	return &JWS{Alg: alg, Kid: kid, Payload: parts[1], signature: parts[2],
		input: []byte(raw[:strings.LastIndexByte(raw, '.')])}, nil
}

// SigningInput returns the ASCII bytes header "." payload (the input of the signature and of 22 BR-22's replay key).
func (j *JWS) SigningInput() []byte { return j.input }

// Verify verifies the signature with key, whose algorithm must be the header's (no key confusion, IP-10, 22 BR-17).
// A failure is the refusal "signature".
func (j *JWS) Verify(key *crypto.JWKKey) error {
	if key.VerifyJWS(j.Alg, j.input, j.signature) != nil {
		return refuse("signature")
	}
	return nil
}

// segmentLimits are the bounds of the decoded header, payload and signature.
var segmentLimits = [3]int{MaxHeader, MaxPayload, MaxSignature}

// split checks the size and shape and returns the decoded header, payload and signature.
func split(raw string) ([3][]byte, error) {
	var out [3][]byte
	if len(raw) > MaxToken {
		return out, refuse("too large")
	}
	segs := strings.Split(raw, ".")
	if len(segs) != 3 {
		return out, refuse("shape")
	}
	for i, s := range segs {
		b, err := segment(s, segmentLimits[i])
		if err != nil {
			return out, err
		}
		out[i] = b
	}
	return out, nil
}

// segment decodes one segment strictly to at most limit bytes.
func segment(s string, limit int) ([]byte, error) {
	if !inAlphabet(s, b64url) {
		return nil, refuse("encoding")
	}
	if base64.RawURLEncoding.DecodedLen(len(s)) > limit {
		return nil, refuse("segment too large")
	}
	b, err := decodeSegment(s)
	if err != nil {
		return nil, refuse("encoding")
	}
	return b, nil
}

// header checks the header and returns alg and kid.
func header(b []byte) (alg, kid string, err error) {
	m, err := JSONObject(b)
	if err != nil {
		return "", "", refuse("header")
	}
	for k := range m {
		if !headerMembers[k] {
			return "", "", refuse("header member")
		}
	}
	alg, _ = JSONString(m["alg"])
	if !slices.Contains(algorithms, alg) { // absent or not a string included
		return "", "", refuse("algorithm")
	}
	kid, _ = JSONString(m["kid"])
	if kid == "" { // absent or not a string included
		return "", "", refuse("kid")
	}
	if len(kid) > maxKid {
		return "", "", refuse("kid")
	}
	if t, present := m["typ"]; present {
		if s, _ := JSONString(t); s != "JWT" {
			return "", "", refuse("typ")
		}
	}
	return alg, kid, nil
}

// Audience reports whether the aud claim raw is want as a string or as the only element of an array (IP-10,
// 22 BR-18). An empty want or audience never matches.
func Audience(raw json.RawMessage, want string) bool {
	a, ok := JSONString(raw)
	if !ok {
		list, _ := stringList(raw, 1) // not an array of strings, or more than one: nil
		if len(list) == 0 {
			return false
		}
		a = list[0]
	}
	if a == "" {
		return false
	}
	return a == want
}

// Times checks the time claims that IP-10 and 22 BR-19 share at the verifier's clock now (Unix seconds), with the
// skew Skew: exp and iat are required integers (JSONInteger), now < exp + Skew, iat ≤ now + Skew, iat < exp, and
// nbf is absent or an integer ≤ now + Skew. It returns iat and exp; a failure is a *Refusal of ErrToken.
func Times(c map[string]json.RawMessage, now uint64) (iat, exp uint64, err error) {
	exp, ok := JSONInteger(c["exp"])
	if !ok {
		return 0, 0, refuse("exp")
	}
	iat, ok = JSONInteger(c["iat"])
	if !ok {
		return 0, 0, refuse("iat")
	}
	if now >= exp+Skew {
		return 0, 0, refuse("expired")
	}
	if iat > now+Skew {
		return 0, 0, refuse("issued in the future")
	}
	if iat >= exp {
		return 0, 0, refuse("iat after exp")
	}
	if raw, present := c["nbf"]; present {
		nbf, ok := JSONInteger(raw)
		if !ok {
			return 0, 0, refuse("nbf")
		}
		if nbf > now+Skew {
			return 0, 0, refuse("not yet valid")
		}
	}
	return iat, exp, nil
}

// party checks iss, aud and azp.
func (x Expect) party(c map[string]json.RawMessage) error {
	iss, _ := JSONString(c["iss"])
	if iss == "" {
		return refuse("iss")
	}
	if iss != x.Issuer {
		return refuse("iss")
	}
	if !Audience(c["aud"], x.ClientID) {
		return refuse("aud")
	}
	if raw, present := c["azp"]; present {
		if azp, _ := JSONString(raw); azp != x.ClientID {
			return refuse("azp")
		}
	}
	return nil
}

// times checks the shared time claims (Times) and that the token was issued at most MaxIssuedAge seconds ago.
func (x Expect) times(c map[string]json.RawMessage) (*Claims, error) {
	iat, exp, err := Times(c, x.Now)
	if err != nil {
		return nil, err
	}
	if iat+MaxIssuedAge < x.Now {
		return nil, refuse("issued too long ago")
	}
	return &Claims{IssuedAt: iat, Expiry: exp}, nil
}

// binding checks nonce, sub and the group and sets the subject.
func (x Expect) binding(c map[string]json.RawMessage, out *Claims) error {
	nonce, _ := JSONString(c["nonce"])
	if nonce == "" {
		return refuse("nonce")
	}
	if nonce != x.Nonce {
		return refuse("nonce")
	}
	sub, _ := JSONString(c["sub"])
	if sub == "" {
		return refuse("sub")
	}
	if len(sub) > MaxText {
		return refuse("sub")
	}
	out.Subject = sub
	if x.Group == "" {
		return nil
	}
	groups, _ := stringList(c["groups"], maxGroups)
	if !slices.Contains(groups, x.Group) {
		return refuse("group")
	}
	return nil
}
