package oidc

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Limits and clock tolerances of IP-10.
const (
	// MaxToken bounds a compact ID token.
	MaxToken = 8 << 10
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

// refuse wraps ErrToken with a fixed reason (never token content).
func refuse(reason string) error { return fmt.Errorf("%w: %s", ErrToken, reason) }

// Verify checks a compact JWS ID token against a key set and the expectations of IP-10: shape and size, header,
// signature (before any claim is read), issuer, audience, authorized party, times, nonce, subject and group. Every
// failure is ErrToken with a reason, except a kid outside the set (ErrUnknownKey).
func Verify(raw string, keys *KeySet, x Expect) (*Claims, error) {
	parts, err := split(raw)
	if err != nil {
		return nil, err
	}
	alg, kid, err := header(parts[0])
	if err != nil {
		return nil, err
	}
	key, ok := keys.keys[kid]
	if !ok {
		return nil, ErrUnknownKey
	}
	input := []byte(raw[:strings.LastIndexByte(raw, '.')])
	if key.VerifyJWS(alg, input, parts[2]) != nil {
		return nil, refuse("signature")
	}
	claims, err := object(parts[1])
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
		b, err := decodeSegment(s)
		if err != nil {
			return out, refuse("encoding")
		}
		out[i] = b
	}
	return out, nil
}

// header checks the header and returns alg and kid.
func header(b []byte) (alg, kid string, err error) {
	m, err := object(b)
	if err != nil {
		return "", "", refuse("header")
	}
	for k := range m {
		if !headerMembers[k] {
			return "", "", refuse("header member")
		}
	}
	alg, _ = str(m["alg"])
	if !slices.Contains(algorithms, alg) {
		return "", "", refuse("algorithm")
	}
	kid, _ = str(m["kid"])
	if kid == "" { // absent or not a string included
		return "", "", refuse("kid")
	}
	if t, present := m["typ"]; present {
		if s, _ := str(t); s != "JWT" {
			return "", "", refuse("typ")
		}
	}
	return alg, kid, nil
}

// party checks iss, aud and azp.
func (x Expect) party(c map[string]json.RawMessage) error {
	iss, _ := str(c["iss"])
	if iss == "" {
		return refuse("iss")
	}
	if iss != x.Issuer {
		return refuse("iss")
	}
	if err := x.audience(c["aud"]); err != nil {
		return err
	}
	if raw, present := c["azp"]; present {
		if azp, _ := str(raw); azp != x.ClientID {
			return refuse("azp")
		}
	}
	return nil
}

// audience accepts the client id as a string or as the only element of an array.
func (x Expect) audience(raw json.RawMessage) error {
	if a, ok := str(raw); ok {
		return x.oneAudience(a)
	}
	list, _ := stringList(raw, 1) // not an array of strings, or more than one: nil
	if len(list) == 0 {
		return refuse("aud")
	}
	return x.oneAudience(list[0])
}

func (x Expect) oneAudience(a string) error {
	if a == "" {
		return refuse("aud")
	}
	if a != x.ClientID {
		return refuse("aud")
	}
	return nil
}

// times checks exp, iat and nbf and returns the claims with them.
func (x Expect) times(c map[string]json.RawMessage) (*Claims, error) {
	exp, ok := integer(c["exp"])
	if !ok {
		return nil, refuse("exp")
	}
	iat, ok := integer(c["iat"])
	if !ok {
		return nil, refuse("iat")
	}
	if x.Now >= exp+Skew {
		return nil, refuse("expired")
	}
	if iat > x.Now+Skew {
		return nil, refuse("issued in the future")
	}
	if iat+MaxIssuedAge < x.Now {
		return nil, refuse("issued too long ago")
	}
	if iat >= exp {
		return nil, refuse("iat after exp")
	}
	if raw, present := c["nbf"]; present {
		nbf, ok := integer(raw)
		if !ok {
			return nil, refuse("nbf")
		}
		if nbf > x.Now+Skew {
			return nil, refuse("not yet valid")
		}
	}
	return &Claims{IssuedAt: iat, Expiry: exp}, nil
}

// binding checks nonce, sub and the group and sets the subject.
func (x Expect) binding(c map[string]json.RawMessage, out *Claims) error {
	nonce, _ := str(c["nonce"])
	if nonce == "" {
		return refuse("nonce")
	}
	if nonce != x.Nonce {
		return refuse("nonce")
	}
	sub, _ := str(c["sub"])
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
