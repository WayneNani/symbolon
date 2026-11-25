package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// Limits of BR-15 and the clock skew of BR-19.
const (
	MaxToken        = 8 << 10
	maxHeader       = 1 << 10
	maxPayload      = 6 << 10
	maxSignature    = 1 << 10
	maxKid          = 256
	maxClaimValue   = 1 << 10
	Skew            = 60 * time.Second
	b64urlAlphabet  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	maxIntegerDigit = 16
)

// headerMembers are the only members a token header may have (BR-16).
var headerMembers = map[string]bool{"alg": true, "kid": true, "typ": true, "x5t": true}

// KeyLookup returns the verification key with kid of an issuer (BR-17, BR-20, BR-21). An unknown kid is ErrToken;
// an issuer without a usable key set is ErrUnavailable.
type KeyLookup interface {
	Key(ctx context.Context, iss *Issuer, kid string) (*crypto.JWKKey, error)
}

// Verifier checks ID tokens against the issuers and the audience of a policy (BR-15…BR-21). It does not consult
// the replay cache; the caller inserts Token.Replay after the role matched (BR-22).
type Verifier struct {
	Audience string
	Issuers  []*Issuer
	Keys     KeyLookup
	Now      func() time.Time
	// Start is the process start: tokens issued before Start + Skew are rejected (restart fence, BR-19).
	Start time.Time
}

// Token is a verified ID token.
type Token struct {
	Issuer *Issuer
	Claims map[string]json.RawMessage
	// Replay is SHA-256 of the signing input (BR-22).
	Replay [32]byte
	// Exp is the token's expiry; the replay cache keeps the token until Exp + Skew.
	Exp time.Time
}

// reject wraps ErrToken with a fixed reason for the audit log (never token content).
func reject(reason string) error { return fmt.Errorf("%w: %s", ErrToken, reason) }

// Verify checks a compact JWS ID token (BR-15…BR-19). Every failure is ErrToken with a reason, except a missing
// key set (ErrUnavailable).
func (v *Verifier) Verify(ctx context.Context, raw string) (*Token, error) {
	parts, err := split(raw)
	if err != nil {
		return nil, err
	}
	alg, kid, err := header(parts[0])
	if err != nil {
		return nil, err
	}
	claims, err := decodeObject(parts[1])
	if err != nil {
		return nil, reject("payload")
	}
	iss, err := v.issuer(claims)
	if err != nil {
		return nil, err
	}
	if !contains(iss.Algorithms, alg) {
		return nil, reject("algorithm not allowed for the issuer")
	}
	key, err := v.Keys.Key(ctx, iss, kid)
	if err != nil {
		return nil, err
	}
	input := []byte(raw[:strings.LastIndexByte(raw, '.')])
	if key.VerifyJWS(alg, input, parts[2]) != nil {
		return nil, reject("signature")
	}
	if err := v.audience(claims["aud"]); err != nil {
		return nil, err
	}
	exp, err := v.times(iss, claims)
	if err != nil {
		return nil, err
	}
	return &Token{Issuer: iss, Claims: claims, Replay: sha256.Sum256(input), Exp: exp}, nil
}

// split checks the shape of BR-15 and returns the decoded header, payload and signature.
func split(raw string) ([3][]byte, error) {
	var out [3][]byte
	if len(raw) > MaxToken {
		return out, reject("too large")
	}
	segs := strings.Split(raw, ".")
	if len(segs) != 3 {
		return out, reject("shape")
	}
	limits := [3]int{maxHeader, maxPayload, maxSignature}
	for i, s := range segs {
		b, err := decodeSegment(s, limits[i])
		if err != nil {
			return out, err
		}
		out[i] = b
	}
	return out, nil
}

// decodeSegment decodes one unpadded base64url segment strictly (only the alphabet, no newlines, no padding, no
// non-zero trailing bits) of at most limit decoded bytes.
func decodeSegment(s string, limit int) ([]byte, error) {
	if !inAlphabet(s, b64urlAlphabet) {
		return nil, reject("encoding")
	}
	if base64.RawURLEncoding.DecodedLen(len(s)) > limit {
		return nil, reject("segment too large")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, reject("encoding")
	}
	return b, nil
}

// header checks the header of BR-16 and returns alg and kid.
func header(b []byte) (alg, kid string, err error) {
	m, err := decodeObject(b)
	if err != nil {
		return "", "", reject("header")
	}
	for k := range m {
		if !headerMembers[k] {
			return "", "", reject("header member")
		}
	}
	alg, ok := jsonString(m["alg"])
	if !ok {
		return "", "", reject("header alg")
	}
	if !contains([]string{crypto.JWSAlgRS256, crypto.JWSAlgES256}, alg) {
		return "", "", reject("algorithm")
	}
	kid, _ = jsonString(m["kid"])
	if kid == "" { // absent or not a string included
		return "", "", reject("header kid")
	}
	if len(kid) > maxKid {
		return "", "", reject("header kid")
	}
	if err := typ(m); err != nil {
		return "", "", err
	}
	return alg, kid, nil
}

// typ accepts an absent typ or "JWT".
func typ(m map[string]json.RawMessage) error {
	raw, present := m["typ"]
	if !present {
		return nil
	}
	if t, _ := jsonString(raw); t != "JWT" {
		return reject("header typ")
	}
	return nil
}

// issuer returns the configured issuer whose URL equals the token's iss (BR-17).
func (v *Verifier) issuer(claims map[string]json.RawMessage) (*Issuer, error) {
	iss, ok := jsonString(claims["iss"])
	if !ok {
		return nil, reject("iss")
	}
	for _, i := range v.Issuers {
		if i.URL == iss {
			return i, nil
		}
	}
	return nil, reject("unknown issuer")
}

// audience accepts the policy's audience as a string or as the only element of an array (BR-18).
func (v *Verifier) audience(raw json.RawMessage) error {
	if a, ok := jsonString(raw); ok {
		return v.oneAudience(a)
	}
	var list []json.RawMessage
	_ = json.Unmarshal(raw, &list) // anything but an array leaves list empty
	if len(list) != 1 {
		return reject("aud")
	}
	a, _ := jsonString(list[0]) // not a string: "", never the policy's audience (BR-9)
	return v.oneAudience(a)
}

func (v *Verifier) oneAudience(a string) error {
	if a != v.Audience {
		return reject("aud")
	}
	return nil
}

// times checks exp, iat and nbf (BR-19) and returns the expiry.
func (v *Verifier) times(iss *Issuer, claims map[string]json.RawMessage) (time.Time, error) {
	exp, ok := jsonInt(claims["exp"])
	if !ok {
		return time.Time{}, reject("exp")
	}
	iat, ok := jsonInt(claims["iat"])
	if !ok {
		return time.Time{}, reject("iat")
	}
	now := v.Now()
	skew := int64(Skew / time.Second)
	if now.Unix() >= exp+skew {
		return time.Time{}, reject("expired")
	}
	if iat > now.Unix()+skew {
		return time.Time{}, reject("issued in the future")
	}
	if iat >= exp {
		return time.Time{}, reject("iat after exp")
	}
	if exp-iat > int64(iss.MaxLifetime/time.Second) {
		return time.Time{}, reject("lifetime")
	}
	if iat < v.Start.Unix()+skew {
		return time.Time{}, reject("issued before the restart fence")
	}
	if err := notBefore(claims, now.Unix()+skew); err != nil {
		return time.Time{}, err
	}
	return time.Unix(exp, 0), nil
}

// notBefore accepts an absent nbf or one at most limit.
func notBefore(claims map[string]json.RawMessage, limit int64) error {
	raw, present := claims["nbf"]
	if !present {
		return nil
	}
	nbf, ok := jsonInt(raw)
	if !ok {
		return reject("nbf")
	}
	if nbf > limit {
		return reject("not yet valid")
	}
	return nil
}

// jsonString decodes a JSON string; ok is false for anything else (absent included).
func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if !bytes.HasPrefix(raw, []byte(`"`)) {
		return "", false
	}
	_ = json.Unmarshal(raw, &s) // raw is a member of a document checkJSON accepted: a valid JSON string
	return s, true
}

// jsonInt decodes a non-negative JSON integer of at most 16 digits (no sign, fraction or exponent).
func jsonInt(raw json.RawMessage) (int64, bool) {
	s := string(raw)
	if !inAlphabet(s, "0123456789") {
		return 0, false
	}
	if len(s) > maxIntegerDigit {
		return 0, false
	}
	n, _ := strconv.ParseInt(s, 10, 64) // 16 digits always fit
	return n, true
}

// ClaimText returns the text a claim pattern is matched against (BR-14): a string's value, an integer's digits,
// "true" or "false"; ok is false for other types, an absent claim and values longer than 1024 bytes.
func ClaimText(raw json.RawMessage) (string, bool) {
	t, ok := claimText(raw)
	if !ok {
		return "", false
	}
	if len(t) > maxClaimValue {
		return "", false
	}
	return t, true
}

func claimText(raw json.RawMessage) (string, bool) {
	if s, ok := jsonString(raw); ok {
		return s, true
	}
	if _, ok := jsonInt(raw); ok {
		return string(raw), true
	}
	switch string(raw) {
	case "true", "false":
		return string(raw), true
	}
	return "", false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// IsTokenError reports whether err is a token rejection (for the audit reason).
func IsTokenError(err error) bool { return errors.Is(err, ErrToken) }
