package broker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/oidc"
)

// Limits of BR-15 and the clock skew of BR-19 (core/oidc holds the shared checks, OI-254).
const (
	MaxToken      = oidc.MaxToken
	maxClaimValue = 1 << 10
	Skew          = oidc.Skew * time.Second
)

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

// Verify checks a compact JWS ID token (BR-15…BR-19). Shape, header, signature, audience and the shared time
// rules are those of core/oidc (oidc.ParseJWS, oidc.Audience, oidc.Times). Every failure is ErrToken with a reason,
// except a missing key set (ErrUnavailable).
func (v *Verifier) Verify(ctx context.Context, raw string) (*Token, error) {
	j, err := oidc.ParseJWS(raw)
	if err != nil {
		return nil, fromOIDC(ErrToken, err)
	}
	claims, err := oidc.JSONObject(j.Payload)
	if err != nil {
		return nil, reject("payload")
	}
	iss, err := v.issuer(claims)
	if err != nil {
		return nil, err
	}
	if !contains(iss.Algorithms, j.Alg) {
		return nil, reject("algorithm not allowed for the issuer")
	}
	key, err := v.Keys.Key(ctx, iss, j.Kid)
	if err != nil {
		return nil, err
	}
	if j.Verify(key) != nil {
		return nil, reject("signature")
	}
	if !oidc.Audience(claims["aud"], v.Audience) {
		return nil, reject("aud")
	}
	exp, err := v.times(iss, claims)
	if err != nil {
		return nil, err
	}
	return &Token{Issuer: iss, Claims: claims, Replay: sha256.Sum256(j.SigningInput()), Exp: exp}, nil
}

// issuer returns the configured issuer whose URL equals the token's iss (BR-17).
func (v *Verifier) issuer(claims map[string]json.RawMessage) (*Issuer, error) {
	iss, ok := oidc.JSONString(claims["iss"])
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

// times checks the time claims (BR-19): the rules shared with core/oidc (oidc.Times: exp, iat, nbf with the skew),
// then exp − iat ≤ the issuer's max_lifetime and the restart fence iat ≥ start + skew. It returns the expiry.
func (v *Verifier) times(iss *Issuer, claims map[string]json.RawMessage) (time.Time, error) {
	iat, exp, err := oidc.Times(claims, unix(v.Now()))
	if err != nil {
		return time.Time{}, fromOIDC(ErrToken, err)
	}
	if exp-iat > uint64(iss.MaxLifetime/time.Second) { //nolint:gosec // G115: a validated, positive lifetime
		return time.Time{}, reject("lifetime")
	}
	if iat < unix(v.Start)+oidc.Skew {
		return time.Time{}, reject("issued before the restart fence")
	}
	return time.Unix(int64(exp), 0), nil //nolint:gosec // G115: at most 16 digits
}

// unix returns t in Unix seconds, 0 for a time before 1970.
func unix(t time.Time) uint64 {
	return uint64(max(t.Unix(), 0)) //nolint:gosec // G115: not negative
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
	if s, ok := oidc.JSONString(raw); ok {
		return s, true
	}
	if _, ok := oidc.JSONInteger(raw); ok {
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
