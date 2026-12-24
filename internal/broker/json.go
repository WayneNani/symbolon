package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/oidc"
)

// The broker reads every JSON document with the strict reader of core/oidc (OI-254): duplicate member names (also
// under case folding), nesting deeper than 16 levels and trailing data are refused.

// errJSON is the cause of a document that is not strict JSON or does not fit its type (wrapped into the caller's
// error).
var errJSON = errors.New("not strict JSON")

// lowerNames is the name rule of the broker's own documents (policy, configuration, requests, the issuing
// responses): every member name consists of [a-z0-9_], except inside an inline JWK set (BR-21), which keeps the
// member names of RFC 7517 ("x5t#S256"), and inside the resources of a Cloudflare policy
// ("com.cloudflare.api.account.zone.<id>").
func lowerNames(k string) (bool, oidc.NameRule) {
	if !lowerName(k) {
		return false, nil
	}
	if k == "jwks" {
		return true, nil
	}
	if k == "resources" {
		return true, nil // the resource keys of a Cloudflare policy (BR-38), checked by tokens.CheckCloudflarePolicies
	}
	return true, lowerNames
}

// fromOIDC returns the broker's sentinel kind with the reason of a refusal of core/oidc. Every error that
// oidc.ParseJWS, oidc.Times and oidc.ParseKeySet return is an *oidc.Refusal.
func fromOIDC(kind Error, err error) error {
	var r *oidc.Refusal
	_ = errors.As(err, &r)
	return fmt.Errorf("%w: %s", kind, r.Reason)
}

// Alphabets of names (single-condition checks, docs/engineering.md testing standard 5).
const (
	lowerAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789_"
	upperAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
	alnumAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	nameAlphabet  = alnumAlphabet + "._-"
	// b64urlAlphabet is the alphabet of unpadded base64url.
	b64urlAlphabet = alnumAlphabet + "-_"
)

// lowerName reports whether k is non-empty and consists of [a-z0-9_].
func lowerName(k string) bool {
	return inAlphabet(k, lowerAlphabet)
}

// inAlphabet reports whether s is non-empty and every byte of it is in alphabet.
func inAlphabet(s, alphabet string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// decodeStrict decodes a document with lower-case member names (lowerNames) into v, rejecting unknown fields.
func decodeStrict(b []byte, v any) error {
	if oidc.CheckJSON(b, lowerNames) != nil {
		return errJSON
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errJSON
	}
	return nil
}
