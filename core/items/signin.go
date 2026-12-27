package items

import (
	"slices"
	"strings"
)

// Kinds of a SignIn (spec 04 IT-16).
const (
	SignInSecurityKey = "security-key" // a security key as second factor
	SignInPasskey     = "passkey"      // a passkey outside this item, instead of the password
	SignInTOTP        = "totp"         // one-time codes from outside this item
	SignInPush        = "push"         // a confirmation in an app
	SignInPhone       = "phone"        // a code by text message or call
	SignInEmail       = "email"
	SignInCodes       = "codes" // printed or stored recovery codes
	SignInOther       = "other"
)

// SignInKinds are the kinds in the order that clients offer them.
var SignInKinds = []string{SignInSecurityKey, SignInPasskey, SignInTOTP, SignInPush, SignInPhone, SignInEmail, SignInCodes,
	SignInOther}

// SignIn documents a way to sign in to the account of a login item that is outside the item: what it is and where it is,
// as the user names the place ("YubiKey A"). It is display data only and holds nothing that signs in.
type SignIn struct {
	redacted `cbor:"-"`
	Kind     string `cbor:"kind"`
	Where    string `cbor:"where,omitempty"`
}

// SamePlace reports whether two names are the same place: "yubikey a" is "YubiKey A".
func SamePlace(a, b string) bool { return strings.EqualFold(a, b) }

// Same reports whether two ways are of the same kind in the same place.
func (w SignIn) Same(o SignIn) bool { return w.Kind == o.Kind && SamePlace(w.Where, o.Where) }

// signInOK checks the list of ways: known kinds, no way twice.
func signInOK(list []SignIn) bool {
	if len(list) > MaxSignIn {
		return false
	}
	for i, w := range list {
		if !contains(SignInKinds, w.Kind) {
			return false
		}
		if !textOK(w.Where, MaxSignInWhere) {
			return false
		}
		if slices.Contains(list[:i], w) {
			return false
		}
	}
	return true
}

// signInChanges compares two lists of ways as sets.
func signInChanges(old, cur []SignIn) []Change {
	var out []Change
	for _, w := range old {
		if !slices.Contains(cur, w) {
			out = append(out, Change{Path: "signin:" + w.Kind, Kind: Removed, Old: w.Where})
		}
	}
	for _, w := range cur {
		if !slices.Contains(old, w) {
			out = append(out, Change{Path: "signin:" + w.Kind, Kind: Added, New: w.Where})
		}
	}
	return out
}
