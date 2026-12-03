package oidc

import (
	"net/url"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
)

// The claimed https redirect of a mobile app (spec/24 IP-8b, RFC 8252 §7.2): the IdP redirects to an https URL that
// the platform hands to the app. Any other app can send the app a URL of the same form, so the callback is checked
// here before its code is used.

// MaxCallback bounds a callback URL in bytes (IP-8b).
const MaxCallback = 8 << 10

// Errors of a callback (IP-8b).
const (
	// ErrCallback: a callback that is not one of this login: another target, not strictly parsed, a missing or
	// repeated parameter, another state or no code.
	ErrCallback Error = "oidc: invalid callback"
	// ErrDenied: the IdP redirected back with an error for this login (state checked).
	ErrDenied Error = "oidc: the IdP refused the login"
)

// CheckRedirect checks a claimed redirect URI (IP-8b): an https URL of at most 255 printable ASCII bytes with a host
// and a path other than "/", without user info, query or fragment.
func CheckRedirect(s string) error {
	if len(s) > MaxText {
		return ErrPolicy
	}
	if err := checkURL(s, false); err != nil {
		return err
	}
	u, _ := url.Parse(s) // parsed by checkURL
	if u.Path == "" {
		return ErrPolicy
	}
	if u.Path == "/" {
		return ErrPolicy
	}
	return nil
}

// ParseCallback checks a callback URL against the redirect URI of the login (checked with CheckRedirect) and its
// state, and returns the authorization code (IP-8b): at most MaxCallback bytes of printable ASCII, exactly the
// redirect URI followed by "?" and a query without a fragment, a query that parses strictly, state exactly once and
// equal to the login's (constant time), then error absent (else ErrDenied) and code exactly once and not empty.
// State is checked before error, so a callback without the login's state cannot end the login.
func ParseCallback(redirect, callback, state string) (string, error) {
	if len(callback) > MaxCallback {
		return "", ErrCallback
	}
	if !inAlphabet(callback, printable) {
		return "", ErrCallback
	}
	query, ok := strings.CutPrefix(callback, redirect+"?")
	if !ok {
		return "", ErrCallback
	}
	if strings.Contains(query, "#") {
		return "", ErrCallback
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return "", ErrCallback
	}
	got, ok := single(q, "state")
	if !ok {
		return "", ErrCallback
	}
	if !crypto.EqualCode(got, state) {
		return "", ErrCallback
	}
	if q.Has("error") {
		return "", ErrDenied
	}
	code, ok := single(q, "code")
	if !ok {
		return "", ErrCallback
	}
	if code == "" {
		return "", ErrCallback
	}
	return code, nil
}

// single returns the value of a parameter that occurs exactly once.
func single(q url.Values, name string) (string, bool) {
	v := q[name]
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}
