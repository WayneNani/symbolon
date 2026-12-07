// Package rpid checks WebAuthn relying party ids (spec/02 §13). Every Symbolon passkey of an account is scoped to
// the account's RP ID: the project default "symbolon.space" or a per-deployment id that the user chose when the
// account was created (RI-1…RI-4). Clients pin it per account and never take it from the server; the server
// verifies assertions for its configured one.
//
// Check accepts only a lowercase ASCII host name with at least two labels: no scheme, port, path, trailing dot or IP
// literal. It cannot tell a registrable domain from a public suffix ("co.uk"): the public suffix list is not a
// dependency of the project (docs/entscheidungen.md, 2026-11-25), and an authenticator refuses such an RP ID for
// any real origin anyway.
package rpid

import (
	"fmt"
	"strings"
)

// Error is the type of the sentinel errors of this package.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// ErrInvalid reports an RP ID that is not a lowercase ASCII host name of at least two labels (RI-1).
const ErrInvalid Error = "rpid: not a lowercase host name with at least two labels"

// ErrMismatch reports a server configured for another RP ID than the one the user gave for the account (RI-8).
const ErrMismatch Error = "rpid: the server uses another RP ID"

// Default is the project RP ID (review H5). An account without a pinned RP ID uses it.
const Default = "symbolon.space"

// Limits of a host name (RFC 1035 §2.3.4).
const (
	maxName  = 253
	maxLabel = 63
)

// Check returns nil if id is a valid RP ID (RI-1): at most 253 bytes, at least two dot-separated labels of 1…63
// bytes from a–z, 0–9 and "-", no label starting or ending with "-", and a last label that is not all digits (no
// IPv4 literal; IPv6 literals and ports fail the character set).
func Check(id string) error {
	if len(id) > maxName {
		return ErrInvalid
	}
	labels := strings.Split(id, ".")
	if len(labels) < 2 {
		return ErrInvalid
	}
	for _, l := range labels {
		if err := checkLabel(l); err != nil {
			return err
		}
	}
	if digits(labels[len(labels)-1]) {
		return ErrInvalid
	}
	return nil
}

// checkLabel checks one label: 1…63 bytes of a–z, 0–9 and "-", not starting or ending with "-".
func checkLabel(l string) error {
	if len(l) == 0 {
		return ErrInvalid
	}
	if len(l) > maxLabel {
		return ErrInvalid
	}
	if strings.HasPrefix(l, "-") {
		return ErrInvalid
	}
	if strings.HasSuffix(l, "-") {
		return ErrInvalid
	}
	for _, c := range []byte(l) {
		if !allowed(c) {
			return ErrInvalid
		}
	}
	return nil
}

// allowed reports whether c may appear in a label.
func allowed(c byte) bool {
	if c == '-' {
		return true
	}
	if isDigit(c) {
		return true
	}
	if c < 'a' {
		return false
	}
	return c <= 'z'
}

func isDigit(c byte) bool {
	if c < '0' {
		return false
	}
	return c <= '9'
}

// digits reports whether the label consists of digits only.
func digits(l string) bool { return strings.TrimLeft(l, "0123456789") == "" }

// MatchServer compares the RP ID a server reports before an account exists (GetRelyingParty, RI-8) with own, the
// RP ID the user gave for the account. Equal is nil; a reported value that is no valid RP ID is ErrInvalid (it is not
// shown); another valid one is ErrMismatch naming both. The server's value is only compared, never adopted (RI-2).
func MatchServer(own, served string) error {
	if served == own {
		return nil
	}
	if Check(served) != nil {
		return fmt.Errorf("%w: the server reports no valid RP ID", ErrInvalid)
	}
	return fmt.Errorf("%w: the server uses %s, this account %s", ErrMismatch, served, own)
}

// Origin returns the web origin of an RP ID, "https://" + id: the origin native clients put into the client data
// (05 SK-1) and the server's default allowed origin.
func Origin(id string) string { return "https://" + id }
