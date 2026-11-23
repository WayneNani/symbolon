// Package text validates text values of signed, hashed, MACed or AD structures (spec 01 §12 EN-4, decision OI-22):
// every such value must be valid UTF-8 and already in Unicode NFC. Verifiers reject other text and never
// normalise it; writers normalise user input before encoding.
//
// Errors: CheckNFC and NFC return ErrNotNFC.
package text

import (
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Error is the type of the sentinel errors of this package. Messages never contain the checked text.
type Error string

// Error implements the error interface.
func (e Error) Error() string { return string(e) }

// ErrNotNFC reports text that is not valid UTF-8 or not in Unicode NFC (EN-4).
const ErrNotNFC Error = "text: not valid UTF-8 in NFC"

// CheckNFC returns nil if s is valid UTF-8 and in NFC, else ErrNotNFC. The empty string is valid.
func CheckNFC(s string) error {
	if !utf8.ValidString(s) {
		return ErrNotNFC
	}
	if !norm.NFC.IsNormalString(s) {
		return ErrNotNFC
	}
	return nil
}

// NFC returns s normalised to Unicode NFC, for writers that encode user input (EN-4: writers normalise, verifiers
// reject). Invalid UTF-8 is rejected with ErrNotNFC instead of being repaired.
func NFC(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", ErrNotNFC
	}
	return norm.NFC.String(s), nil
}
