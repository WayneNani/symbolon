package agent

import (
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// Confirmation code (23 AG-27): a short text that the agent side shows where the human watches the agent and the
// device shows in the approval dialog, both computed from the request_hash of the same request. The human compares
// them to tell which of several concurrent sessions of one agent identity asked. It is a comparison aid, not an
// authenticator: the binding of a decision to the request shown is request_hash itself (AG-10).
const (
	// confirmLabel separates the code's hash from every other use of request_hash (01 §13).
	confirmLabel = "agent-confirm-code"
	// confirmBits is the number of hash bits in a code: 8 Crockford Base32 symbols of 5 bits.
	confirmBits = 40
	// confirmGroup is the number of symbols per group of the text form.
	confirmGroup = 4
)

// crockford is the Crockford Base32 alphabet of fingerprints and codes (01 §10, §11).
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// ConfirmCode returns the confirmation code of a request_hash (AG-27): the first 40 bits of
// H(LABEL("agent-confirm-code") ‖ request_hash) in Crockford Base32, 8 symbols shown as two groups of 4 joined by
// '-' (for example "K7F3-QX9M").
func ConfirmCode(requestHash logs.Hash) string {
	h := crypto.Hash(crypto.Label(confirmLabel), requestHash[:])
	var v uint64
	for _, b := range h[:confirmBits/8] {
		v = v<<8 | uint64(b)
	}
	out := make([]byte, 0, confirmBits/5+1)
	for j := range confirmBits / 5 {
		if j == confirmGroup {
			out = append(out, '-')
		}
		out = append(out, crockford[v>>(confirmBits-5-5*j)&31])
	}
	return string(out)
}

// ConfirmCode returns the confirmation code of the request (AG-27): ConfirmCode(r.Hash()).
func (r *Request) ConfirmCode() string { return ConfirmCode(r.Hash()) }

// Fingerprint returns the fingerprint of the agent bundle the record pins (AG-10): crypto.Fingerprint of the
// record's kid, the text the human compared at the registration (AG-1) and that `symbolon machine init` printed on
// the agent's host.
func (f Found) Fingerprint() string {
	var k crypto.Kid
	copy(k[:], f.Record.Kid) // 32 bytes in every decoded record
	return crypto.Fingerprint(k)
}
