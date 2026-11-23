package auth

import (
	"errors"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// LabelDeletion is the signature label of an account-deletion request (spec/05 §15.1 AD-1, spec/01 §13).
const LabelDeletion = "account-delete"

// ErrDeletion is a deletion-request signature that does not verify.
var ErrDeletion = errors.New("auth: deletion signature invalid")

// deletion is the message an account-deletion signature covers (AD-1). server is the server's public origin, so a
// signature for one server is useless at another; challenge is single use; handle is the account's handle as the
// user typed it.
type deletion struct {
	V         uint   `cbor:"v"`
	Server    string `cbor:"server"`
	Account   []byte `cbor:"account"`
	Authority []byte `cbor:"authority"`
	Challenge []byte `cbor:"challenge"`
	Handle    string `cbor:"handle"`
}

// DeletionMessage returns the canonical CBOR of an account-deletion request.
func DeletionMessage(server string, account, authority, challenge []byte, handle string) []byte {
	// Fixed schema of byte strings and text: encoding cannot fail.
	return must(cbor.Marshal(deletion{V: 1, Server: server, Account: account, Authority: authority,
		Challenge: challenge, Handle: handle}))
}

// VerifyDeletion checks an account-deletion signature by bundle over msg.
func VerifyDeletion(bundle *crypto.Bundle, msg, sig []byte) error {
	s, err := crypto.ParseSignature(sig)
	if err != nil {
		return ErrDeletion
	}
	if crypto.Verify(bundle, LabelDeletion, msg, s) != nil {
		return ErrDeletion
	}
	return nil
}
