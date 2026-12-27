package devicelayer

import (
	"bytes"
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/ctap"
)

// PasskeyConn registers passkeys through a server session (*client.Session implements it, 05 SK-4).
type PasskeyConn interface {
	BeginWebAuthnRegistration(ctx context.Context, authority logs.ID) ([]byte, []byte, error)
	FinishWebAuthnRegistration(ctx context.Context, challengeID, attestation []byte) ([]byte, error)
}

// NewPasskey is a passkey that a security key and the server hold, but the account log does not list yet. Outputs.PRF derives
// its authority (02 PK-4), Outputs.PRF2 is that of the lock salt.
type NewPasskey struct {
	Authority    logs.ID
	Registration *ctap.Registration
	Outputs      *ctap.Assertion
}

// Wipe overwrites the outputs.
func (p *NewPasskey) Wipe() {
	p.Outputs.PRF.Wipe()
	p.Outputs.PRF2.Wipe()
}

// ErrOtherCredential: the server says it stored another credential than the security key created.
var ErrOtherCredential = errors.New("the server stored another credential than the security key created")

// ErrOriginUnconfirmed: the user did not accept a security key whose attestation does not confirm where it comes from (05
// SK-4a). It knows the output it returned, so with a server that works with it, it could open the account.
var ErrOriginUnconfirmed = errors.New("the origin of the security key is not confirmed (software authenticator or unknown model)")

// CreatePasskey registers a new passkey of account on the security key (05 SK-4 steps 1 to 4): two touches, the PIN once. lock
// is the salt of a second output of the same assertion (07 KS-13a), nil without. accept decides about the attestation before
// the server gets the credential (SK-4a, ErrOriginUnconfirmed). The caller adds the passkey to the account log and revokes its
// authority at the server if that fails; so it does when a result comes with an error: the server may have stored the credential.
func CreatePasskey(ctx context.Context, conn PasskeyConn, key *ctap.Authenticator, rp ctap.RP, acct logs.ID, lock []byte,
	accept func(ctap.Attestation) bool, p ctap.Prompt) (*NewPasskey, error) {
	n := &NewPasskey{Authority: logs.NewID()}
	id, opts, err := conn.BeginWebAuthnRegistration(ctx, n.Authority)
	if err != nil {
		return nil, err
	}
	co, err := ctap.ParseCreationOptions(opts, rp)
	if err != nil {
		return nil, err
	}
	salt := crypto.PRFSalt(account.PRFInput(acct, n.Authority))
	salts := [][]byte{salt[:]}
	if lock != nil {
		salts = append(salts, lock)
	}
	if n.Registration, n.Outputs, err = ctap.Enroll(ctx, key, rp, co, salts, p); err != nil {
		return nil, err
	}
	if !accept(n.Registration.Attestation) {
		n.Wipe()
		return nil, ErrOriginUnconfirmed
	}
	stored, err := conn.FinishWebAuthnRegistration(ctx, id, n.Registration.Response)
	if err != nil {
		return n, err
	}
	if !bytes.Equal(stored, n.Registration.CredentialID) {
		return n, ErrOtherCredential
	}
	return n, nil
}
