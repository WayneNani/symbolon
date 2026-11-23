package machine

import (
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// ApproveParams are the inputs of the admin side of 05 §10 step 2.
type ApproveParams struct {
	Vault    *logs.VaultLog        // the admin's validated copy of the vault log
	Name     string                // the vault's local name, handed to the machine with the grant
	Identity *crypto.AuthorityKeys // the admin's current identity (ID-K3)
	Signer   logs.Signer           // the admin's account and its account-log head
	Request  *Request              // the machine's request
	Typed    string                // the fingerprint the admin typed from the machine's output (MK-2)
	TKs      []crypto.Secret       // TK of every epoch 0 … current (TK-3: a grant carries all epochs)
	Now      uint64
}

// ownerOnly enforces 05 MA-6 on the admin side: the vault is owned by an account that is its only account
// principal, ever (ErrShared otherwise). A machine reads only its owner's account log, so it could not validate the
// grants, entries and heads of other accounts.
func ownerOnly(v *logs.VaultLog) error {
	owner := v.Owner().Account
	if owner == nil {
		return ErrShared
	}
	for _, a := range v.Accounts() {
		if a != owner.Account {
			return ErrShared
		}
	}
	return nil
}

// Approve checks the typed fingerprint against the machine's bundle (MK-2) and that the vault belongs to one account
// alone (MA-6, ErrShared), and builds the vault-log grant (VL-3:
// role read, the full machine bundle, the current epoch) signed by the admin's identity, with the TK envelope
// SC(identity → machine bundle, ctx {op: "tk", vault, epoch, principal: machine}, {first: 0, tks}) it references.
// It returns the entry (to append to the vault log) and the grant line content for the machine. The entry is
// validated when it is appended.
func Approve(p ApproveParams) (*logs.Entry, *Grant, error) {
	if err := MatchFingerprint(p.Typed, p.Request.Bundle.Kid()); err != nil {
		return nil, nil, err
	}
	if err := checkName(p.Name); err != nil {
		return nil, nil, err
	}
	n := p.Vault.Len()
	if n == 0 {
		return nil, nil, ErrInvalid
	}
	if err := ownerOnly(p.Vault); err != nil {
		return nil, nil, err
	}
	epoch := p.Vault.Epoch()
	if uint64(len(p.TKs)) != epoch+1 {
		return nil, nil, ErrInvalid
	}
	tks := make([][]byte, 0, len(p.TKs))
	for _, tk := range p.TKs {
		tks = append(tks, tk)
	}
	vault := p.Vault.Vault()
	env, err := crypto.SCSeal(p.Identity, p.Request.Bundle, logs.TKContextBytes(vault, epoch, p.Request.Machine),
		must(cbor.Marshal(logs.TKPayload{First: 0, TKs: tks})))
	if err != nil {
		return nil, nil, err
	}
	last, _ := p.Vault.Entry(n - 1)
	prev := last.Hash()
	machine := p.Request.Machine
	e := must(logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Seq: n, Prev: &prev, Time: p.Now,
		Type: logs.TypeGrant, Signers: []logs.Signer{p.Signer},
		Body: logs.GrantBody{Principal: logs.Principal{Machine: &machine}, Bundle: logs.KeyOf(p.Request.Bundle),
			Role: logs.RoleRead, Epoch: epoch, Envelope: logs.HashOf(env)}})).Sign(p.Identity)
	return e, &Grant{Name: p.Name, Vault: vault, Entry: e.Hash(), Envelope: env}, nil
}
