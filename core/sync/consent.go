package sync

import (
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// ErrNotAccepted: a vault belongs to an account that the user did not accept as a contact, or to an org that is not
// pinned (05 SH-11). Nothing of the vault is used or kept.
const ErrNotAccepted Error = "sync: the owner of this vault is not accepted on this device"

// consent decides whether a vault may be used (05 SH-11): before anything of it is validated or kept, by the owner
// named in the genesis of the copy or, without one, of the served log. The replay that follows proves that this owner
// signed the genesis and compares the owner with its pin (PN-3, PN-4).
func (e *Engine) consent(w *ClientState, vault ID, have *logs.VaultLog, served []*logs.Entry) error {
	if !e.cfg.AskOwners {
		return nil
	}
	if e.call.handed {
		return nil
	}
	if _, known := lookup(w.Heads, vault[:], headKey); known {
		return nil // in use on this device since before it asked, or handed over by another own device
	}
	owner := have.Owner()
	if have.Len() == 0 {
		if len(served) == 0 {
			return nil // the server serves no log
		}
		b, _ := genesisBody(served) // what does not decode names no owner
		owner = b.Owner
	}
	if !e.acceptedOwner(w, owner) {
		return ErrNotAccepted
	}
	return nil
}

// genesisBody decodes the genesis of a served, not empty vault log.
func genesisBody(served []*logs.Entry) (logs.VaultGenesisBody, error) {
	var b logs.VaultGenesisBody
	err := cbor.Unmarshal(served[0].Body, &b)
	return b, err
}

// acceptedOwner reports whether the owner of a vault is the own account, an accepted contact (PN-1) or a pinned org
// (PN-4).
func (e *Engine) acceptedOwner(w *ClientState, o logs.Owner) bool {
	if o.Org != nil {
		_, pinned := lookup(w.Orgs, o.Org.Org[:], orgKey)
		return pinned
	}
	if o.Account == nil {
		return false
	}
	return e.pinnedBy(w)(o.Account.Account)
}

// OwnerAccepted reports whether the user accepted the owner of a vault that this holder has synced. It is false for a
// vault that stays in use only because it was before the device asked (05 SH-11).
func (e *Engine) OwnerAccepted(vault ID) bool {
	return e.acceptedOwner(e.st, e.vault(vault).log.Owner())
}

// VaultOffer describes a vault whose owner the user did not accept (05 SH-11), for the question whether to accept.
type VaultOffer struct {
	Vault ID
	Kind  logs.VaultKind
	Owner logs.Owner
	// Pin is the pin state of an owner account ("" for none) and SafetyNumber the number to compare with its user.
	Pin          string
	SafetyNumber string
	// Role is the own account's role; RoleNone if the log does not grant it one: the server's list is only a hint.
	Role logs.Role
}

// VaultOffer fetches the log of a vault whose owner is not accepted and describes it. Nothing is kept. The log of an
// account's vault is validated, so the owner signed the genesis and the grant is real; the log of an org that is not
// pinned cannot be (PN-4): then only Vault, Kind and Owner are set, as the server claims them. A vault the server
// serves no log for is ErrNotFound.
func (e *Engine) VaultOffer(ctx context.Context, vault ID) (VaultOffer, error) {
	w := e.st.clone()
	e.call = newCall(ctx, w)
	defer func() { e.call = nil }()
	served, err := e.fetchLog(ctx, vaultLog(vault), 0)
	if err != nil {
		return VaultOffer{}, err
	}
	if len(served) == 0 {
		return VaultOffer{}, ErrNotFound
	}
	b, err := genesisBody(served)
	if err != nil {
		return VaultOffer{}, ErrMalformed
	}
	out := VaultOffer{Vault: vault, Kind: b.Kind, Owner: b.Owner, Role: logs.RoleNone}
	if b.Owner.Org != nil {
		return out, nil
	}
	l, err := logs.ReplayVault(vault, resolver{e}, served)
	if err := anchorPendingOnly(l, served, err); err != nil {
		return VaultOffer{}, surface(classify(err))
	}
	owner := *l.Owner().Account
	pin, _ := e.Pin(owner.Account)
	out.Pin = pin.State
	out.SafetyNumber = crypto.SafetyNumber(e.ownGenesis(), owner.Genesis)
	out.Role, _ = l.RoleAt(e.ownAccount(), l.Head())
	return out, nil
}

// AcceptOwner makes the account that owns an offered vault a contact (pin tofu, PN-1): its vaults that grant the own
// account a role are used from now on. The served log must have the genesis shown in the offer, else
// crypto.ErrKeyChanged. The user compares the safety number at any time (VerifyContact).
func (e *Engine) AcceptOwner(ctx context.Context, owner logs.AccountRef) (Pin, error) {
	var out Pin
	err := e.run(ctx, func(w *ClientState) error {
		p, err := e.contact(w, owner.Account)
		if err != nil {
			return err
		}
		if p.Account != owner {
			return crypto.ErrKeyChanged
		}
		out = p
		return nil
	})
	return out, err
}

// DeclineVault stops the use of a vault whose owner is not accepted and that this holder still has from before it
// asked (05 SH-11): its items, keys and log copy leave the state; the high-water mark stays, so that a later
// acceptance does not take an older log (FR-1). The vault of an accepted owner is ErrInvalid: it would come back.
func (e *Engine) DeclineVault(ctx context.Context, vault ID) error {
	return e.run(ctx, func(w *ClientState) error {
		if e.acceptedOwner(w, e.vault(vault).log.Owner()) {
			return ErrInvalid
		}
		e.resetVault(w, vault)
		w.Copies = slices.DeleteFunc(w.Copies, func(c LogCopy) bool { return c.Log == vaultLog(vault) })
		return nil
	})
}
