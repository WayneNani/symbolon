package devicelayer

import (
	"context"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// SyncShared loads the keys of a vault that the server lists for the account and syncs it (SY-4). It reports false for
// a vault whose log does not grant the account a role: the server's list is only a hint. A vault whose owner the user
// did not accept is sync.ErrNotAccepted (05 SH-11): the client leaves it out everywhere and lists it with Offers.
func (s *Session) SyncShared(ctx context.Context, vault logs.ID) (bool, error) {
	if _, err := s.Eng.LoadVaultKeys(ctx, s.D, vault); err != nil {
		return false, err
	}
	l := s.Eng.VaultLog(vault)
	if r, _ := l.RoleAt(s.D.Log().Account(), l.Head()); r == logs.RoleNone {
		return false, nil
	}
	_, err := s.Eng.SyncVault(ctx, vault)
	return err == nil, err
}

// Offer is a vault that waits for the user's acceptance of its owner, or why it cannot be offered: with Err only
// Vault is set.
type Offer struct {
	sync.VaultOffer
	Err error
}

// Offers describes the vaults that SyncShared refused with sync.ErrNotAccepted, for the client's list of vaults that
// wait (05 SH-11). A vault whose validated log grants the account nothing is left out. Every vault costs requests, and
// the server decides how many it lists: the caller bounds them.
func (s *Session) Offers(ctx context.Context, vaults []logs.ID) []Offer {
	var out []Offer
	for _, v := range vaults {
		o, err := s.Eng.VaultOffer(ctx, v)
		if err != nil {
			out = append(out, Offer{VaultOffer: sync.VaultOffer{Vault: v}, Err: err})
			continue
		}
		if o.Owner.Account != nil && o.Role == logs.RoleNone {
			continue
		}
		out = append(out, Offer{VaultOffer: o})
	}
	return out
}
