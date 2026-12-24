package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"slices"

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

// RefreshShared syncs a shared vault (SyncShared) and, with anchor, re-anchors it first when its log or heads wait for an
// anchor of the own account (03 AN-2, 05 RV-2a): a rotation that broke off before it reached the vault, or was resumed
// after a restart, leaves it like that, and no sync succeeds before the anchor. The CLI and the apps use it alike.
func (s *Session) RefreshShared(ctx context.Context, vault logs.ID, anchor bool) (bool, error) {
	granted, err := s.SyncShared(ctx, vault)
	if !anchor {
		return granted, err
	}
	if !errors.Is(err, logs.ErrAnchorPending) {
		return granted, err
	}
	if err := s.AnchorVault(ctx, vault); err != nil {
		return false, err
	}
	return s.SyncShared(ctx, vault)
}

// Offer is a vault that waits for the user's acceptance of its owner, or why it cannot be offered: with Err only
// Vault is set.
type Offer struct {
	sync.VaultOffer
	Err error
}

// offerScan bounds how many vaults one page of Offers asks the server about; tests lower it.
var offerScan = 200

// OfferPage is one page of the vaults that wait. Next is the vault after which the next page starts, nil on the last.
type OfferPage struct {
	Offers []Offer
	Next   *logs.ID
}

// Offers describes the vaults that SyncShared refused with sync.ErrNotAccepted, for the client's list of vaults that
// wait (05 SH-11), in the order of their ids: those after the vault after (the zero id: from the start), at most limit (> 0).
// A vault whose validated log grants the account nothing is left out and does not count, so that a server cannot push a
// real one out of sight with empty ones. Every vault costs requests, and the server decides how many it lists: a page
// ends after offerScan vaults, and the next one goes on from there.
func (s *Session) Offers(ctx context.Context, vaults []logs.ID, after logs.ID, limit int) OfferPage {
	ids := slices.DeleteFunc(slices.Clone(vaults), func(v logs.ID) bool { return bytes.Compare(v[:], after[:]) <= 0 })
	slices.SortFunc(ids, func(a, b logs.ID) int { return bytes.Compare(a[:], b[:]) })
	var out OfferPage
	for i, v := range ids {
		if len(out.Offers) == limit || i == offerScan {
			out.Next = &ids[i-1]
			return out
		}
		o, err := s.Eng.VaultOffer(ctx, v)
		if err != nil {
			out.Offers = append(out.Offers, Offer{VaultOffer: sync.VaultOffer{Vault: v}, Err: err})
			continue
		}
		if o.Owner.Account != nil && o.Role == logs.RoleNone {
			continue
		}
		out.Offers = append(out.Offers, Offer{VaultOffer: o})
	}
	return out
}
