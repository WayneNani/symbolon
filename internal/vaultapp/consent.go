package vaultapp

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Consent to shared vaults (05 SH-11, OI-327), as the CLI's `vault accept` and `vault decline`: a vault whose owner the
// user did not accept is in no list, search, autofill, SSH agent, export or health check. The app shows such vaults
// apart, with the owner's account id and safety number and without any name from inside the vault, and says how many
// wait where the vaults are listed, never as a message (any server could cause that). The acceptance is the pin of the
// owner; the app adds the name the user gives as a contact record, as the CLI does.

// maxWaiting is how many waiting vaults one page describes.
const maxWaiting = 20

// Kinds of WaitingVault.
const (
	// waitingAccount: an account owns the vault; accept or decline it.
	waitingAccount = "account"
	// waitingOrg: the server says that an org owns it, which this device did not join: only an invitation helps.
	waitingOrg = "org"
	// waitingProblem: the vault cannot be checked (Problem).
	waitingProblem = "problem"
)

// WaitingVault is a shared vault whose owner is not accepted on this device.
type WaitingVault struct {
	ID string `json:"id"`
	// Kind is "account", "org" or "problem".
	Kind string `json:"kind"`
	// OwnerID is the account or org that owns the vault, "" with a problem.
	OwnerID string `json:"ownerId"`
	// OwnerName is the name of a contact, "" for an account without one: the user gives it with the acceptance.
	OwnerName string `json:"ownerName"`
	// SafetyNumber is the number to compare with the owner, "" unless an account owns the vault.
	SafetyNumber string `json:"safetyNumber"`
	// Role is the own role ("read", "write" or "admin") of the validated vault log, "" unless an account owns the vault.
	Role string `json:"role"`
	// InUse marks a vault that stays in use from before the app asked; Name is its name then, "" otherwise.
	InUse bool   `json:"inUse"`
	Name  string `json:"name"`
	// Problem is the code of why the vault cannot be checked; null otherwise.
	Problem *string `json:"problem"`
}

// WaitingVaults is a page of getWaitingVaults.
type WaitingVaults struct {
	Vaults []WaitingVault `json:"vaults"`
	// Next is what getWaitingVaults takes for the next page; null on the last one.
	Next *string `json:"next"`
}

// foreign reports whether a vault is in use although its owner is not accepted (05 SH-11).
func (s *session) foreign(v *vaultInfo) bool { return v.shared && !s.eng.OwnerAccepted(v.id) }

// countWaiting keeps the vaults that a sync refused and counts those with a real offer, up to a page.
func (s *session) countWaiting(ctx context.Context, l *devicelayer.Session, pending []logs.ID) {
	s.pending = pending
	page := l.Offers(ctx, pending, logs.ID{}, maxWaiting)
	s.waiting, s.moreWaiting = len(page.Offers), page.Next != nil
}

// waitingVaults describes the vaults that wait after the vault after ("": the vaults in use without acceptance and
// then the first that wait), and remembers the owners shown: only those are accepted.
func (s *session) waitingVaults(ctx context.Context, after string) (WaitingVaults, error) {
	out := WaitingVaults{Vaults: []WaitingVault{}}
	from := logs.ID{}
	if after != "" {
		id, ok := parseID(after)
		if !ok {
			return WaitingVaults{}, CodeNotFound
		}
		from = id
	} else {
		s.offered = map[logs.ID]logs.AccountRef{}
		for _, v := range s.vaults {
			if s.foreign(v) {
				o, err := s.eng.VaultOffer(ctx, v.id)
				w := s.offerView(devicelayer.Offer{VaultOffer: o, Err: err})
				w.ID, w.InUse, w.Name = v.id.String(), true, v.name
				out.Vaults = append(out.Vaults, w)
			}
		}
	}
	page := s.layer().Offers(ctx, s.pending, from, maxWaiting)
	for _, o := range page.Offers {
		out.Vaults = append(out.Vaults, s.offerView(o))
	}
	if page.Next != nil {
		out.Next = ptr(page.Next.String())
	}
	return out, nil
}

func (s *session) offerView(o devicelayer.Offer) WaitingVault {
	w := WaitingVault{ID: o.Vault.String()}
	switch {
	case o.Err != nil:
		w.Kind, w.Problem = waitingProblem, ptr(string(codeOf(o.Err)))
	case o.Owner.Org != nil:
		w.Kind, w.OwnerID = waitingOrg, o.Owner.Org.Org.String()
	default:
		ref := *o.Owner.Account
		s.offered[o.Vault] = ref
		w.Kind, w.OwnerID, w.OwnerName = waitingAccount, ref.Account.String(), s.contactName(ref.Account)
		w.SafetyNumber, w.Role = o.SafetyNumber, string(o.Role)
	}
	return w
}

// contactName is the name of the contact record of an account, "" without one.
func (s *session) contactName(id logs.ID) string {
	for _, r := range s.records(contactTag) {
		if aid, ok := r.idOf(accountLabel); ok && aid == id {
			return r.name
		}
	}
	return ""
}

// acceptVault accepts the owner of a vault as getWaitingVaults showed it: the account becomes a contact (pin tofu, 02
// PN-1) with the name the user gave, unless it has one. The caller syncs then.
func (s *session) acceptVault(ctx context.Context, vaultID, name string) error {
	if err := s.writable(); err != nil {
		return err
	}
	id, ok := parseID(vaultID)
	if !ok {
		return CodeNotFound
	}
	owner, ok := s.offered[id]
	if !ok {
		return CodeNotFound
	}
	known := s.contactName(owner.Account) != ""
	if !known && !s.freeName(name) {
		return CodeInvalid
	}
	if _, err := s.eng.AcceptOwner(ctx, owner); err != nil {
		return err // crypto.ErrKeyChanged: the server now serves another account than the one shown
	}
	if known {
		return nil
	}
	return s.write(ctx, s.personal(), logs.NewID, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
		return &items.Plain{Type: items.TypeNote, Title: name, Tags: []string{contactTag},
			Fields: []items.Field{{Kind: items.KindText, Label: accountLabel, Value: owner.Account.String()}}}, nil
	})
}

// freeName reports whether a name is one the CLI can take as well and names neither another contact nor the own
// account: otherwise one account would pass for the other.
func (s *session) freeName(name string) bool {
	if machine.CheckName(name) != nil || name == s.rec.Handle {
		return false
	}
	return !slices.ContainsFunc(s.records(contactTag), func(r dirRecord) bool { return r.name == name })
}

// declineVault stops the use of a vault that is in use although its owner is not accepted. A vault that waits is not
// used anyway: declining it changes nothing.
func (s *session) declineVault(ctx context.Context, vaultID string) error {
	id, ok := parseID(vaultID)
	if !ok {
		return CodeNotFound
	}
	if slices.Contains(s.pending, id) {
		return nil
	}
	v, ok := s.vault(id)
	if !ok {
		return CodeNotFound
	}
	if !s.foreign(v) {
		return CodeInvalid
	}
	if s.local != nil {
		return devicelayer.ErrOffline
	}
	if err := s.eng.DeclineVault(ctx, id); err != nil {
		return err
	}
	s.pending = append(s.pending, id)
	s.rebuild(slices.DeleteFunc(slices.Clone(s.vaults), func(o *vaultInfo) bool { return o.id == id }))
	return nil
}

// GetWaitingVaults lists the shared vaults whose owner the user did not accept (05 SH-11): first those that stay in use
// from before the app asked, then those that wait and are not used. after is "" or the next of the page before.
func (b *Bindings) GetWaitingVaults(after string) (WaitingVaults, error) {
	return on(b, func(ctx context.Context, s *session) (WaitingVaults, error) { return s.waitingVaults(ctx, after) })
}

// AcceptVaultOwner makes the owner of a vault that getWaitingVaults showed a contact named name (ignored for an account
// that has a name) and syncs: every vault that account shares is used from now on. "invalid" for a name that is not
// allowed or taken, "integrity" when the server now shows another owner.
func (b *Bindings) AcceptVaultOwner(vaultID, name string) error {
	return b.consent(func(ctx context.Context, s *session) error { return s.acceptVault(ctx, vaultID, name) })
}

// DeclineVault gives up a vault that is in use although its owner is not accepted: its items leave this device. It
// waits then like any other. "invalid" for the vault of an accepted owner.
func (b *Bindings) DeclineVault(vaultID string) error {
	return b.consent(func(ctx context.Context, s *session) error { return s.declineVault(ctx, vaultID) })
}

// consent runs fn and syncs, so that every surface (lists, autofill, the SSH agent) follows the decision.
func (b *Bindings) consent(fn func(ctx context.Context, s *session) error) error {
	return b.write(func(ctx context.Context, s *session) error {
		if err := fn(ctx, s); err != nil {
			return err
		}
		b.app.syncLocked(ctx) // a failure shows in the sync status; the decision stands
		return nil
	})
}

// waits reports whether a vault is left out because its owner is not accepted.
func waits(err error) bool { return errors.Is(err, sync.ErrNotAccepted) }
