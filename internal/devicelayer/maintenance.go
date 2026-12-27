package devicelayer

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// The follow-ups every sync of an opened device runs (OI-73): the sharing steps an interrupted operation left
// (05 SH-9), the org pins of a device that joined without a handover (PN-4, OI-83), the org anchors an interrupted
// re-anchoring left (03 AN-2, RV-2a) and the anchor of a vault that waits for the own account (AN-1).

// ResumeSharing completes the follow-ups of interrupted sharing operations (TK envelopes, mirror changes; 05 SH-9)
// on a device that may write. A follow-up that fails is kept for the next run and reported, not fatal.
func (s *Session) ResumeSharing(ctx context.Context) {
	if s.Writable() != nil {
		return
	}
	if len(s.Eng.Outbox()) == 0 {
		return
	}
	n, err := s.Eng.Resume(ctx)
	if n > 0 {
		s.Notice(fmt.Sprintf("completed %d pending sharing step(s) of an interrupted operation", n))
	}
	if err != nil {
		s.Notice("pending sharing steps remain: " + s.Describe(err))
	}
}

// PinOrgs pins the orgs of the directory that this holder has no pin for, from their records (PN-4, 07 §2): a device
// that joined without a handover (recovery code with CF-5, emergency secret) holds no org pins, and org-owned vaults
// and the re-anchoring after the recovery rotation need them (OI-83). A paired device holds them from the handover
// (HO-3); one whose pairing broke off before the handover was merged has none and gets them here, like a recovered
// device. An org pinned already keeps its pin.
func (s *Session) PinOrgs(ctx context.Context) error {
	orgs, err := s.Orgs()
	if err != nil {
		return err
	}
	for _, o := range orgs {
		if _, pinned := s.Eng.OrgPin(o.ID); pinned {
			continue
		}
		if err := s.Eng.PinOrg(ctx, logs.OrgRef{Org: o.ID, Genesis: o.Genesis}); err != nil {
			return err
		}
	}
	return nil
}

// ResumeOrgAnchors completes an interrupted re-anchoring of org logs after this account rotated (03 AN-2, 05 §6
// step 5): an org log that waits for an anchor (AN-1) because it holds an entry signed by a superseded identity of
// the own account and none signed by the current one after it gets the anchor (AnchorOrg, which also refuses objects
// of the superseded identity after the position validated before, ErrStaleIdentity). Logs that wait for another
// account's anchor are left alone, a member that is no admin cannot anchor, and failures are reported, not fatal.
// Org logs come before vaults: an org-owned vault validates only against an org log that does not wait for the own
// anchor (VL-7, AN-1). It returns the orgs whose log did not sync, for the client to show: one that the account waits to be
// admitted to again (sync.ErrInvited), or a log that forks.
func (s *Session) ResumeOrgAnchors(ctx context.Context) (failed []OrgFailure) {
	if s.Writable() != nil {
		return nil
	}
	orgs, err := s.Orgs()
	if err != nil {
		return nil
	}
	for _, o := range orgs {
		_, err := s.Eng.SyncOrg(ctx, o.ID)
		if !errors.Is(err, logs.ErrAnchorPending) {
			if err != nil {
				failed = append(failed, OrgFailure{Org: o, Err: err})
			}
			continue
		}
		if !s.ownAnchorPending(ctx, logs.LogID{Kind: logs.KindOrg, ID: o.ID}) {
			continue
		}
		err = s.Eng.AnchorOrg(ctx, s.D, o.ID)
		if err != nil && !errors.Is(err, logs.ErrUnauthorised) {
			s.Notice(fmt.Sprintf("org %s: re-anchoring failed: %s", o.Name, s.Describe(err)))
		}
	}
	return failed
}

// OrgFailure is an org whose log did not sync.
type OrgFailure struct {
	Org
	Err error
}

// ownAnchorPending reports whether a served log has an entry signed by a superseded identity of the own account
// with no entry signed by the current identity after it (the own anchor is missing). It only selects logs to
// re-anchor; AnchorOrg validates everything.
func (s *Session) ownAnchorPending(ctx context.Context, id logs.LogID) bool {
	entries := s.servedEntries(ctx, id)
	l := s.D.Log()
	cur := l.Epoch()
	old := map[crypto.Kid]bool{}
	for _, ep := range l.Epochs() {
		if ep.Epoch < cur.Epoch {
			old[ep.Identity.Kid()] = true
		}
	}
	pending := false
	for _, en := range entries {
		for _, sig := range en.Sigs {
			if old[sig.Kid] {
				pending = true
			}
			if sig.Kid == cur.Identity.Kid() {
				pending = false
			}
		}
	}
	return pending
}

// AnchorOwed completes the re-anchoring (03 AN-2, HD-8) of a vault in which the last head of the own account, or in a
// vault that it administers its last log entry, was signed with a superseded identity: the rotation could not reach the
// vault (it waited for a release, 03 AN-4, OI-297, or its last sync had failed), and the own copy, accepted before the
// rotation, syncs without an error, while the other members wait. Only a writable device writes; for any other vault it
// does nothing.
func (s *Session) AnchorOwed(ctx context.Context, vault logs.ID) error {
	if s.Writable() != nil {
		return nil
	}
	if owed, _ := s.OwesAnchor(vault); !owed {
		return nil
	}
	return s.AnchorVault(ctx, vault)
}

// OwesAnchor reports whether the accepted copy of a vault still lacks the re-anchoring after a rotation of the own
// account (AnchorOwed), and whether the new vault key is part of it: until then an authority removed from the account
// still holds the current one. A vault this session has not synced owes nothing it could know of.
func (s *Session) OwesAnchor(vault logs.ID) (owed, key bool) {
	key = s.owesEntry(vault)
	return key || s.owesHead(vault), key
}

// owesEntry reports whether the account administers a vault and its last entry in the accepted log was signed by an
// identity before the current epoch: the vault rotation of the re-anchoring is missing (ReanchorVault). An admin that
// never signed an entry owes it when its grant names an earlier identity: its removed authorities could open the vault
// key as well. The rotation is the own entry that settles it.
func (s *Session) owesEntry(vault logs.ID) bool {
	l, own := s.Eng.VaultLog(vault), s.D.Log().Account()
	if r, _ := l.RoleAt(own, l.Head()); r != logs.RoleAdmin {
		return false
	}
	entries := l.Entries()
	for i := len(entries) - 1; i >= 0; i-- {
		for _, sg := range entries[i].Signers {
			if sg.Account == own {
				return sg.Ref.Seq < s.D.Log().Epoch().Since
			}
		}
	}
	return slices.ContainsFunc(l.Active(), func(p *logs.VaultPrincipal) bool {
		return p.ID == own && p.Bundle.Kid() != s.D.Log().Epoch().Identity.Kid()
	})
}

// ResumePersonalAnchor writes the empty head of the re-anchoring (03 AN-2, 05 §6 step 5) that a rotation still owes the
// personal vault, because it broke off after its upload (RV-2a). The rotating device accepted its earlier heads before
// the rotation and syncs without an error, while a device of the account that has not seen them cannot sync the vault
// until that head is there (AN-1). Failures are reported, not fatal; the next sync tries again. Only a writable device
// writes. The personal vault must be synced.
func (s *Session) ResumePersonalAnchor(ctx context.Context) {
	if s.Writable() != nil {
		return
	}
	if !s.owesHead(s.Personal()) {
		return
	}
	if err := s.emptyHead(ctx, s.Personal()); err != nil {
		s.Notice("personal vault: re-anchoring failed: " + s.Describe(err))
	}
}

// owesHead reports whether the account writes a vault and its last head in the accepted chain was signed by an
// identity before the current epoch (the highest author position, HD-6, lies before the epoch's rotate entry).
func (s *Session) owesHead(vault logs.ID) bool {
	if !s.writes(vault) {
		return false
	}
	snap, _ := s.Eng.VaultState(vault).Snapshot() // without a head no authors
	own := items.ID(s.D.Log().Account())
	for _, a := range snap.Authors {
		if a.Account == own {
			return a.Seq < s.D.Log().Epoch().Since
		}
	}
	return false
}

// servedEntries fetches and decodes a served log from its genesis, without validating it; nil if the log cannot be
// read or an entry does not decode. It only selects logs to re-anchor or skip: the syncs validate everything.
func (s *Session) servedEntries(ctx context.Context, id logs.LogID) []*logs.Entry {
	raw, _ := s.Conn.GetLog(ctx, id, 0) // nil on an error
	entries, _ := logs.DecodeEntries(raw)
	return entries
}

// ErrWaitsForRelease reports a vault whose log or heads wait for the anchor of accounts that cannot append it (03 AN-4,
// 04 HD-3): a vault admin releases them (sync.Engine.ReleaseVault); a re-anchoring would change nothing.
var ErrWaitsForRelease = fmt.Errorf("%w: it waits for accounts that cannot anchor it; a vault admin releases them "+
	"(03 AN-4)", logs.ErrAnchorPending)

// AnchorVault re-anchors a vault whose log or heads wait for an anchor of the own account (AN-1), found by a sync
// after the account rotated (ReanchorVault). A vault that waits for accounts that cannot anchor is left alone
// (ErrWaitsForRelease). Only a writable device writes; others get logs.ErrAnchorPending (another device must re-anchor
// it).
func (s *Session) AnchorVault(ctx context.Context, vault logs.ID) error {
	if s.waitsForRelease(ctx, vault) {
		return ErrWaitsForRelease
	}
	if err := s.Writable(); err != nil {
		return fmt.Errorf("%w (another device must re-anchor it)", logs.ErrAnchorPending)
	}
	return s.ReanchorVault(ctx, vault)
}

// Damaged reports whether err says that the item changes that the server serves for a vault do not validate, which stops
// this vault alone. A state that contradicts what this device saw (03 FR-2) or that lacks data is more than that.
func Damaged(err error) bool {
	is := func(target error) bool { return errors.Is(err, target) }
	if slices.ContainsFunc([]error{sync.ErrRollback, sync.ErrFork, sync.ErrMissing, logs.ErrFork}, is) {
		return false
	}
	return slices.ContainsFunc([]error{items.ErrIntegrity, sync.ErrMalformed}, is)
}

// FetchAccountLog fetches an account log from genesis and validates it (LV, AL).
func FetchAccountLog(ctx context.Context, t sync.Transport, acct logs.ID) (*logs.AccountLog, error) {
	raw, err := t.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	if err != nil {
		return nil, err
	}
	entries, err := logs.DecodeEntries(raw)
	if err != nil {
		return nil, err
	}
	return logs.ReplayAccount(acct, entries)
}

// CheckMark compares a freshly validated account log with the high-water mark of the persisted client state (FR-2,
// CS-10): a log that does not contain it is a rollback or a fork (sync.ErrRollback, sync.ErrFork), found before
// anything is restored; a log that ends before it is a fork, too, if it parts from the copy of the device's own branch
// (07 CS-13). A state without a mark accepts any log.
func CheckMark(st *sync.ClientState, l *logs.AccountLog) error {
	if st.Logs.Account.Hash == (logs.Hash{}) {
		return nil
	}
	err := l.Contains(st.Logs.Account)
	if errors.Is(err, logs.ErrRollback) {
		if own, _ := st.AccountCopy(); own != nil {
			if _, forked := own.ForkPoint(l.Entries()); forked {
				return fmt.Errorf("%w: %w", sync.ErrFork, err)
			}
		}
	}
	return Classify(err)
}

// Classify maps the freshness errors of core/logs to those of core/sync (both stay in the chain); other errors pass
// unchanged.
func Classify(err error) error {
	if errors.Is(err, logs.ErrRollback) {
		return fmt.Errorf("%w: %w", sync.ErrRollback, err)
	}
	if errors.Is(err, logs.ErrFork) {
		return fmt.Errorf("%w: %w", sync.ErrFork, err)
	}
	return err
}

// AccountLog returns the account log to restore a device from: the served log if the journal j holds this device's fork
// resolution and the server holds it (ResolutionLog); else with own and a copy in the state, the copy of the
// device's own branch (07 CS-13, validated by ClientState.AccountCopy), reported by onCopy; otherwise the served log,
// which must hold the persisted high-water mark (CheckMark: sync.ErrRollback or sync.ErrFork otherwise). A state
// without a copy (sync.MaxAccountCopy) falls back to the served log.
func AccountLog(ctx context.Context, t sync.Transport, acct logs.ID, st *sync.ClientState, own bool, j *Journal) (
	l *logs.AccountLog, onCopy bool, err error) {
	if l, ok, err := ResolutionLog(ctx, t, acct, st, j); ok || err != nil {
		return l, false, err
	}
	if own {
		l, err := st.AccountCopy()
		if err != nil {
			return nil, false, err
		}
		if l != nil {
			return l, true, nil
		}
	}
	l, err = FetchAccountLog(ctx, t, acct)
	if err != nil {
		return nil, false, err
	}
	return l, false, CheckMark(st, l)
}
