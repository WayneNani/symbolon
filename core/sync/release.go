package sync

import (
	"cmp"
	"context"
	"fmt"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Release is what an owner or admin is shown before it releases accounts of an org log (03 AN-4, 05 RV-2b): the
// served log's last position, on which the release is built, and the objects that wait for the anchor of an
// account that cannot anchor (neither owner nor admin), which the release accepts.
type Release struct {
	Head    logs.LogRef
	Objects []WaitingObject
	// Log is the served org log as replayed for the release, with the waiting objects: a client that shows the
	// release (the desktop app's admin view) reads roles and members from it while SyncOrg reports
	// logs.ErrAnchorPending.
	Log *logs.OrgLog
}

// WaitingObject is an object of an org log that waits for the anchor of an account (AN-1): its position, the account
// and the entry type.
type WaitingObject struct {
	logs.Waiting
	Type string
}

// Accounts returns the accounts a release names (sorted, without duplicates).
func (r Release) Accounts() []ID { return waitingAccounts(r.Objects, nil) }

// waitingAccounts returns the accounts of waiting entries and heads (sorted, without duplicates).
func waitingAccounts(objects []WaitingObject, heads []WaitingHead) []ID {
	var out []ID
	for _, o := range objects {
		out = append(out, o.Account)
	}
	for _, h := range heads {
		out = append(out, h.Account)
	}
	return sortedIDs(out)
}

// Releasable replays the served org log as ReleaseOrg does (AN-2 check of the own superseded identities, high-water
// mark) and returns what a release would accept. The org must be pinned (PN-4).
func (e *Engine) Releasable(ctx context.Context, org ID) (Release, error) {
	var out Release
	err := e.run(ctx, func(w *ClientState) error {
		o, err := e.servedOrg(ctx, w, org)
		if err != nil {
			return err
		}
		out = releaseOf(o)
		return nil
	})
	return out, err
}

// ReleaseOrg appends `anchor {release}` to an org log for every account whose objects Releasable showed (03 AN-4):
// only on the position shown (another one is ErrConflict: show the log again), signed by the device's identity,
// which must be an owner or admin (SR-4, else logs.ErrUnauthorised), validated on a scratch copy before the upload
// (RV-4). The anchor also anchors the own account's objects. It returns the released accounts; the log may still
// wait for the anchor of an account that can anchor (logs.ErrAnchorPending from the sync after the upload).
func (e *Engine) ReleaseOrg(ctx context.Context, d *account.Device, org ID, shown logs.LogRef) ([]ID, error) {
	var out []ID
	err := e.run(ctx, func(w *ClientState) error {
		identity, err := writerOf(d)
		if err != nil {
			return err
		}
		o, err := e.servedOrg(ctx, w, org)
		if err != nil {
			return err
		}
		r := releaseOf(o)
		if r.Head != shown {
			return fmt.Errorf("%w: the org log changed since it was shown (seq %d)", ErrConflict, r.Head.Seq)
		}
		ids := r.Accounts()
		if len(ids) == 0 {
			return fmt.Errorf("%w: no object waits for a release (AN-4)", ErrInvalid)
		}
		en := e.nextEntry(o, logs.TypeAnchor, logs.AnchorBody{Release: ids}, nil, identity)
		if err := o.Append(en); err != nil {
			return err
		}
		out = ids
		return e.uploadOrg(ctx, w, org, en)
	})
	return out, err
}

// releaseOf lists the objects of a replayed, non-empty org log that a release accepts, by position.
func releaseOf(o *logs.OrgLog) Release {
	return Release{Head: lastRef(o), Objects: waitingObjects(o), Log: o}
}

// replayed is a replayed org or vault log.
type replayed interface {
	Len() uint64
	Entry(seq uint64) (*logs.Entry, bool)
	Waiting() []logs.Waiting
}

// lastRef returns the position of the last entry of a non-empty replayed log.
func lastRef(l replayed) logs.LogRef {
	last, _ := l.Entry(l.Len() - 1)
	return last.Ref()
}

// waitingObjects lists the entries of a replayed log that wait for the anchor of an account that cannot anchor
// (AN-4), by position.
func waitingObjects(l replayed) []WaitingObject {
	var out []WaitingObject
	for _, wt := range l.Waiting() {
		en, _ := l.Entry(wt.Seq)
		out = append(out, WaitingObject{Waiting: wt, Type: en.Type})
	}
	return out
}

// VaultRelease is what a vault admin is shown before it releases accounts of a vault log (03 AN-4, 04 HD-3, 05
// RV-2b): the positions the release is built on, the vault-log entries that wait for the anchor of an account that
// is not admin, and the heads that wait for the anchor of an author that holds neither write nor admin (it can
// write no anchoring head, AN-2). The release accepts both.
type VaultRelease struct {
	Mark    VaultMark
	Objects []WaitingObject
	Heads   []WaitingHead
	// Log is the served vault log as replayed for the release, with the waiting entries.
	Log *logs.VaultLog
}

// VaultMark is the position a vault release is shown and built on: the served vault log's last entry and the last
// head of the served chain (zero while the log itself waits for an anchor: its heads are judged once the log is
// usable, after the release of the log's accounts).
type VaultMark struct {
	Log  logs.LogRef
	Head Hash
}

// WaitingHead is a head of a vault that waits for the anchor of its author (AN-1, HD-3): the author's account and
// the head's seq in the chain.
type WaitingHead struct {
	Account ID
	Seq     uint64
}

// Accounts returns the accounts a release names (sorted, without duplicates).
func (r VaultRelease) Accounts() []ID { return waitingAccounts(r.Objects, r.Heads) }

// errNoVaultLog reports a vault for which the server serves no log.
var errNoVaultLog = fmt.Errorf("%w: the server serves no log for the vault", ErrNotFound)

// ReleasableVault replays the served vault log as ReleaseVault does (AN-2 check of the own superseded identities in
// the log and the heads, high-water mark) and returns what a release would accept: the vault-log entries that wait
// for an account that is not admin and, when the log itself is usable, the heads after the accepted head that wait
// for an author that can write no anchoring head (03 AN-4, 04 HD-3).
func (e *Engine) ReleasableVault(ctx context.Context, vault ID) (VaultRelease, error) {
	var out VaultRelease
	err := e.run(ctx, func(w *ClientState) error {
		r, err := e.vaultRelease(ctx, w, vault)
		out = r
		return err
	})
	return out, err
}

// ReleaseVault appends `anchor {release}` to a vault log for every account whose entries or heads ReleasableVault
// showed (03 AN-4, 04 HD-3): only on the position shown (another one is ErrConflict: show it again), signed by the
// device's identity, which must be a vault admin (SR-4, else logs.ErrUnauthorised), validated on a scratch copy before
// the upload (RV-4). The anchor also anchors the own account's objects. It returns the released accounts; the log may
// still wait for the anchor of an admin (logs.ErrAnchorPending from the sync after the upload).
func (e *Engine) ReleaseVault(ctx context.Context, d *account.Device, vault ID, shown VaultMark) ([]ID, error) {
	var out []ID
	err := e.run(ctx, func(w *ClientState) error {
		identity, err := writerOf(d)
		if err != nil {
			return err
		}
		r, err := e.vaultRelease(ctx, w, vault)
		if err != nil {
			return err
		}
		if r.Mark != shown {
			return fmt.Errorf("%w: the vault changed since it was shown (log seq %d)", ErrConflict, r.Mark.Log.Seq)
		}
		ids := r.Accounts()
		if len(ids) == 0 {
			return fmt.Errorf("%w: nothing waits for a release (AN-4)", ErrInvalid)
		}
		en := e.nextEntry(r.Log, logs.TypeAnchor, logs.AnchorBody{Release: ids}, e.replayedOrgRef(r.Log), identity)
		if err := r.Log.Append(en); err != nil {
			return err
		}
		out = ids
		return e.upload(ctx, w, vault, []*logs.Entry{en}, nil)
	})
	return out, err
}

// vaultRelease replays the served vault log and lists what a release accepts (see ReleasableVault).
func (e *Engine) vaultRelease(ctx context.Context, w *ClientState, vault ID) (VaultRelease, error) {
	l, err := e.servedVault(ctx, w, vault)
	if err != nil {
		return VaultRelease{}, err
	}
	if l.Len() == 0 {
		return VaultRelease{}, errNoVaultLog
	}
	out := VaultRelease{Mark: VaultMark{Log: lastRef(l)}, Objects: waitingObjects(l), Log: l}
	if l.Head() != out.Mark.Log {
		return out, nil
	}
	out.Heads, out.Mark.Head, err = e.waitingHeads(ctx, w, vault, l)
	return out, err
}

// waitingHeads checks the served head chain after the accepted head against the replayed, usable vault log l as a
// sync would and returns the heads that wait for an author holding neither write nor admin at l's head, with the
// hash of the chain's last head (the accepted head when nothing follows it).
func (e *Engine) waitingHeads(ctx context.Context, w *ClientState, vault ID, l *logs.VaultLog) (
	[]WaitingHead, Hash, error) {
	v := e.vault(vault)
	recs, steps, blobs, err := e.servedChain(ctx, vault, v)
	if err != nil {
		return nil, Hash{}, err
	}
	// Up to a head mark of the device's own fork resolution the chain is accepted as syncHeads does; a rejected part
	// leaves the copy unchanged, so the rest fails to link and the first error is reported.
	n, pre := e.preRotationHeads(w, vault, recs, l)
	st := *v.state
	_, perr := st.AcceptChain(pre, steps[:n], blobs)
	a := NewAuthority(resolver{e})
	a.AddVault(l)
	ws, err := st.Waiting(&items.Reader{Authority: a, Keys: e.keys}, steps[n:], blobs)
	if err := cmp.Or(perr, err); err != nil {
		return nil, Hash{}, classify(err)
	}
	var out []WaitingHead
	for _, h := range ws {
		if role, _ := l.RoleAt(ID(h.Account), l.Head()); !canWrite(role) {
			out = append(out, WaitingHead{Account: ID(h.Account), Seq: h.Seq})
		}
	}
	return out, chainEnd(v.state, recs), nil
}

// chainEnd returns the hash of the last served head record, or of the accepted head when none follows it. The
// records were decoded by the chain check.
func chainEnd(st *items.VaultState, recs []*HeadRecord) Hash {
	if len(recs) == 0 {
		cur, _ := st.Head()
		return Hash(cur.Hash)
	}
	sh, _ := items.DecodeSignedHead(recs[len(recs)-1].Head)
	return Hash(sh.HeadHash)
}
