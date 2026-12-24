package sync

import (
	"context"
	"fmt"
	"slices"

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
// only on the position shown and for nothing that was not shown (else ErrConflict: show the log again; the server may
// have withheld the rotation of an account until then), signed by the device's identity,
// which must be an owner or admin (SR-4, else logs.ErrUnauthorised), validated on a scratch copy before the upload
// (RV-4). The anchor also anchors the own account's objects. It returns the released accounts; the log may still
// wait for the anchor of an account that can anchor (logs.ErrAnchorPending from the sync after the upload).
func (e *Engine) ReleaseOrg(ctx context.Context, d *account.Device, org ID, shown Release) ([]ID, error) {
	var out []ID
	err := e.run(ctx, func(w *ClientState) error {
		var o *logs.OrgLog
		identity, err := signer(d, func() (err error) { o, err = e.servedOrg(ctx, w, org); return err })
		if err != nil {
			return err
		}
		r := releaseOf(o)
		if r.Head != shown.Head || !within(r.Objects, shown.Objects) {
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
		return e.uploadOrg(ctx, w, en)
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
// is not admin, and the heads that wait for the anchor of the author of such an entry or of one that holds neither write
// nor admin (it can write no anchoring head, AN-2). The release accepts both, and no head after the last one shown.
type VaultRelease struct {
	Mark    VaultMark
	Objects []WaitingObject
	Heads   []WaitingHead
	// New is the number of heads after the last one this device accepted, up to the one in Mark.
	New uint64
	// Log is the served vault log as replayed for the release, with the waiting entries.
	Log *logs.VaultLog
}

// VaultMark is the position a vault release is shown and built on: the served vault log's last entry and the end of the
// served head chain, which the release names (HD-12).
type VaultMark struct {
	Log  logs.LogRef
	Head logs.HeadBinding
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
// for an account that is not admin, and the heads that wait for such an account or for an author that can write no
// anchoring head (03 AN-4, 04 HD-3): those for which a new device would wait, whether this one accepted them or not. The
// log itself may wait. The heads must validate with their content: a release says that the admin saw them (HD-12). The
// entries are returned with that error.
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
// showed (03 AN-4, 04 HD-3): only on the position shown and for nothing that was not shown (else ErrConflict: show it
// again; it never starts over by itself), signed by the device's identity, which must be a vault admin (SR-4, else logs.ErrUnauthorised), validated on a scratch copy before
// the upload (RV-4). The anchor also anchors the own account's objects. It returns the released accounts; the log may
// still wait for the anchor of an admin (logs.ErrAnchorPending from the sync after the upload).
func (e *Engine) ReleaseVault(ctx context.Context, d *account.Device, vault ID, shown VaultRelease) ([]ID, error) {
	var out []ID
	err := e.run(ctx, func(w *ClientState) error {
		var r VaultRelease
		identity, err := signer(d, func() (err error) { r, err = e.vaultRelease(ctx, w, vault); return err })
		if err != nil {
			return err
		}
		if r.Mark != shown.Mark || !within(r.Objects, shown.Objects) || !within(r.Heads, shown.Heads) {
			return fmt.Errorf("%w: the vault changed since it was shown (log seq %d)", ErrConflict, r.Mark.Log.Seq)
		}
		ids := r.Accounts()
		if len(ids) == 0 {
			return fmt.Errorf("%w: nothing waits for a release (AN-4)", ErrInvalid)
		}
		c := e.change(r.Log, e.replayedOrgRef(r.Log), identity)
		c.add(logs.TypeAnchor, logs.VaultAnchorBody{Release: ids, Head: r.Mark.Head})
		if c.err != nil {
			return c.err
		}
		out = ids
		return e.upload(ctx, w, c)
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
	if l.Kind() == logs.VaultPersonal {
		return out, nil // one author, which anchors itself
	}
	end, err := e.vaultEnd(ctx, w, l)
	if err != nil {
		return out, err
	}
	out.Heads, out.New, out.Mark.Head, err = e.waitingHeads(ctx, vault, l.Whole(), waitingAccounts(out.Objects, nil))
	if err != nil {
		return out, err
	}
	if out.Mark.Head != end.bound {
		return out, fmt.Errorf("%w: the item changes moved on", ErrConflict)
	}
	return out, nil
}

// waitingHeads checks the served head chain from the vault's first head with its content, as a new device would, against
// the vault log l, whose waiting entries count as usable (Whole). It returns the heads that wait for an author holding
// neither write nor admin after l's last entry or for one of released, whom the release names anyway, the number of heads
// after the accepted one, and the end of the chain. The heads include those that this device accepted before the author's
// identity was superseded. The caller compares the end with the one that the served chain reaches from the accepted head
// (vaultEnd): the same end is the same chain (HD-2), so everything before the accepted head is what this device accepted.
func (e *Engine) waitingHeads(ctx context.Context, vault ID, l *logs.VaultLog, released []ID) (
	[]WaitingHead, uint64, logs.HeadBinding, error) {
	st := items.NewVaultState(items.ID(vault))
	recs, steps, blobs, err := e.servedChain(ctx, vault, &vaultReplica{state: st})
	if err != nil {
		return nil, 0, logs.HeadBinding{}, err
	}
	if d, isDevice := e.cfg.Account.(*account.Device); isDevice {
		_ = e.openKeys(ctx, d, l) // the sync did not reach epochs that wait; a missing key is reported with its head
	}
	a := NewAuthority(resolver{e})
	a.AddVault(l)
	ws, err := st.Waiting(&items.Reader{Authority: a, Keys: e.keys}, steps, blobs)
	if err != nil {
		return nil, 0, logs.HeadBinding{}, classify(err)
	}
	var out []WaitingHead
	for _, h := range ws {
		if !canWrite(lastRole(l, ID(h.Account))) || slices.Contains(released, ID(h.Account)) {
			out = append(out, WaitingHead{Account: ID(h.Account), Seq: h.Seq})
		}
	}
	fresh := uint64(len(recs))
	if cur, has := e.vault(vault).state.Head(); has {
		fresh -= cur.Seq + 1 // the chain holds them, or its end is not the one that vaultRelease expects
	}
	return out, fresh, chainEndOf(recs), nil
}

// chainEndOf returns the last record of a served chain. The records were decoded by the chain check.
func chainEndOf(recs []*HeadRecord) logs.HeadBinding {
	if len(recs) == 0 {
		return logs.NoHead()
	}
	sh, _ := items.DecodeSignedHead(recs[len(recs)-1].Head)
	return logs.BindHead(logs.HeadRef{Seq: sh.Head.Seq, Hash: Hash(sh.HeadHash)})
}
