package sync

import (
	"context"
	"fmt"

	"github.com/WayneNani/symbolon/core/account"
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
func (r Release) Accounts() []ID {
	var out []ID
	for _, o := range r.Objects {
		out = append(out, o.Account)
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
		identity, err := identityOf(d)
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
	last, _ := o.Entry(o.Len() - 1)
	out := Release{Head: last.Ref(), Log: o}
	for _, wt := range o.Waiting() {
		en, _ := o.Entry(wt.Seq)
		out.Objects = append(out.Objects, WaitingObject{Waiting: wt, Type: en.Type})
	}
	return out
}
