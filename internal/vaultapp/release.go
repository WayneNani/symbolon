package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Releasing an org log in the app (03 AN-4, 05 RV-2b, OI-272), the CLI's `symbolon org release`: a log whose entries
// wait for the anchor of an account that is no longer owner or admin is stuck for every member. The admin view lists
// it from the served log as the release replays it (sync.Release) with the waiting entries; the UI asks with the
// CLI's question, and ReleaseOrg signs the release only on the position the view showed.

// WaitingEntryView is an entry of an org log that waits for an anchor its account cannot append.
type WaitingEntryView struct {
	Seq     uint64 `json:"seq"`
	Type    string `json:"type"`
	Account string `json:"account"`
}

// ReleaseResult is the outcome of a release.
type ReleaseResult struct {
	// Released names the accounts the release accepted.
	Released []string `json:"released"`
	// StillWaiting is true when the log waits for the anchor of an owner or admin that can append it (AN-1).
	StillWaiting bool `json:"stillWaiting"`
}

// syncAdminOrg syncs an org log; a log that waits for an anchor is replayed as a release would see it (its usable
// head names the roles, the release the waiting entries).
func (s *session) syncAdminOrg(ctx context.Context, id logs.ID) (*logs.OrgLog, *sync.Release, error) {
	o, err := s.eng.SyncOrg(ctx, id)
	if !errors.Is(err, logs.ErrAnchorPending) {
		return o, nil, err
	}
	r, err := s.eng.Releasable(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return r.Log, &r, nil
}

// waitingView lists the waiting entries of an org and records the position shown (release checks against it).
func (s *session) waitingView(o adminOrg) []WaitingEntryView {
	out := []WaitingEntryView{}
	if o.waiting == nil {
		delete(s.released, o.id)
		return out
	}
	s.released[o.id] = o.waiting.Head
	for _, w := range o.waiting.Objects {
		out = append(out, WaitingEntryView{Seq: w.Seq, Type: w.Type, Account: s.accountName(w.Account)})
	}
	return out
}

// release releases the accounts the admin view showed for an org, on the position it showed.
func (s *session) release(ctx context.Context, orgID string) (ReleaseResult, error) {
	if err := s.writable(); err != nil {
		return ReleaseResult{}, err
	}
	id, ok := parseID(orgID)
	if !ok {
		return ReleaseResult{}, CodeNotFound
	}
	head, ok := s.released[id]
	if !ok {
		return ReleaseResult{}, CodeNotFound // nothing shown to release
	}
	ids, err := s.eng.ReleaseOrg(ctx, s.d, id, head)
	if errors.Is(err, sync.ErrConflict) {
		return ReleaseResult{}, CodeInvalid // the log changed since it was shown
	}
	pending := errors.Is(err, logs.ErrAnchorPending)
	if pending {
		err = nil // released; the log still waits for an owner or admin that can anchor (AN-1)
	}
	if err != nil {
		return ReleaseResult{}, err
	}
	delete(s.released, id)
	out := ReleaseResult{Released: []string{}, StillWaiting: pending}
	for _, a := range ids {
		out.Released = append(out.Released, s.accountName(a))
	}
	return out, nil
}

// ReleaseOrg releases the accounts whose entries the admin view of the org showed as waiting (AN-4); "invalid" when
// the log changed since (show it again) or the account may not release.
func (b *Bindings) ReleaseOrg(orgID string) (ReleaseResult, error) {
	return on(b, func(ctx context.Context, s *session) (ReleaseResult, error) { return s.release(ctx, orgID) })
}
