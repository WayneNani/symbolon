package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Forks of the own account log (03 FR-4, FR-5, 05 §5) for a session opened on the copy of the device's own branch
// (AccountLog with own): the clients show the fork and ask, the steps around the engine's switch are the same.

// AccountFork returns the fork between this device's branch and the one that the server serves (sync.ErrInvalid without
// one). resolved: the served branch carries a resolution that AcceptFork accepts.
func (s *Session) AccountFork(ctx context.Context) (f sync.Fork, resolved bool, err error) {
	err = s.Eng.AcceptResolution(ctx, s.D, func(shown sync.Fork) bool { f = shown; return false })
	if !errors.Is(err, sync.ErrDeclined) {
		return sync.Fork{}, false, err
	}
	own, _ := logs.ReplayAccount(s.D.Log().Account(), s.D.Log().Entries()) // validated before
	_, err = own.Resolve(f.Keep)
	return f, err == nil, nil
}

// AcceptFork moves the device to the served branch when that resolves the fork and confirm agrees to it (FR-5). A failure
// to bring the transparency view in step (TL-7a) is a notice: an alarm that the fork does not explain stays.
func (s *Session) AcceptFork(ctx context.Context, confirm func(sync.Fork) bool) error {
	var failed error
	err := s.Eng.AcceptResolution(ctx, s.D, func(f sync.Fork) bool {
		if !confirm(f) {
			return false
		}
		failed = s.saveDistrust()
		return failed == nil
	})
	if failed != nil {
		return failed
	}
	if err != nil {
		return err
	}
	if err := s.Save(); err != nil {
		return err
	}
	if err := s.Eng.AcknowledgeSwitch(ctx); unacknowledged(err) {
		s.Notice("transparency log after the switch: " + s.Describe(err))
	}
	return nil
}

// ResolveFork resolves the fork r with a recovery code (05 §5 steps 2–4): it keeps the served branch, removes the
// authorities the user confirmed (from r.Remove) and those that the abandoned branch had removed (F3), rotates and uploads.
// It returns what the resolution removed. The caller syncs the vaults and re-anchors (AN-2).
func (s *Session) ResolveFork(ctx context.Context, r sync.Resolution, code string, remove []logs.ID) ([]logs.ID, error) {
	if r.Switch {
		if err := s.saveDistrust(); err != nil {
			return nil, err
		}
	}
	out, err := s.D.ResolveFork(r.Params(code, remove))
	if err != nil {
		return nil, err
	}
	var removed []logs.ID
	for _, a := range s.D.Log().Authorities() {
		if a.Removed && a.RemovedAt >= uint64(len(r.Keep)) {
			removed = append(removed, a.ID)
		}
	}
	return removed, s.ResolveUpload(ctx, r, out, removed...)
}

// saveDistrust stores, before the switch, that every authority removed on this device's branch stays distrusted (FR-5, 07
// CS-11): Device.AcceptResolution adds exactly these kids, and a crash after the engine stored the switch but before the
// device record must not lose them. Should the switch fail afterwards, the device keeps them distrusted on its own branch,
// where they are removed anyway.
func (s *Session) saveDistrust() error {
	saved := s.D.Saved()
	saved.Distrust = mergeKids(saved.Distrust, s.D.Log().RemovedKids())
	return s.SaveAs(saved)
}

// mergeKids returns the union of two kid lists, sorted and without duplicates (07 CS-11).
func mergeKids(a, b []crypto.Kid) []crypto.Kid {
	out := slices.Concat(a, b)
	slices.SortFunc(out, func(p, q crypto.Kid) int { return bytes.Compare(p[:], q[:]) })
	return slices.Compact(out)
}
