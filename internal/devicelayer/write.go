package devicelayer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Writing into a vault that changes at the same moment (04 SY-3, 05 RV-9). Another client can win the race for the next
// head; a removal lowers the role at the server before its entry is in the log; a new key can be in the log before the
// member can fetch it. All of these pass, so the write waits shortly, syncs and tries again. In every other case, and
// when they do not pass, nothing was saved, and the error says so: the caller keeps what the user entered. Only
// ErrSavedUnread is the opposite.

// ErrWriteLost: the vault takes no changes of this account any more: its log gives the account no right to write, or the
// server refuses it although the log does (a removal that has not reached the log). Nothing was saved.
var ErrWriteLost = errors.New("nothing was saved: this vault takes no changes from you any more")

// ErrKeyPending: the vault has a new key that this device cannot fetch yet. Nothing was saved.
var ErrKeyPending = errors.New("nothing was saved: this vault has a new key that has not reached this device yet")

// ErrNotSaved: other clients won every race for the next change of the vault. Nothing was saved.
var ErrNotSaved = errors.New("nothing was saved: others changed this vault again and again at the same moment")

// ErrSavedUnread: the server took the change (sync.SentError, which it wraps), but this device could not read the vault back
// afterwards. The change is saved: a caller that wrote it again, or kept the input to do so, would store it twice. The next
// sync shows it, or what is wrong with the vault.
var ErrSavedUnread = errors.New("the change is saved, but this device has not read it back yet")

// Unread follows several writes in a row, as of an import: a change that was only not read back does not end them, and a
// later one that was read back settles it, since the head chain is read as a whole.
type Unread struct {
	// Err is the ErrSavedUnread that no later write settled, or nil.
	Err error
}

// Next takes the result of a write and returns the error that ends the row.
func (u *Unread) Next(err error) error {
	u.Err = nil
	if errors.Is(err, ErrSavedUnread) {
		u.Err = err
		return nil
	}
	return err
}

// writePauses are the waits between the attempts of a write: long enough for the entry of a removal to follow the lowered
// role, short enough for somebody who waits for the answer.
var writePauses = []time.Duration{100 * time.Millisecond, 400 * time.Millisecond, time.Second, 2 * time.Second}

// Write runs attempt, which seals and uploads a change of the vault, until it does not fail for a passing reason, at most
// once more than there are writePauses. attempt is called only while the log lets the account write. Before each repetition
// the vault is synced with its keys; with first, also before the first attempt. A change that the server took is never
// repeated (ErrSavedUnread). Cancelling ctx ends the wait.
func (s *Session) Write(ctx context.Context, vault logs.ID, first bool, attempt func() error) error {
	try := func(fetch bool) error {
		if fetch {
			if err := s.SyncVault(ctx, vault); err != nil {
				return refusedAs(err)
			}
		}
		if !s.writes(vault) {
			return ErrWriteLost
		}
		return sentAs(attempt())
	}
	err := try(first)
	for _, pause := range writePauses {
		if passing(err) == nil {
			return err
		}
		if err := s.Sleep(ctx, pause); err != nil {
			return err
		}
		err = try(true)
	}
	if kind := passing(err); kind != nil {
		return fmt.Errorf("%w (%w)", kind, err)
	}
	return err
}

// sentAs returns the error of an attempt, with ErrSavedUnread if the server took the change.
func sentAs(err error) error {
	var sent *sync.SentError
	if errors.As(err, &sent) {
		return fmt.Errorf("%w: %w", ErrSavedUnread, err)
	}
	return err
}

// refusedAs returns the error of a sync before a write. A server that serves a member that was removed no log answers
// sync.ErrNotFound: for a vault that this device writes to, that is a refusal.
func refusedAs(err error) error {
	if errors.Is(err, sync.ErrNotFound) {
		return fmt.Errorf("%w: %w", sync.ErrForbidden, err)
	}
	return err
}

// passing returns what a failed write means if its reason does not pass, or nil for an error that waiting does not change:
// a change that the server took, and a rotation before the write that lost its own races (sync.RaceError).
func passing(err error) error {
	if errors.Is(err, ErrSavedUnread) {
		return nil
	}
	var race *sync.RaceError
	if errors.As(err, &race) {
		return nil
	}
	for _, k := range []struct{ is, kind error }{
		{sync.ErrNoKey, ErrKeyPending},
		{sync.ErrForbidden, ErrWriteLost},
		{sync.ErrConflict, ErrNotSaved},
	} {
		if errors.Is(err, k.is) {
			return k.kind
		}
	}
	return nil
}
