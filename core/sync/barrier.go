package sync

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Barriers (04 HD-11): vault-log entries that name the last head which counts for the positions before them. core/logs
// checks them in the log, core/items along the head chain. What remains here: the heads are fetched again when the log
// moved on after them, and the log's mark survives a chain that contradicts it.

// maxHeadRefetch is how often one sync fetches the heads of a vault again because the log brought a barrier beyond their
// end meanwhile.
const maxHeadRefetch = 5

// syncHeads fetches the head records from the last accepted head on and accepts the chain after it. A chain that ends
// before a head which the log names is withheld (ErrMissing), unless the log was fetched again after the heads (04 SY-8)
// and brought the barrier with it: then the heads are fetched again. A log that moves on every time is ErrConflict (try
// again). A violation of HD-11 stops the heads only: the log's mark and copy are kept (07 CS-10).
func (e *Engine) syncHeads(ctx context.Context, w *ClientState, id ID, v *vaultReplica) ([]*items.Revision, error) {
	for range 1 + maxHeadRefetch {
		known := v.log.Len()
		revs, err := e.acceptHeads(ctx, w, id, v)
		if !violates(err) {
			return revs, err
		}
		if kerr := e.keepLog(id, v.log); kerr != nil {
			return nil, errors.Join(err, kerr)
		}
		if !errors.Is(err, ErrMissing) {
			return nil, err
		}
		if v.log.Len() == known && ReadsAgain(ctx) {
			return nil, err
		}
		ctx = Again(ctx)
	}
	return nil, fmt.Errorf("%w: the vault log and its heads changed again and again during the sync", ErrConflict)
}

// errUnread is the reason of a SentError if the sync after the upload of a head did not come to an end (syncHeads). It is
// no ErrConflict: the head did not lose its race.
const errUnread Error = "sync: the vault changed again and again while it was read back: sync again"

// SentError is a sync that failed after the server had taken the own head: the change is stored, whatever the reason in
// Err says about the vault. A caller that wrote it again would store it twice. It matches Err.
type SentError struct{ Err error }

// Error implements the error interface.
func (s *SentError) Error() string {
	return fmt.Sprintf("sync: the change was sent, but the vault could not be read back: %v", s.Err)
}

// Unwrap returns why the vault could not be read back.
func (s *SentError) Unwrap() error { return s.Err }

// violates reports whether err is a head chain that contradicts a barrier or ends before the head it names (HD-11).
func violates(err error) bool {
	var b *items.BarrierError
	return errors.As(err, &b)
}

// keepLog persists the mark and the copy of a validated vault log although the operation fails: a restart must not
// forget the barrier that stopped the heads, or the server could withhold it again. If the operation dropped own entries
// of the log before (FR-9), that is kept too, with the head state it removed (FR-10): a later sync would not find the
// divergence again.
func (e *Engine) keepLog(id ID, l *logs.VaultLog) error {
	log := vaultLog(id)
	if markOf(e.st, log) == lastRef(l) {
		return nil // also after a drop: until then the mark names an entry that the log does not hold
	}
	i := slices.IndexFunc(e.call.drops, func(d LogDrop) bool { return d.Log == log })
	if err := e.persist(func(st *ClientState) {
		setMark(st, log, lastRef(l))
		setCopy(st, log, l.Entries())
		if i >= 0 {
			forgetHeads(st, id)
		}
	}); err != nil {
		return err
	}
	if i >= 0 {
		e.dropped = append(e.dropped, e.call.drops[i])
		e.call.drops = slices.Delete(e.call.drops, i, i+1)
	}
	return nil
}

// buildable checks that a head may be written on the accepted chain of a vault (HD-11): ErrFork if the accepted head
// contradicts a barrier of the log. If the log names a head that is not accepted yet, the chain went on: ErrConflict, as
// for a lost race (sync and write again).
func (e *Engine) buildable(vault ID) error {
	err := classify(e.vault(vault).state.CheckBarriers(e.auth))
	if errors.Is(err, ErrMissing) {
		return fmt.Errorf("%w: the vault log names a head that this device has not read", ErrConflict)
	}
	return err
}
