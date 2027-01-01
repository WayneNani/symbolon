package sync

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
)

// recheck runs check, which validates objects that the server served (log entries, heads) against the engine's log
// copies. The copies were fetched before the objects or earlier in the operation, so an honest object can name a
// position that a copy does not hold yet (04 SY-8). recheck then fetches that log once more and checks the same objects
// again: every log they name is then at least as new as they are. A log is fetched again at most once, so a server that
// withholds its end gets the same error (ErrRollback) and no loop. If the log cannot be fetched again, that error is
// returned: nothing is accepted, but a lost connection is no proof of a rollback. Only a reference is checked again
// (logs.BeyondError): a log that ends below a copy or a high-water mark fails at once (FR-2), also when it is fetched
// again.
func (e *Engine) recheck(ctx context.Context, w *ClientState, check func() error) error {
	again := map[logs.LogID]bool{}
	for {
		err := check()
		var b *logs.BeyondError
		if !errors.As(err, &b) {
			return classify(err)
		}
		if again[b.Log] {
			return classify(err)
		}
		again[b.Log] = true
		if rerr := e.refetch(ctx, w, b.Log); rerr != nil {
			return fmt.Errorf("fetching a log again: %w", rerr)
		}
	}
}

// refetch advances the copy of a log that was already fetched in this operation. The keys of new epochs of a vault log
// are loaded with it: the heads that name its new entries are sealed under them.
func (e *Engine) refetch(ctx context.Context, w *ClientState, id logs.LogID) error {
	ctx = Again(ctx)
	switch id.Kind {
	case logs.KindVault:
		if err := e.currentVault(ctx, w, id.ID, e.vault(id.ID)); err != nil {
			return err
		}
		return e.missingKeys(ctx, w, id.ID)
	case logs.KindOrg:
		_, err := e.syncOrg(ctx, w, id.ID)
		return err
	default:
		return e.refetchAccount(ctx, w, id.ID)
	}
}

func (e *Engine) refetchAccount(ctx context.Context, w *ClientState, id ID) error {
	if id == e.ownAccount() {
		return e.catchUp(ctx, w)
	}
	c := *e.call
	c.ctx = ctx
	_, err := e.fetchPeer(&c, id)
	return err
}

// catchUp syncs the own account log inside an operation that returns no notices; Notices keeps them (AL-11).
func (e *Engine) catchUp(ctx context.Context, w *ClientState) error {
	n, err := e.syncAccount(ctx, w)
	e.noticed = append(e.noticed, n...)
	return err
}

// Notices returns the account-log notices (AL-11) of entries that this engine took in outside SyncAccount and Sync,
// which return theirs: while it checked served objects again (04 SY-8) or compared a handover or gossip (07 XC-2).
func (e *Engine) Notices() []Notice { return slices.Clone(e.noticed) }
