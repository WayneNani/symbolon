package sync

import (
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// The one way in which an operation adds its own entries to a vault log: it builds them on a scratch copy of the log,
// where they are validated before anything is uploaded (vaultChange), and uploads them (upload). Every step an entry of
// the own account needs before or after its upload belongs here; repeat starts an operation over that lost a race, and
// disarm takes the right to write from the accounts it is about to remove (bind.go, mirror.go).
// AppendVault is the other way, for entries that were signed before: they cannot be built again.

// step is a part of an upload.
type step func(ctx context.Context) error

func (e *Engine) wrapStep(wrap account.Blob) step {
	return func(ctx context.Context) error { return e.putWrap(ctx, wrap) }
}

// vaultChange is what one operation adds to one vault log.
type vaultChange struct {
	staged   // the scratch copy, the new entries in order and the first entry that the copy refused
	e        *Engine
	log      *logs.VaultLog // the scratch copy: what the log is with the entries
	orgRef   *LogRef        // for the entries of an org-owned vault (VL-7)
	identity *crypto.AuthorityKeys
	before   step             // uploaded before the entries, or nil: the keyring wrap of the TK that they introduce
	follow   []Followup       // performed in order once the server serves the entries (SH-9)
	bound    logs.HeadBinding // the end of the head chain that every entry of the change names (HD-12)

	// How the uploads differ:
	switches bool // the operation moves the mark to the entries itself (FR-8): they are read back without a sync
}

// change starts a change on a scratch copy that the operation may append to.
func (e *Engine) change(scratch *logs.VaultLog, orgRef *LogRef, identity *crypto.AuthorityKeys) *vaultChange {
	return &vaultChange{staged: staged{scratch: scratch}, e: e, log: scratch, orgRef: orgRef, identity: identity}
}

// scratchVault replays the copy of a vault log that was synced in this operation. A replay, not a Clone: it resolves
// the signers again and thereby fetches the logs that the new entries and envelopes need (replayedOrgRef,
// rotateEnvelopes).
func (e *Engine) scratchVault(vault ID) (*logs.VaultLog, error) {
	entries := e.vault(vault).log.Entries()
	scratch, err := logs.ReplayVault(vault, resolver{e}, entries)
	// The entries were validated before, but a log they name could not be fetched.
	return scratch, anchorPendingOnly(scratch, entries, err)
}

// add signs the next entry and appends it to the scratch copy. A refusal is kept in err, and nothing is appended after
// it: the operation returns err before it uploads.
func (c *vaultChange) add(typ string, body any) *logs.Entry {
	return c.staged.add(c.e.nextEntry(c.log, typ, body, c.orgRef, c.identity))
}

// addRotate adds a rotate to a fresh TK with an envelope for every remaining principal except the own account (VL-5) and
// the wrap of the TK for the own keyring (TK-2). It returns the TK and its epoch. The device was checked (writerOf).
func (c *vaultChange) addRotate(d *account.Device) (uint64, crypto.Secret, error) {
	vault := c.log.Vault()
	tk, epoch := newTK(), c.log.LastEpoch()+1
	refs, envs, err := c.e.rotateEnvelopes(c.log, c.identity, vault, epoch, tk)
	if err != nil {
		return 0, nil, err
	}
	rot := c.add(logs.TypeRotate, logs.VaultRotateBody{Epoch: epoch, TKCommit: logs.TKCommit(vault, epoch, tk),
		Envelopes: refs, Head: c.bound})
	if c.err != nil {
		return 0, nil, c.err
	}
	for i := range envs {
		envs[i].Entry = rot.Ref()
	}
	c.follow = append(c.follow, envs...)
	c.before = c.e.wrapStep(must(d.KeyringWrap(c.log, epoch, tk))) // the TK matches the rotate
	return epoch, tk, nil
}

// upload brings a change to the server: first the keyring wrap (a wrap whose entry never arrives is orphaned and
// harmless, TK-1; an entry without the wrap would lose the TK), then the entries with their follow-ups (send). A vault
// log that waits for the anchor of another account (AN-1) does not hold up the follow-ups; the wait is returned after
// them.
func (e *Engine) upload(ctx context.Context, w *ClientState, c *vaultChange) error {
	vault := c.log.Vault()
	if err := e.send(ctx, c.log, c.before, c.entries, c.follow, func() error {
		if c.switches {
			return e.served(ctx, c.entries)
		}
		return e.synced(ctx, vault, c.entries, e.syncVaultLog(ctx, w, vault, e.vault(vault)))
	}); err != nil {
		return err
	}
	// Attempts that lost their race left follow-ups: this one performed those for the mirror, and the entries of the others
	// never landed.
	w.Outbox = slices.DeleteFunc(w.Outbox, func(f Followup) bool { return isStaged(c.follow, f) || neverLanded(c.log, f) })
	return nil
}

// neverLanded reports whether another entry holds the position of the entry in l that f follows.
func neverLanded(l *logs.VaultLog, f Followup) bool {
	if f.Log != l.ID() || ofMirror(f) {
		return false
	}
	return errors.Is(l.Contains(f.Entry), logs.ErrFork)
}

// send keeps the order of every upload of log entries with follow-ups: the follow-ups are saved first, in a state
// write of their own (SH-9), so that an interruption anywhere leaves them for Resume; then before, if any, and the entries
// are uploaded (a genesis registers its vault first), then read back (SY-9), and only then the follow-ups are
// performed. A step that fails ends it, except a read-back that found the entries in a log that waits for an anchor (AN-1).
// l is the log with the entries. All of it goes in one request if the transport can (SY-12).
func (e *Engine) send(ctx context.Context, l container, before step, entries []*logs.Entry, follow []Followup,
	readBack func() error) error {
	if err := e.stage(follow); err != nil {
		return err
	}
	upload := func(ctx context.Context) error {
		if before != nil {
			if err := before(ctx); err != nil {
				return err
			}
		}
		return e.appendAll(ctx, entries)
	}
	end, err := e.together(ctx, func(ctx context.Context) {
		_ = upload(ctx)
		_ = e.complete(ctx, l, follow)
		for _, en := range entries[:min(len(entries), 1)] {
			e.readLog(ctx, en.Log)
		}
	})
	if err != nil {
		return err
	}
	defer end()
	if err := upload(ctx); err != nil {
		return err
	}
	waits := readBack()
	if waits != nil && !errors.Is(waits, logs.ErrAnchorPending) {
		return waits
	}
	if err := e.complete(ctx, l, follow); err != nil {
		return err
	}
	return waits
}
