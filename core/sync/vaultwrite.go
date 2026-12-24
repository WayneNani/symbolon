package sync

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// The one way in which an operation adds its own entries to a vault log: it builds them on a scratch copy of the log,
// where they are validated before anything is uploaded (vaultChange), and uploads them (upload). Every step an entry of
// the own account needs before or after its upload belongs here; againOnConflict repeats an operation that lost a race.
// AppendVault is the other way, for entries that were signed before: they cannot be built again.

// vaultChange is what one operation adds to one vault log.
type vaultChange struct {
	staged   // the scratch copy, the new entries in order and the first entry that the copy refused
	e        *Engine
	log      *logs.VaultLog // the scratch copy: what the log is with the entries
	orgRef   *LogRef        // for the entries of an org-owned vault (VL-7)
	identity *crypto.AuthorityKeys
	wrap     *account.Blob // the keyring wrap of the TK that the entries introduce, or nil
	follow   []Followup    // performed in order once the server serves the entries (SH-9)

	// How the uploads differ:
	unrecorded bool // the change has no follow-ups by design: no state write before the upload
	switches   bool // the operation moves the mark to the entries itself (FR-8): they are read back without a sync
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
		Envelopes: refs})
	if c.err != nil {
		return 0, nil, c.err
	}
	for i := range envs {
		envs[i].Entry = rot.Ref()
	}
	c.follow = append(c.follow, envs...)
	wrap := must(d.KeyringWrap(c.log, epoch, tk)) // the TK matches the rotate
	c.wrap = &wrap
	return epoch, tk, nil
}

// upload brings a change to the server: first the keyring wrap (a wrap whose entry never arrives is orphaned and
// harmless, TK-1; an entry without the wrap would lose the TK), then the entries with their follow-ups (send). A vault
// log that waits for the anchor of another account (AN-1) does not hold up the follow-ups; the wait is returned after
// them.
func (e *Engine) upload(ctx context.Context, w *ClientState, c *vaultChange) error {
	if c.wrap != nil {
		if err := e.putWrap(ctx, *c.wrap); err != nil {
			return err
		}
	}
	vault := c.log.Vault()
	return e.send(ctx, c.entries, c.follow, !c.unrecorded, func() error {
		if c.switches {
			return e.served(ctx, c.entries)
		}
		return e.synced(ctx, vault, c.entries, e.syncVaultLog(ctx, w, vault, e.vault(vault)))
	})
}

// send keeps the order of every upload of log entries with follow-ups: with record, the follow-ups are saved first, in a
// state write of their own (SH-9), so that an interruption anywhere leaves them for Resume; then the entries are
// uploaded, then read back (SY-9), and only then the follow-ups are performed. A step that fails ends it, except a
// read-back that found the entries in a log that waits for an anchor (AN-1).
func (e *Engine) send(ctx context.Context, entries []*logs.Entry, follow []Followup, record bool,
	readBack func() error) error {
	if record {
		if err := e.stage(follow); err != nil {
			return err
		}
	}
	if err := e.appendAll(ctx, entries); err != nil {
		return err
	}
	waits := readBack()
	if waits != nil && !errors.Is(waits, logs.ErrAnchorPending) {
		return waits
	}
	if err := e.complete(ctx, follow); err != nil {
		return err
	}
	return waits
}

// againOnConflict runs attempt and, if it lost the race for a log position (ErrConflict), once more with again set.
// Each attempt is an operation of its own (run): the second one starts from the state that the first one left and
// prepares its entries anew.
func againOnConflict(attempt func(again bool) error) error {
	err := attempt(false)
	if errors.Is(err, ErrConflict) {
		return attempt(true)
	}
	return err
}
