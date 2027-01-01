package sync

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/WayneNani/symbolon/core/logs"
)

// Acknowledged writes (04 SY-9). A server can acknowledge a write and not keep it. The engine therefore reports a change
// as done only after the server served it back: a log entry in the validated copy after the sync that follows the
// upload, a head in the chain that this sync accepted, a wrap by fetching it. Otherwise the operation is ErrNotStored.
// Envelopes to other accounts and to machines have no read operation for the sender: their recipient notices.

// ErrNotStored: the server acknowledged a write and then did not serve it. The change is not stored: a removal that ends
// with this error removed nobody. Whatever the operation left pending (outbox, journal) stays for the next run.
const ErrNotStored Error = "sync: the server acknowledged the change but does not serve it: it is not stored"

// stored checks that a validated log copy, synced after the upload, holds the uploaded entries.
func stored(l chainCopy, entries []*logs.Entry) error {
	for _, en := range entries {
		got, ok := l.Entry(en.Seq)
		if !ok {
			return ErrNotStored
		}
		if got.Hash() != en.Hash() {
			return ErrNotStored
		}
	}
	return nil
}

// synced ends an upload of vault-log entries: err is the result of the sync after it.
func (e *Engine) synced(ctx context.Context, vault ID, entries []*logs.Entry, err error) error {
	if err != nil {
		return e.unsynced(ctx, entries, err)
	}
	return stored(e.vault(vault).log, entries)
}

// syncedOrg syncs an org log after an upload of entries to it.
func (e *Engine) syncedOrg(ctx context.Context, w *ClientState, entries []*logs.Entry) error {
	o, err := e.syncOrg(ctx, w, entries[0].Log.ID)
	if errors.Is(err, errNoOrgLog) {
		return ErrNotStored // not even the genesis
	}
	if err != nil {
		return e.unsynced(ctx, entries, err)
	}
	return stored(o, entries)
}

// unsynced ends an upload whose sync failed with err. An org or vault log that waits for an anchor (AN-1) may not have
// become the copy, so whether it holds the entries is read from the server: a caller that takes ErrAnchorPending for
// "done, the log still waits" must not get it for entries that the server dropped. An account log never waits.
func (e *Engine) unsynced(ctx context.Context, entries []*logs.Entry, err error) error {
	if errors.Is(err, logs.ErrAnchorPending) {
		if herr := e.served(ctx, entries); herr != nil {
			return herr
		}
	}
	return err
}

// served fetches one log from the first of the uploaded entries on and checks that it starts with them, for uploads
// that no successful sync follows. The entries are not empty.
func (e *Engine) served(ctx context.Context, entries []*logs.Entry) error {
	raw, err := e.cfg.Transport.GetLog(ctx, entries[0].Log, entries[0].Seq)
	if err != nil {
		return err
	}
	if len(raw) < len(entries) {
		return ErrNotStored
	}
	for i, en := range entries {
		if !bytes.Equal(raw[i], en.Encode()) {
			return ErrNotStored
		}
	}
	return nil
}

// accountStored checks after a sync of the own account log that the server served the uploaded entries: the copy holds
// them from the start (05 §18), so what counts is the acknowledged part.
func (e *Engine) accountStored(entries []*logs.Entry) error {
	for _, en := range entries {
		if en.Seq >= acknowledged(e.cfg.Account) {
			return ErrNotStored
		}
	}
	return stored(e.cfg.Account.Log(), entries)
}

// headStored checks that the chain which the last sync of the vault accepted holds the uploaded head, at whatever
// position from its end.
func (v *vaultReplica) headStored(head []byte) error {
	for _, r := range v.accepted {
		if bytes.Equal(r.Head, head) {
			return nil
		}
	}
	return ErrNotStored
}

// putOwn stores an envelope or wrap of the own account and fetches it again, with all of the recipient: one request answers
// for several (together).
func (e *Engine) putOwn(ctx context.Context, env Envelope) error {
	if _, err := e.cfg.Transport.PutEnvelope(ctx, env); err != nil {
		return err
	}
	got, err := e.cfg.Transport.GetEnvelopes(ctx, env.Recipient, 0)
	if err != nil {
		return err
	}
	if e.plans {
		return nil
	}
	for _, g := range got {
		if bytes.Equal(g.Payload, env.Payload) {
			return nil
		}
	}
	return ErrNotStored
}

// incomplete renames ErrNotStored for a part that follows entries the server holds: the change itself is stored.
func incomplete(err error) error {
	if errors.Is(err, ErrNotStored) {
		return fmt.Errorf("%w: the change is stored, but a key or an entry that completes it is not", ErrMissing)
	}
	return err
}
