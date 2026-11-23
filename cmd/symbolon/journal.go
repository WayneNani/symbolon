package main

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Journal of a rotation (05 §18 RB-4 for a process that may die): before this device uploads a rotation (devices
// rm, completing a recovery, completing a pending rotation) it stores the new saved device state and the
// operation's output. If the upload breaks off after the rotate entry reached the server, the device would
// otherwise have lost the new AK (no other authority delivers it to the device that rotated). The next run restores
// with the journal's state when the server holds the rotation, uploads the rest of the output again (envelopes and
// wraps get new ids, personal-vault entries the server already holds are skipped) and re-anchors (AN-2).
const fileJournal = "journal"

type journalFile struct {
	V         uint64        `cbor:"v"`
	Saved     []byte        `cbor:"saved"`
	Account   [][]byte      `cbor:"account"`
	Vault     [][]byte      `cbor:"vault"`
	Envelopes []journalEnv  `cbor:"envelopes"`
	Blobs     []journalBlob `cbor:"blobs"`
}

type journalEnv struct {
	Entry     logs.Hash  `cbor:"entry"`
	Recipient crypto.Kid `cbor:"recipient"`
	Bytes     []byte     `cbor:"bytes"`
}

type journalBlob struct {
	Kind  string    `cbor:"kind"`
	Ref   logs.Hash `cbor:"ref"`
	Bytes []byte    `cbor:"bytes"`
	Vault logs.ID   `cbor:"vault"`
	Epoch uint64    `cbor:"epoch"`
}

// writeJournal stores the journal of an operation whose output is about to be uploaded.
func (x *device) writeJournal(out *account.Output) error {
	j := journalFile{V: 1, Saved: sealSaved(x.kek, x.f.Authority, x.d.Saved().Encode()), Account: encodeAll(out.Account), Vault: encodeAll(out.Vault),
		Envelopes: []journalEnv{}, Blobs: []journalBlob{}}
	for _, e := range out.Envelopes {
		j.Envelopes = append(j.Envelopes, journalEnv{Entry: e.Entry, Recipient: e.Recipient, Bytes: e.Bytes})
	}
	for _, b := range out.Blobs {
		j.Blobs = append(j.Blobs, journalBlob{Kind: b.Kind, Ref: b.Ref, Bytes: b.Bytes, Vault: b.Vault, Epoch: b.Epoch})
	}
	raw, _ := cbor.Marshal(j) // fixed types always encode
	return x.h.files().Save(fileJournal, raw)
}

// clearJournal removes the journal after the operation completed (an empty file means none).
func (x *device) clearJournal() error { return x.h.files().Save(fileJournal, []byte{}) }

func encodeAll(es []*logs.Entry) [][]byte {
	out := make([][]byte, 0, len(es))
	for _, e := range es {
		out = append(out, e.Encode())
	}
	return out
}

// loadJournal returns the stored journal, or nil. A journal that cannot be read is an error, not "no journal":
// running without it could restore the state from before an interrupted rotation.
func loadJournal(h *home) (*journalFile, error) {
	raw, err := h.files().Load(fileJournal)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var j journalFile
	if err := cbor.Unmarshal(raw, &j); err != nil {
		return nil, cliError("the journal does not decode")
	}
	return &j, nil
}

// output rebuilds the operation's output from the journal.
func (j *journalFile) output() (*account.Output, error) {
	acct, err := decodeEntries(j.Account)
	if err != nil {
		return nil, err
	}
	vault, err := decodeEntries(j.Vault)
	if err != nil {
		return nil, err
	}
	out := &account.Output{Account: acct, Vault: vault}
	for _, e := range j.Envelopes {
		out.Envelopes = append(out.Envelopes, account.Envelope{Entry: e.Entry, Recipient: e.Recipient, Bytes: e.Bytes})
	}
	for _, b := range j.Blobs {
		out.Blobs = append(out.Blobs, account.Blob{Kind: b.Kind, Ref: b.Ref, Bytes: b.Bytes, Vault: b.Vault, Epoch: b.Epoch})
	}
	return out, nil
}

// restoreWithJournal restores the device with the journal's saved state if the server holds the journalled
// rotation, else with the regular saved state. It reports whether the journal applies. The journal's saved state is
// sealed under KEK_dev like the device record's (07 CS-12).
func restoreWithJournal(l *logs.AccountLog, saved *account.Saved, j *journalFile, o account.Options,
	k crypto.Secret) (*account.Device, bool, error) {
	if j != nil {
		js, err := openSaved(k, saved.Authority, j.Saved)
		if err == nil {
			if d, err := account.Restore(l, js, o); err == nil {
				return d, true, nil
			}
		}
	}
	d, err := account.Restore(l, saved, o)
	return d, false, err
}

// resume uploads what a journalled operation did not upload yet: the envelopes and wraps, and the personal-vault
// entries the server does not hold; then it re-anchors. The account entries are all on the server: the journal
// applies only if the account log holds the journalled rotate entry (restoreWithJournal), and the entries before it
// are chained into it.
func (x *device) resume(ctx context.Context, j *journalFile) error {
	out, err := j.output()
	if err != nil {
		return err
	}
	out.Account = nil
	pv := x.personal()
	// Without the journalled personal-vault rotate the log ends with entries of the superseded identity (anchor
	// pending, AN-1); then none of the journalled vault entries is on the server yet.
	if err := x.eng.SyncVaultLog(ctx, pv); err != nil && !errors.Is(err, logs.ErrAnchorPending) {
		return err
	}
	var vault []*logs.Entry
	for _, e := range out.Vault {
		if _, ok := x.eng.VaultLog(pv).Find(e.Hash()); !ok {
			vault = append(vault, e)
		}
	}
	out.Vault = vault
	if err := x.eng.Publish(ctx, out); err != nil {
		return err
	}
	if err := x.save(); err != nil {
		return err
	}
	if err := x.clearJournal(); err != nil {
		return err
	}
	return nil
}

// settleJournal finishes or drops a journal found at startup.
func (x *device) settleJournal(ctx context.Context, j *journalFile, applied bool) error {
	if applied {
		fmtNotice(x.e, "an interrupted rotation is completed")
		return x.resume(ctx, j)
	}
	if j != nil {
		return x.clearJournal()
	}
	return nil
}

// completeRotation completes a rotation that removals left pending (AL-5), for example after an upload broke off
// between the remove-authority entries and the rotate. Only a confirmed device does it.
func (x *device) completeRotation(ctx context.Context) error {
	if !x.d.Log().PendingRotation() {
		return nil
	}
	if x.writable() != nil {
		return nil
	}
	out, err := x.d.Rotate(logs.ReasonRemoval, x.eng.VaultLog(x.personal()))
	if err != nil {
		return err
	}
	fmtNotice(x.e, "a pending rotation is completed")
	return x.rotatePublish(ctx, out)
}

func fmtNotice(e *env, msg string) { _, _ = e.stderr.Write([]byte("symbolon: " + msg + "\n")) }

// rotatePublish uploads the output of a rotation and revokes the authorities it removes (rotateUpload), then
// re-anchors (AN-2).
func (x *device) rotatePublish(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	if err := x.rotateUpload(ctx, out, removed...); err != nil {
		return err
	}
	return x.reanchor(ctx)
}

// rotateUpload uploads the output of a rotation with a journal and revokes the removed authorities at the server
// right after the upload, before any re-anchoring (05 RV-5): they are staged in the client state before the upload,
// so that every later run retries a revocation that this one does not complete (resumeRevocations).
func (x *device) rotateUpload(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	if err := x.eng.StageRevocations(removed); err != nil {
		return err
	}
	if err := x.writeJournal(out); err != nil {
		return err
	}
	if err := x.publish(ctx, out); err != nil {
		return err
	}
	if err := x.clearJournal(); err != nil {
		return err
	}
	_, err := x.eng.RevokeRemoved(ctx, x.conn)
	return err
}
