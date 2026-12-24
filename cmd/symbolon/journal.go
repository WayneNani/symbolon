package main

import (
	"context"
	"fmt"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// The journal of a rotation, its upload with the server-side revocation, the completion of a pending rotation and
// the re-anchoring are shared with the desktop app (internal/devicelayer, OI-73); this file binds them to the CLI's
// device session.
const fileJournal = devicelayer.FileJournal

type (
	journalFile = devicelayer.Journal
	journalEnv  = devicelayer.JournalEnv
	journalBlob = devicelayer.JournalBlob
)

// layer returns the shared maintenance over this device session.
func (x *device) layer() *devicelayer.Session {
	return &devicelayer.Session{Eng: x.eng, D: x.d, Conn: x.conn, Files: x.h.files(),
		Seal:     func(saved []byte) []byte { return sealSaved(x.kek, x.f.Authority, saved) },
		Save:     x.save,
		Writable: x.writable,
		Notice:   func(msg string) { fmtNotice(x.e, msg) },
		Describe: x.explain,
		Sleep:    x.e.sleep,
		Vaults:   x.reanchorVaults,
		Orgs:     x.reanchorOrgs,
	}
}

// reanchorVaults lists the secrets vaults of the directory, then the vaults shared with the account, then the shared
// vaults that refreshShared could not sync, for example because they wait for a release (03 AN-4): the own vault rotation
// applies to them as well (03 AN-2), and the re-anchoring reports them.
func (x *device) reanchorVaults() ([]devicelayer.Vault, error) {
	dir, err := x.directory()
	if err != nil {
		return nil, err
	}
	var out []devicelayer.Vault
	for _, v := range dir {
		_, unsynced := x.waiting[v.id]
		out = append(out, devicelayer.Vault{ID: v.id, Name: v.name, Unsynced: unsynced})
	}
	for _, v := range x.shared {
		out = append(out, devicelayer.Vault{ID: v, Name: x.vaultName(v)})
	}
	for _, v := range x.held {
		out = append(out, devicelayer.Vault{ID: v, Name: x.vaultName(v), Unsynced: true})
	}
	return out, nil
}

// reanchorOrgs lists the orgs of the directory's org records, with the genesis where the record keeps it (PN-4).
func (x *device) reanchorOrgs() ([]devicelayer.Org, error) {
	orgs, err := x.records(orgTag)
	if err != nil {
		return nil, err
	}
	var out []devicelayer.Org
	for _, r := range orgs {
		org, ok := idField(r, orgLabel)
		if !ok {
			continue
		}
		o := devicelayer.Org{ID: org, Name: r.name}
		if ref, ok := orgRef(r); ok {
			o.Genesis = &ref.Genesis
		}
		out = append(out, o)
	}
	return out, nil
}

// loadJournal returns the stored journal, or nil (devicelayer.ErrJournal if it does not decode).
func loadJournal(h *home) (*journalFile, error) { return devicelayer.LoadJournal(h.files()) }

// restoreWithJournal restores the device with the journal's saved state if the server holds the journalled
// rotation (devicelayer.RestoreWithJournal); the journal's state is sealed under KEK_dev like the device record's.
func restoreWithJournal(l *logs.AccountLog, saved *account.Saved, j *journalFile, o account.Options,
	k crypto.Secret) (*account.Device, bool, error) {
	return devicelayer.RestoreWithJournal(l, saved, j, o, func(sealed []byte) (*account.Saved, error) {
		return openSaved(k, saved.Authority, sealed)
	})
}

// settleJournal finishes or drops a journal found at startup.
func (x *device) settleJournal(ctx context.Context, j *journalFile, applied bool) error {
	return x.layer().SettleJournal(ctx, j, applied)
}

// completeRotation completes a rotation that removals left pending (AL-5).
func (x *device) completeRotation(ctx context.Context) error { return x.layer().CompleteRotation(ctx) }

func fmtNotice(e *env, msg string) { fmt.Fprintf(e.stderr, "symbolon: %s\n", displaySafe(msg)) }

// rotatePublish uploads the output of a rotation, revokes the removed authorities and re-anchors (AN-2).
func (x *device) rotatePublish(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	return x.layer().RotatePublish(ctx, out, removed...)
}

// rotateUpload uploads the output of a rotation with a journal and revokes the removed authorities (05 RV-5).
func (x *device) rotateUpload(ctx context.Context, out *account.Output, removed ...logs.ID) error {
	return x.layer().RotateUpload(ctx, out, removed...)
}

// reanchor runs AN-2 right after this device rotated the account.
func (x *device) reanchor(ctx context.Context) error { return x.layer().Reanchor(ctx) }

// resumeRevocations performs the server-side revocations an earlier run left pending (05 RV-5).
func (x *device) resumeRevocations(ctx context.Context) { x.layer().ResumeRevocations(ctx) }

// orgRefused reports whether the server refused an org log to the account: it is no longer a member (RV-3).
func orgRefused(err error) bool { return devicelayer.OrgRefused(err) }

// reportConflicts names the accounts, orgs and machines for which the other device's handover holds another key than
// this device (07 HO-2, HO-3): this device keeps its own.
func reportConflicts(e *env, ids []logs.ID) {
	for _, id := range ids {
		fmtNotice(e, fmt.Sprintf("SECURITY: your other device knows another key for the account, org or machine %s than "+
			"this device; nothing was changed here. Compare the safety number before you share with it", shortID(id)))
	}
}
