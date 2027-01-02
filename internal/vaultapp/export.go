package vaultapp

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// Exports in the app (05 §15.2, 11 IE-20 to IE-22): the encrypted backup of everything, and files in clear for another
// password manager. The app asks again for what opens the device (present), so an unlocked and unattended device does not give
// everything away at once.

// formatBackup is the encrypted backup; the other formats are those of devicelayer.Export.Plain.
const formatBackup = "backup"

// ExportResult is a written export.
type ExportResult struct {
	// Saved is false when the user cancelled; the other fields are empty then.
	Saved bool `json:"saved"`
	// Code opens the backup. It is shown this once and stored nowhere.
	Code string `json:"code"`
	// Items is how many items a file in clear has.
	Items int `json:"items"`
	// Left names the vaults that are not in the file: this device cannot read them now, or their org forbids exports.
	Left []string `json:"left"`
	// Notes are what the format cannot hold: the item's title and "attachment", "passkey" or "ssh-key".
	Notes []ExportNote `json:"notes"`
}

// ExportNote is something an export left out.
type ExportNote struct {
	Title string `json:"title"`
	Code  string `json:"code"`
}

var exportNoteCodes = map[string]string{importer.OmitAttachments: "attachment", importer.OmitPasskey: "passkey",
	importer.OmitSSHKey: "ssh-key"}

// present asks again for what opens this device: the key store's prompt, or one of its security keys when the key store has no
// copy (07 KS-11, KS-14). pin is that of the TPM (CodeTPMPINRequired) or the key (CodePINRequired). verified reports whether
// what opened it verified the user by PIN, biometrics or device credential; with verifying a key store that does not is not
// asked (29 PA-5).
func (a *App) present(ctx context.Context, pin string, verifying bool) (verified bool, err error) {
	rec, err := with(a, func(s *session) (*record, error) { return s.rec, nil })
	if err != nil {
		return false, err
	}
	var ps crypto.Secret
	verified = keystore.Verifies(rec.KeyStore)
	err = keystore.ErrNotFound
	if rec.StoreID != "" && (verified || !verifying) {
		ps, err = a.storedPlatformSecret(ctx, rec, pin)
	}
	if errors.Is(err, keystore.ErrNotFound) {
		verified = true // a security key signs only with UV (05 SK-3)
		var end func()
		_, err = with(a, func(*session) (_ struct{}, err error) {
			ctx, end, err = a.beginKeyCeremony(ctx)
			return struct{}{}, err
		})
		if err == nil {
			ps, _, err = a.unwrapWithKey(ctx, rec, pin)
			end()
		}
	}
	ps.Wipe()
	return verified, err
}

// ask is present for what any key store may answer.
func (a *App) ask(ctx context.Context, pin string) error {
	_, err := a.present(ctx, pin, false)
	return err
}

// exporting prepares an export of the vaults with these ids, of all without any, and names those it leaves out.
func (s *session) exporting(vaultIDs []string) (*devicelayer.Export, []string) {
	wanted := func(id logs.ID) bool { return len(vaultIDs) == 0 || slices.Contains(vaultIDs, id.String()) }
	left := []string{}
	var vaults []devicelayer.Vault
	for _, v := range s.usable() {
		if wanted(v.id) && !slices.Contains(s.unsynced, v.id) {
			vaults = append(vaults, devicelayer.Vault{ID: v.id, Name: v.name})
		}
	}
	for _, v := range s.anchorVaults() {
		if v.Unsynced && wanted(v.ID) {
			left = append(left, v.Name)
		}
	}
	ok, refused := devicelayer.Exportable(s.eng, vaults)
	for _, v := range vaults {
		if refused[v.ID] != nil {
			left = append(left, v.Name)
		}
	}
	return &devicelayer.Export{Eng: s.eng, Conn: s.conn, Account: s.d.Log(), Server: s.rec.Server, Handle: s.rec.Handle,
		Now: s.app.cfg.Clock.Now(), Vaults: ok}, left
}

// writeExport writes the export in format into w.
func (s *session) writeExport(ctx context.Context, w io.Writer, format string, vaultIDs []string) (ExportResult, error) {
	x, left := s.exporting(vaultIDs)
	r := ExportResult{Saved: true, Left: left, Notes: []ExportNote{}}
	if format == formatBackup {
		code, err := x.WriteEncrypted(ctx, w)
		r.Code = code
		return r, err
	}
	doc, n, notes, err := x.Plain(format)
	if err != nil {
		return r, err
	}
	r.Items = n
	for _, note := range notes {
		r.Notes = append(r.Notes, ExportNote{Title: note.Title, Code: exportNoteCodes[note.Code]})
	}
	_, err = w.Write(doc)
	return r, err
}

// saveSecret asks for the user (present) and the user for a file, and fills the file with write. As for an attachment, the
// file appears when it is complete, and a lock meanwhile ends it without one. It reports whether the user chose a file.
func (a *App) saveSecret(ctx context.Context, pin, title, name string, write func(context.Context, *session, io.Writer) error) (bool, error) {
	return a.saveFile(ctx, func() error { return a.ask(ctx, pin) }, title, name, write)
}

// saveFile runs ask and then asks the user for a file, which it fills with write (saveSecret).
func (a *App) saveFile(ctx context.Context, ask func() error, title, name string,
	write func(context.Context, *session, io.Writer) error) (bool, error) {
	var path string
	return stillOpen(a, ctx, func() error {
		err := ask()
		if err == nil {
			path, err = a.cfg.Dialogs.SaveFile(title, name)
		}
		return err
	}, func(ctx context.Context, s *session) (bool, error) {
		if path == "" {
			return false, nil
		}
		err := replaceFile(ctx, path, func(w io.Writer) error { return write(ctx, s, w) })
		return err == nil, err
	})
}

// stillOpen asks the user something without the app's mutex and then runs fn, unless the app locked meanwhile.
func stillOpen[T any](a *App, ctx context.Context, ask func() error, fn func(ctx context.Context, s *session) (T, error)) (T, error) {
	var none T
	seq, err := with(a, func(*session) (uint64, error) { return a.lockSeq, nil })
	if err == nil {
		err = ask()
	}
	if err != nil {
		return none, err
	}
	return online(a, ctx, func(ctx context.Context, s *session) (T, error) {
		if a.lockSeq != seq {
			return none, CodeLocked
		}
		return fn(ctx, s)
	})
}

// exportNames are the file names proposed for the formats.
var exportNames = map[string]string{formatBackup: "symbolon-sicherung.symbolon", "cxf": "symbolon.cxf.json", "csv": "symbolon.csv"}

// ExportData writes the vaults with these ids, all without any, into a file the user chooses: format is "backup" (encrypted,
// with the code in the result), "cxf" or "csv" (in clear). The app asks for the user first
// (present), with pin for a security key.
func (b *Bindings) ExportData(format string, vaultIDs []string, pin string) (ExportResult, error) {
	return run(b, func(ctx context.Context) (ExportResult, error) {
		name, ok := exportNames[format]
		if !ok {
			return ExportResult{}, CodeInvalid
		}
		r := ExportResult{Left: []string{}, Notes: []ExportNote{}}
		_, err := b.app.saveSecret(ctx, pin, "Daten exportieren", name, func(ctx context.Context, s *session, w io.Writer) (err error) {
			r, err = s.writeExport(ctx, w, format, vaultIDs)
			return err
		})
		return r, err
	})
}

// Backup writes the encrypted backup of all vaults into the open file f, which it closes. On an error f may hold a part of it:
// the app removes the document it created.
func (m *Mobile) Backup(f *os.File) (ExportResult, error) {
	r, err := run(m.b, func(ctx context.Context) (ExportResult, error) {
		return stillOpen(m.b.app, ctx, func() error { return m.b.app.ask(ctx, "") },
			func(ctx context.Context, s *session) (ExportResult, error) {
				return s.writeExport(ctx, f, formatBackup, nil)
			})
	})
	if err := errors.Join(err, f.Close()); err != nil {
		return ExportResult{}, codeOf(err)
	}
	return r, nil
}
