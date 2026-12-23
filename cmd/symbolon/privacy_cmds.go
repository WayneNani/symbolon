package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Account deletion, data export and the audit view (spec/05 §15, AP 2.9).

const accountUsage = "delete | export --out FILE [--plaintext] | export --open FILE --out FILE"

// cmdAccount: account delete | export.
func cmdAccount(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr("account %s", accountUsage)
	}
	switch args[0] {
	case "delete":
		return accountDelete(ctx, e, args[1:])
	case "export":
		return accountExport(ctx, e, args[1:])
	}
	return usageErr("account %s", accountUsage)
}

// accountDelete deletes the account at the server (05 §15.1): the user types the handle, the device authority signs
// the request (AD-1); afterwards the data directory is removed (AD-8).
func accountDelete(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "account delete", "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("account delete takes no arguments")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "This deletes the account %s at %s irreversibly: its devices, recovery codes, machines, share\n"+
		"links and every vault only it can open. Shared vaults keep what it wrote for their other members.\n"+
		"Export first if you want to keep your data: symbolon account export --out FILE\n", x.f.Handle, x.f.Server)
	typed, err := e.line("Type the account handle to delete it: ")
	if err != nil {
		return err
	}
	if typed != x.f.Handle {
		return cliError("the handle does not match; nothing was deleted")
	}
	blockers, err := x.conn.DeleteAccount(ctx, typed)
	if errors.Is(err, client.ErrBlocked) {
		for _, b := range blockers {
			what, name := "vault", x.vaultName(b.ID)
			if b.Org {
				what, name = "org", x.orgName(b.ID)
			}
			fmt.Fprintf(e.stderr, "You are the only admin of %s %s (%d other members).\n", what, name, b.Members)
		}
		return cliError("the account is the only admin or owner of a shared vault or org; hand it over " +
			"(share --role admin, org role … owner) or remove the other members first; nothing was deleted")
	}
	var wait *client.DeletionWaitError
	if errors.As(err, &wait) {
		return cliError("this device was added less than 7 days ago and cannot delete the account before " +
			wait.From.UTC().Format("2006-01-02 15:04 UTC") + ": a stolen session could add a device too. Delete it from a " +
			"device that was added earlier, or ask the operator of the server; nothing was deleted")
	}
	if err != nil {
		return err
	}
	if err := x.h.remove(); err != nil {
		return fmt.Errorf("the account is deleted, but the local data in %s could not be removed: %w", x.h.dir, err)
	}
	if err := deletePlatformSecret(ctx, e, x.f); err != nil {
		fmtNotice(e, "the device key in the Secret Service could not be removed: "+describe(err))
	}
	fmt.Fprintf(e.stdout, "Account %s deleted. The local data of this device was removed.\n", typed)
	return nil
}

// remove deletes the files of the data directory and the directory itself if nothing else is left in it.
func (h *home) remove() error {
	for _, name := range []string{fileDevice, filePlatform, fileJournal, dirSync, dirMachine, ".lock-" + lockSession} {
		if err := os.RemoveAll(filepath.Join(h.dir, name)); err != nil {
			return err
		}
	}
	_ = os.Remove(h.dir) // stays when it holds other files
	return nil
}

// Export (05 §15.2 EX-2…EX-4). The document, its container and the converters are in core/importer; this part
// collects what the device can decrypt and streams it into the file.

// accountExport writes the client export: encrypted under a fresh export code by default, in clear only after an
// explicit confirmation; --open decrypts an encrypted export.
func accountExport(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "account export", "--out FILE [--plaintext] | --open FILE --out FILE")
	out := fs.String("out", "", "file to write (created with mode 0600, never overwritten)")
	plaintext := fs.Bool("plaintext", false, "write the export unencrypted (every secret in clear)")
	open := fs.String("open", "", "decrypt this encrypted export (asks for its export code)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("account export takes no arguments besides its flags")
	}
	if *out == "" {
		return usageErr("account export needs --out")
	}
	if *open != "" {
		return openExport(e, *open, *out)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if *plaintext {
		fmt.Fprintln(e.stderr, "WARNING: the plaintext export contains every password, key and note in clear. Anyone "+
			"who reads the file has them.")
		typed, err := e.line(`Type "plaintext" to write it anyway: `)
		if err != nil {
			return err
		}
		if typed != "plaintext" {
			return cliError("not confirmed; nothing was written")
		}
		if err := writeNewWith(*out, func(w io.Writer) error { return x.writeExport(ctx, w) }); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Wrote the plaintext export to %s.\n", *out)
		return nil
	}
	code := crypto.GenerateCode()
	text, err := crypto.FormatCode(code)
	invariant(err) // a generated code always formats
	err = writeNewWith(*out, func(w io.Writer) error {
		ew, err := importer.NewExportWriter(w, code, e.clock())
		if err != nil {
			return err
		}
		if err := x.writeExport(ctx, ew); err != nil {
			return err
		}
		return ew.Close()
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Wrote the encrypted export to %s.\nExport code (shown only once; without it the file "+
		"cannot be opened):\n  %s\nOpen it with: symbolon account export --open %s --out FILE\nImport it with: "+
		"symbolon import %s\n", *out, text, *out, *out)
	return nil
}

// openExport decrypts an encrypted export with the code the user types and writes the JSON; a file that fails
// part-way leaves no output (EX-3).
func openExport(e *env, in, out string) error {
	f, err := os.Open(in) //nolint:gosec // G304: the user names the file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := importer.CheckExport(f); err != nil {
		if errors.Is(err, importer.ErrUnsupported) {
			return cliError("the export has an unsupported version")
		}
		return cliError("the file is not an encrypted Symbolon export")
	}
	typed, err := e.secret("Export code: ")
	if err != nil {
		return err
	}
	code, err := crypto.ParseCode(typed)
	if err != nil {
		return cliError("that is not a valid export code (" + describe(err) + ")")
	}
	_, err = f.Seek(0, io.SeekStart)
	invariant(err) // a regular file that was just read
	err = writeNewWith(out, func(w io.Writer) error { return importer.OpenExport(f, code, w) })
	var ie importer.Error
	switch {
	case errors.Is(err, importer.ErrPassword):
		return cliError("the code does not open this export")
	case errors.As(err, &ie):
		return cliError("the export is damaged or truncated; nothing was written")
	case err != nil:
		return err
	}
	fmt.Fprintf(e.stdout, "Wrote the decrypted export to %s. It contains every secret in clear.\n", out)
	return nil
}

// writeNew creates a file with mode 0600 and writes b; an existing file is never overwritten.
func writeNew(path string, b []byte) error {
	return writeNewWith(path, func(w io.Writer) error {
		_, err := w.Write(b)
		return err
	})
}

// writeNewWith creates a file with mode 0600 (an existing file is never overwritten) and fills it with write; when
// write or the file fails, the file is removed.
func writeNewWith(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the user names the file
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 1<<16)
	err = write(bw)
	if err == nil {
		err = bw.Flush()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// writeExport streams every vault the device can open and the server's metadata export (EX-1, EX-2) as JSON.
func (x *device) writeExport(ctx context.Context, w io.Writer) error {
	server, err := x.conn.ExportServerData(ctx)
	if err != nil {
		return err
	}
	l := x.d.Log()
	sw := importer.NewSymWriter(w, importer.SymHeader{Created: x.e.now().UTC().Format(time.RFC3339), Server: x.f.Server,
		Account: importer.SymAccount{ID: l.Account().String(), Handle: x.f.Handle,
			Fingerprint: crypto.Fingerprint(l.GenesisKid())}})
	dir, err := x.directory()
	if err != nil {
		return err
	}
	ids := append([]logs.ID{x.personal()}, dirIDs(dir)...)
	for _, v := range x.shared {
		if !containsID(ids, v) {
			ids = append(ids, v)
		}
	}
	for _, v := range ids {
		if why := x.exportBlocked(v); why != "" {
			fmtNotice(x.e, fmt.Sprintf("vault %s is left out of the export: %s (13 PO-6)", x.vaultName(v), why))
			continue
		}
		es, err := x.entries(v)
		if err != nil {
			return err
		}
		sw.Vault(v.String(), string(x.eng.VaultLog(v).Kind()), x.vaultName(v))
		for _, en := range es {
			if en.plain != nil && en.plain.IsTombstone() {
				continue
			}
			it, err := x.exportItem(ctx, v, en.id)
			if err != nil {
				return err
			}
			sw.Item(it)
		}
	}
	return sw.Close(server)
}

func containsID(ids []logs.ID, id logs.ID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// exportHistoryDepth is the history window of the export (HI-3: the CLI's maximum); a test lowers it.
var exportHistoryDepth = maxHistoryDepth

// exportItem returns an item with its history (the window of HI-3) and the content of its attachments, each at its
// newest occurrence (EX-2). A history that ends early says why; any other failure stops the export.
func (x *device) exportItem(ctx context.Context, v, id logs.ID) (*importer.SymItem, error) {
	cur, hist, err := x.eng.History(ctx, v, id, exportHistoryDepth)
	end := ""
	switch {
	case errors.Is(err, sync.ErrMissing):
		end = importer.HistoryWithheld
	case errors.Is(err, sync.ErrNoKey):
		end = importer.HistoryNoKey
	case err != nil:
		return nil, err
	case len(hist) == exportHistoryDepth:
		if hist[len(hist)-1].Header.Prev != nil {
			end = importer.HistoryWindow
		}
	}
	seen := map[items.ID]bool{}
	revs := make([]importer.SymRevision, 0, 1+len(hist))
	for _, r := range append([]*items.Revision{cur}, hist...) {
		revs = append(revs, x.exportRevision(ctx, v, r, seen))
	}
	return &importer.SymItem{ID: id.String(), SymRevision: revs[0], History: revs[1:], HistoryEnd: end}, nil
}

// exportRevision converts one revision; the content of an attachment not seen in a newer revision is downloaded
// through this revision while the document is written (AT-10, HI-9).
func (x *device) exportRevision(ctx context.Context, v logs.ID, r *items.Revision, seen map[items.ID]bool) importer.SymRevision {
	p, err := r.Plain()
	if err != nil {
		p = nil // outside the schema (IT-13): exported as unsupported
	}
	sr := importer.SymRevisionOf(r.Header.Rev, p)
	for i := range sr.Attachments {
		ref := &p.Attachments[i]
		if seen[ref.ID] {
			continue
		}
		seen[ref.ID] = true
		sr.Attachments[i].Content = func(w io.Writer) error { return sync.DownloadAttachment(ctx, x.conn, v, r, ref, w) }
	}
	return sr
}

// Audit view (05 §15.3 AU-4).

// vaultAudit prints the access records of a vault, newest first, as the server reports them.
func (x *device) vaultAudit(ctx context.Context, name string, limit int) error {
	if limit < 1 {
		return usageErr("--limit must be at least 1")
	}
	v, err := x.resolveVault(name)
	if err != nil {
		return err
	}
	recs, err := x.conn.VaultAudit(ctx, v, limit)
	if errors.Is(err, sync.ErrForbidden) {
		return fmt.Errorf("only the admins of a vault see its access records: %w", err)
	}
	if err != nil {
		return err
	}
	titles := map[logs.ID]string{}
	es, _ := x.entries(v) // titles are a convenience; ids are shown without them
	for _, en := range es {
		if en.plain != nil {
			titles[en.id] = en.plain.Title
		}
	}
	fmt.Fprintf(x.e.stdout, "Access records of vault %s, newest first, as the server reports them (not verifiable):\n",
		x.vaultName(v))
	for _, r := range recs {
		fmt.Fprintln(x.e.stdout, auditLine(r, titles, x.accountName(r.Account)))
	}
	if len(recs) == 0 {
		fmt.Fprintln(x.e.stdout, "  (none)")
	}
	return nil
}

// auditLine formats one record: time, who (the account's name, or the machine), from which authority, what.
func auditLine(r client.AuditRecord, titles map[logs.ID]string, account string) string {
	who := account
	if r.Machine != (logs.ID{}) {
		who = "machine " + shortID(r.Machine)
	}
	device := "-"
	if r.Authority != (logs.ID{}) {
		device = shortID(r.Authority)
	}
	what := r.Kind + " " + shortID(r.Object)
	if t := titles[r.Object]; t != "" {
		what += " " + t
	}
	if r.Number != nil {
		what += fmt.Sprintf(" #%d", *r.Number)
	}
	return strings.Join([]string{"  " + r.At.UTC().Format(time.RFC3339), who, device, what}, "  ")
}
