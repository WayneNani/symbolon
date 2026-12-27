package devicelayer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Export of what the device can decrypt (05 §15.2 EX-1 to EX-4, 11 IE-20 to IE-22). The document, its container and the
// converters are in core/importer; this part collects the content.

// ErrExportForbidden: the policy of the org that owns the vault forbids exports (13 PO-6).
var ErrExportForbidden = errors.New("devicelayer: the org's policy forbids exporting it")

// personalName is the name of the personal vault in exports.
const personalName = "personal"

// exportDepth is the history window of the export (HI-3); a test lowers it.
var exportDepth = 100

// ExportConn serves what the engine does not hold.
type ExportConn interface {
	sync.AttachmentTransport
	// ExportServerData returns the account's server-side metadata as JSON (05 §15.2 EX-1).
	ExportServerData(ctx context.Context) ([]byte, error)
}

// Export is an export of the account by this device.
type Export struct {
	Eng            *sync.Engine
	Conn           ExportConn
	Account        *logs.AccountLog
	Server, Handle string
	Now            time.Time
	// Vaults are the vaults to export, which the device can open now.
	Vaults []Vault
}

// MayExport returns ErrExportForbidden for a vault whose org forbids exports (13 PO-6).
func MayExport(eng *sync.Engine, vault logs.ID) error {
	p, err := eng.HeldPolicy(vault)
	if p != nil && !p.Export {
		return ErrExportForbidden
	}
	return err
}

// Exportable splits off the vaults that no export may contain (13 PO-6), each with the reason.
func Exportable(eng *sync.Engine, vaults []Vault) (ok []Vault, left map[logs.ID]error) {
	left = map[logs.ID]error{}
	for _, v := range vaults {
		if err := MayExport(eng, v.ID); err != nil {
			left[v.ID] = err
			continue
		}
		ok = append(ok, v)
	}
	return ok, left
}

// WriteEncrypted writes the backup encrypted under a fresh export code, which it returns formatted (EX-3).
func (x *Export) WriteEncrypted(ctx context.Context, w io.Writer) (string, error) {
	code := crypto.GenerateCode()
	text, _ := crypto.FormatCode(code)                                 // a generated code always formats
	ew, err := importer.NewExportWriter(w, code, uint64(x.Now.Unix())) //nolint:gosec // G115: the clock is after 1970
	if err != nil {
		return "", err
	}
	if err := x.WriteJSON(ctx, ew); err != nil {
		return "", err
	}
	return text, ew.Close()
}

// WriteJSON streams the vaults with history and attachments and the server's metadata export as JSON, in clear (EX-1, EX-2).
func (x *Export) WriteJSON(ctx context.Context, w io.Writer) error {
	server, err := x.Conn.ExportServerData(ctx)
	if err != nil {
		return err
	}
	sw := importer.NewSymWriter(w, importer.SymHeader{Created: x.Now.UTC().Format(time.RFC3339), Server: x.Server,
		Account: importer.SymAccount{ID: x.Account.Account().String(), Handle: x.Handle,
			Fingerprint: crypto.Fingerprint(x.Account.GenesisKid())}})
	for _, v := range x.Vaults {
		sw.Vault(v.ID.String(), string(x.Eng.VaultLog(v.ID).Kind()), x.name(v))
		for _, t := range x.Eng.VaultState(v.ID).Triples() {
			if err := x.item(ctx, sw, v.ID, logs.ID(t.Item)); err != nil {
				return err
			}
		}
	}
	return sw.Close(json.RawMessage(server))
}

func (x *Export) name(v Vault) string {
	if pv, _ := x.Account.PersonalVault(); v.ID == pv {
		return personalName
	}
	return v.Name
}

// item writes an item with its history (the window of HI-3) and the content of its attachments, each at its newest occurrence
// (EX-2), and nothing for a purged one. A history that ends early says why; any other failure stops the export.
func (x *Export) item(ctx context.Context, sw *importer.SymWriter, v, id logs.ID) error {
	cur, hist, err := x.Eng.History(ctx, v, id, exportDepth)
	if cur == nil {
		return err // without the newest revision there is nothing to write
	}
	if cur.IsTombstone() {
		return nil
	}
	all := append([]*items.Revision{cur}, hist...)
	end := ""
	switch {
	case errors.Is(err, sync.ErrMissing):
		end = importer.HistoryWithheld
	case errors.Is(err, sync.ErrNoKey):
		end = importer.HistoryNoKey
	case err != nil:
		return err
	default:
		if _, more := all[len(hist)].Predecessor(); more {
			end = importer.HistoryWindow
		}
	}
	seen := map[items.ID]bool{}
	revs := make([]importer.SymRevision, 0, len(all))
	for _, r := range all {
		revs = append(revs, x.revision(ctx, v, r, seen))
	}
	sw.Item(&importer.SymItem{ID: id.String(), SymRevision: revs[0], History: revs[1:], HistoryEnd: end})
	return nil
}

// revision converts one revision; the content of an attachment not seen in a newer revision is downloaded through this revision
// while the document is written (AT-10, HI-9).
func (x *Export) revision(ctx context.Context, v logs.ID, r *items.Revision, seen map[items.ID]bool) importer.SymRevision {
	p, _ := r.Plain() // nil outside the schema (IT-13): exported as unsupported
	sr := importer.SymRevisionOf(r.Header.Rev, p)
	for i := range sr.Attachments {
		ref := &p.Attachments[i]
		if seen[ref.ID] {
			continue
		}
		seen[ref.ID] = true
		sr.Attachments[i].Content = func(w io.Writer) error { return sync.DownloadAttachment(ctx, x.Conn, v, r, ref, w) }
	}
	return sr
}

// Plain returns the live, supported items as a file for another password manager, in clear: format is "cxf" or "csv" (11
// IE-20). count is how many there are, the notes say what the format cannot hold.
func (x *Export) Plain(format string) (doc []byte, count int, notes []importer.Note, err error) {
	var vaults []importer.ExportVault
	for _, v := range x.Vaults {
		ev := importer.ExportVault{ID: v.ID[:], Name: x.name(v)}
		for _, t := range x.Eng.VaultState(v.ID).Triples() {
			rev, err := x.Eng.Open(v.ID, logs.ID(t.Item))
			if err != nil {
				return nil, 0, nil, err
			}
			if p, _ := rev.Plain(); portable(p) {
				ev.Items = append(ev.Items, importer.ExportItem{ID: t.Item[:], Plain: p})
			}
		}
		count += len(ev.Items)
		vaults = append(vaults, ev)
	}
	switch format {
	case "cxf":
		id := x.Account.Account()
		doc, notes = importer.ExportCXF(importer.ExportAccount{ID: id[:], Handle: x.Handle}, vaults, uint64(x.Now.Unix())) //nolint:gosec // G115: the clock is after 1970
	case "csv":
		doc, notes = importer.ExportCSV(vaults)
	default:
		return nil, 0, nil, fmt.Errorf("devicelayer: unknown export format %q", format)
	}
	return doc, count, notes, nil
}

// portable reports whether p is live content that this client understands; nil is an item outside the schema (IT-13).
func portable(p *items.Plain) bool {
	return p != nil && p.Supported() && !p.IsTombstone() && !p.InTrash() && !IsRecord(p)
}
