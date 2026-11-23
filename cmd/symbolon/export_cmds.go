package main

import (
	"context"
	"fmt"

	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/logs"
)

// `symbolon export --format cxf|csv` (spec/11 IE-20…IE-22): plaintext exports for other password managers. The
// encrypted `account export` (05 EX-2, EX-3) stays the backup format.

const exportUsage = "export --format cxf|csv --out FILE [--vault V]"

func cmdExport(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "export", exportUsage[len("export "):])
	format := fs.String("format", "", "cxf (FIDO Credential Exchange Format 1.0) or csv")
	out := fs.String("out", "", "file to write (created with mode 0600, never overwritten)")
	vault := fs.String("vault", "", "export only this vault (default: every vault the device can open)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("%s", exportUsage)
	}
	if *out == "" {
		return usageErr("export needs --out")
	}
	switch *format {
	case "cxf", "csv":
	default:
		return usageErr("export --format cxf or csv")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vaults, err := x.exportVaults(*vault)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "WARNING: the %s export contains every password, key, TOTP secret and note in clear. "+
		"Anyone who reads the file has them. For a backup use the encrypted 'symbolon account export'.\n", *format)
	typed, err := e.line(`Type "plaintext" to write it anyway: `)
	if err != nil {
		return err
	}
	if typed != "plaintext" {
		return cliError("not confirmed; nothing was written")
	}
	var doc []byte
	var notes []importer.Note
	if *format == "cxf" {
		l := x.d.Log()
		id := l.Account()
		doc, notes = importer.ExportCXF(importer.ExportAccount{ID: id[:], Handle: x.f.Handle}, vaults, x.e.clock())
	} else {
		doc, notes = importer.ExportCSV(vaults)
	}
	if err := writeNew(*out, doc); err != nil {
		return err
	}
	n := 0
	for _, v := range vaults {
		n += len(v.Items)
	}
	fmt.Fprintf(e.stdout, "Wrote %d items to %s.\n", n, *out)
	for _, note := range notes {
		fmt.Fprintf(e.stdout, "  %q: %s\n", note.Title, note.Code)
	}
	return nil
}

// exportVaults collects the live, supported items of every vault the device can open (or of one vault).
func (x *device) exportVaults(name string) ([]importer.ExportVault, error) {
	var ids []logs.ID
	if name != "" {
		v, err := x.resolveVault(name)
		if err != nil {
			return nil, err
		}
		ids = []logs.ID{v}
	} else {
		dir, err := x.directory()
		if err != nil {
			return nil, err
		}
		ids = append([]logs.ID{x.personal()}, dirIDs(dir)...)
		for _, v := range x.shared {
			if !containsID(ids, v) {
				ids = append(ids, v)
			}
		}
	}
	var out []importer.ExportVault
	for _, v := range ids {
		if why := x.exportBlocked(v); why != "" {
			fmtNotice(x.e, fmt.Sprintf("vault %s is left out of the export: %s (13 PO-6)", x.vaultName(v), why))
			continue
		}
		es, err := x.entries(v)
		if err != nil {
			return nil, err
		}
		ev := importer.ExportVault{ID: v[:], Name: x.vaultName(v)}
		for _, en := range es {
			if !listed(en.plain) {
				continue
			}
			if !en.plain.Supported() {
				continue
			}
			ev.Items = append(ev.Items, importer.ExportItem{ID: en.id[:], Plain: en.plain})
		}
		out = append(out, ev)
	}
	return out, nil
}
