package main

import (
	"context"
	"fmt"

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
	doc, n, notes, err := x.export(vaults).Plain(*format)
	if err != nil {
		return err
	}
	if err := writeNew(*out, doc); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Wrote %d items to %s.\n", n, *out)
	for _, note := range notes {
		fmt.Fprintf(e.stdout, "  %q: %s\n", note.Title, note.Code)
	}
	return x.complete()
}

// exportVaults names the vaults to export: every one the device can open, or only this one.
func (x *device) exportVaults(name string) ([]logs.ID, error) {
	if name == "" {
		return x.everyVault("export")
	}
	v, err := x.resolveVault(name)
	if err != nil {
		return nil, err
	}
	if err, ok := x.waiting[v]; ok {
		return nil, err // not synced in this run: it waits for a release (03 AN-4) or stops (04 HD-11)
	}
	return []logs.ID{v}, nil
}
