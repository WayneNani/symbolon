package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// History and diff (spec/04 §6, docs/cli.md): the previous revisions of an item, verified through the revision
// chain (HI-2), and a client-side comparison of two of them with secrets masked unless --reveal (HI-6, HI-7).

// maxHistoryDepth bounds --depth (HI-3).
const maxHistoryDepth = 100

// findAny finds a live item or an item in the trash.
func (x *device) findAny(vault logs.ID, name string) (logs.ID, error) {
	id, _, err := x.findItem(vault, name)
	if err == nil {
		return id, nil
	}
	en, terr := x.findTrashed(vault, name)
	if terr != nil {
		return logs.ID{}, err
	}
	return en.id, nil
}

// itemRevisions opens the device and returns the accepted revision of an item and up to depth previous revisions;
// withheld is true when the server did not serve all of them (HI-4).
func itemRevisions(ctx context.Context, e *env, vaultName, name string, depth int) (*device, []*items.Revision, bool, error) {
	x, err := openDevice(ctx, e)
	if err != nil {
		return nil, nil, false, err
	}
	vault, err := x.resolveVault(vaultName)
	if err != nil {
		return nil, nil, false, err
	}
	id, err := x.findAny(vault, name)
	if err != nil {
		return nil, nil, false, err
	}
	cur, hist, err := x.eng.History(ctx, vault, id, depth)
	if err != nil {
		if !errors.Is(err, sync.ErrMissing) {
			return nil, nil, false, err
		}
	}
	return x, append([]*items.Revision{cur}, hist...), err != nil, nil
}

func itemHistory(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item history", "<item> [--vault V] [--depth N]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	depth := fs.Int("depth", items.HistoryDepth, "previous revisions to show (1 to 100)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name exactly one item (title or id)")
	}
	if *depth < 1 {
		return usageErr("--depth takes a number between 1 and %d", maxHistoryDepth)
	}
	if *depth > maxHistoryDepth {
		return usageErr("--depth takes a number between 1 and %d", maxHistoryDepth)
	}
	x, revs, withheld, err := itemRevisions(ctx, e, *vault, pos[0], *depth)
	if err != nil {
		return err
	}
	for i, r := range revs {
		line := fmt.Sprintf("rev %-4d by %-16s vault log %-4d", r.Header.Rev,
			x.accountName(logs.ID(r.Header.Author.Account)), r.Header.VaultLog.Seq)
		if i+1 < len(revs) {
			line += "  " + changeSummary(revs[i+1], r)
		}
		if i == 0 {
			line += "  (current)"
		}
		fmt.Fprintln(e.stdout, strings.TrimRight(line, " "))
	}
	if withheld {
		return cliError("the server withholds older revisions of this item (spec 04 HI-4)")
	}
	return nil
}

// changeSummary names what changed from older to newer, without values.
func changeSummary(older, newer *items.Revision) string {
	a, aerr := older.Plain()
	b, berr := newer.Plain()
	if err := errors.Join(aerr, berr); err != nil {
		return "(unsupported item)"
	}
	cs := items.Diff(a, b)
	if t := trashChange(a, b); t != "" {
		return t
	}
	if len(cs) == 0 {
		return "no changes"
	}
	paths := make([]string, 0, len(cs))
	for _, c := range cs {
		if !contains(paths, c.Path) {
			paths = append(paths, c.Path)
		}
	}
	return "changed " + oneLine(strings.Join(paths, ", "))
}

// trashChange describes a move into or out of the trash from a to b, or "".
func trashChange(a, b *items.Plain) string {
	if a.InTrash() == b.InTrash() {
		return ""
	}
	if b.InTrash() {
		return "moved to the trash"
	}
	return "restored from the trash"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func itemDiff(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item diff", "<item> [--vault V] [--from REV] [--to REV] [--reveal [--"+allowPrivateKeyFlag+"]]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	from := fs.Int("from", -1, "older revision (default: the one before --to)")
	to := fs.Int("to", -1, "newer revision (default: the current one)")
	reveal := fs.Bool("reveal", false, "show the values of secret fields (an SSH private key only after a confirmation)")
	allowKey := fs.Bool(allowPrivateKeyFlag, false, allowPrivateKeyUsage)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name exactly one item (title or id)")
	}
	_, revs, _, err := itemRevisions(ctx, e, *vault, pos[0], maxHistoryDepth)
	if err != nil {
		return err
	}
	cur := int(revs[0].Header.Rev) //nolint:gosec // G115: revision numbers of a verified chain are small
	if *to < 0 {
		*to = cur
	}
	if *from < 0 {
		*from = *to - 1
	}
	a, err := revisionPlain(revs, *from)
	if err != nil {
		return err
	}
	b, err := revisionPlain(revs, *to)
	if err != nil {
		return err
	}
	cs := items.Diff(a, b)
	if *reveal {
		if err := revealKey(e, *allowKey, &items.Plain{Title: b.Title, Fields: slices.Concat(a.Fields, b.Fields)},
			changedValues(cs)...); err != nil {
			return err
		}
	}
	printDiff(e.stdout, *from, *to, cs, *reveal)
	return nil
}

// changedValues returns the old and new values of the changes.
func changedValues(cs []items.Change) []string {
	out := make([]string, 0, 2*len(cs))
	for _, c := range cs {
		out = append(out, c.Old, c.New)
	}
	return out
}

// revisionPlain returns the plaintext of revision rev among the verified revisions.
func revisionPlain(revs []*items.Revision, rev int) (*items.Plain, error) {
	for _, r := range revs {
		if int(r.Header.Rev) == rev { //nolint:gosec // G115: see itemDiff
			return r.Plain()
		}
	}
	return nil, cliError(fmt.Sprintf("revision %d is not available (verified: %d to %d)", rev,
		revs[len(revs)-1].Header.Rev, revs[0].Header.Rev))
}

// printDiff prints the changes from revision from to revision to; secret values are masked unless reveal (HI-7).
func printDiff(w io.Writer, from, to int, cs []items.Change, reveal bool) {
	fmt.Fprintf(w, "Changes from revision %d to %d:\n", from, to)
	if len(cs) == 0 {
		fmt.Fprintln(w, "  no differences")
		return
	}
	marks := map[string]string{items.Added: "+", items.Removed: "-", items.Changed: "~"}
	for _, c := range cs {
		old, cur := text.Display(shown(c.Old, c.Secret, reveal)), text.Display(shown(c.New, c.Secret, reveal))
		path := oneLine(c.Path)
		switch c.Kind {
		case items.Added:
			fmt.Fprintf(w, "  %s %s: %s\n", marks[c.Kind], path, cur)
		case items.Removed:
			fmt.Fprintf(w, "  %s %s: %s\n", marks[c.Kind], path, old)
		default:
			fmt.Fprintf(w, "  %s %s: %s -> %s\n", marks[c.Kind], path, old, cur)
		}
	}
	if !reveal {
		fmt.Fprintln(w, "(secret values hidden; add --reveal to show them)")
	}
}

// shown returns a value for display: secret values are masked unless reveal, a value that is never displayed (TOTP,
// passkey, SSH agent rules, agent record) is "(secret)".
func shown(v string, secret, reveal bool) string {
	if !secret {
		return v
	}
	if v == "" {
		return "(secret)"
	}
	if reveal {
		return v
	}
	return masked
}

// olderRevision opens the device and returns the verified revision rev of an item (live or in the trash) and the
// accepted one: rev must lie in the window of maxHistoryDepth previous revisions, and the chain from the accepted
// revision down to it is verified (HI-2). A server that withholds a revision on the way is reported (HI-4).
func olderRevision(ctx context.Context, e *env, vaultName, name string, rev int) (*device, *items.Revision,
	*items.Revision, error) {
	x, err := openDevice(ctx, e)
	if err != nil {
		return nil, nil, nil, err
	}
	vault, err := x.resolveVault(vaultName)
	if err != nil {
		return nil, nil, nil, err
	}
	id, err := x.findAny(vault, name)
	if err != nil {
		return nil, nil, nil, err
	}
	t, _ := x.eng.VaultState(vault).Lookup(items.ID(id)) // findAny found the accepted triple
	depth := int(t.Rev) - rev                            //nolint:gosec // G115: revision numbers of a verified chain are small
	if depth < 1 {
		return nil, nil, nil, usageErr("--rev takes an earlier revision than the current one (%d)", t.Rev)
	}
	if depth > maxHistoryDepth {
		return nil, nil, nil, usageErr("--rev takes one of the last %d revisions (%d to %d)", maxHistoryDepth,
			int(t.Rev)-maxHistoryDepth, t.Rev-1) //nolint:gosec // G115: see above
	}
	cur, hist, err := x.eng.History(ctx, vault, id, depth)
	if errors.Is(err, sync.ErrMissing) {
		return nil, nil, nil, fmt.Errorf("the server withholds revision %d or a later one of this item (spec 04 HI-4): %w",
			rev, err)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return x, cur, hist[len(hist)-1], nil // depth <= cur's rev: exactly depth revisions, the last is rev (HI-1)
}

// itemRestore writes an earlier revision's content as a new revision (HI-8): the next revision number, signed by
// this device's identity, chained to the accepted revision through prev (HI-1); the history stays as it is. The
// restored content is live (a restore out of the trash as well), its attachments are carried over from the
// earlier revision (AT-4: chunks stay until the item is purged, AT-11), and pw_changed follows IT-14 against the
// accepted revision.
func itemRestore(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item restore", "<item> --rev N [--vault V]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	rev := fs.Int("rev", -1, "the earlier revision to restore (see item history)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("name exactly one item (title or id)")
	}
	if *rev < 0 {
		return usageErr("item restore needs --rev N (see item history)")
	}
	x, acc, old, err := olderRevision(ctx, e, *vault, pos[0], *rev)
	if err != nil {
		return err
	}
	p, err := old.Plain()
	if err != nil {
		return err
	}
	if !p.Supported() {
		return cliError(fmt.Sprintf("revision %d is of a type this client does not support (%s)", *rev, p.Type))
	}
	now := e.clock()
	v, id := logs.ID(acc.Header.Vault), logs.ID(acc.Header.Item)
	err = x.writeChecked(ctx, v, id, acc.Triple(), func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		cp, err := seenOnly(cur, acc.Triple()) // the restore replaces the whole content
		if err != nil {
			return nil, err
		}
		carried, err := k.CarryAttachments(old, p.Attachments)
		if err != nil {
			return nil, err
		}
		q := *p
		q.Attachments, q.PwChanged = carried, cp.PwChanged
		q.StampPassword(cp, now)
		q.TakenFrom(old, items.ID(x.d.Log().Account()))
		return &q, devicelayer.Restore(&q)
	})
	if err != nil {
		return err
	}
	t, _ := x.eng.VaultState(v).Lookup(items.ID(id)) // just written
	fmt.Fprintf(e.stdout, "Restored revision %d of %q as revision %d.\n", *rev, p.Title, t.Rev)
	return nil
}
