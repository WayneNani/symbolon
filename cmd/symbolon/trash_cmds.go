package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// The trash (spec/04 §5, docs/cli.md): `item rm` moves an item to the trash, a revision with the trash time inside
// the ciphertext (TR-1); `trash restore` writes a revision without it (TR-2); `trash purge` writes a tombstone and asks
// the server to drop the older revisions and the attachments (TR-4, TR-5), for one item or for every item that has
// been in the trash for 30 days (TR-3).

const trashUsage = "trash list|restore|purge"

func cmdTrash(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(trashUsage)
	}
	switch args[0] {
	case "list":
		return trashList(ctx, e, args[1:])
	case "restore":
		return trashRestore(ctx, e, args[1:])
	case "purge":
		return trashPurge(ctx, e, args[1:])
	}
	return usageErr(trashUsage)
}

// trashed lists the items of a vault in the trash.
func (x *device) trashed(vault logs.ID) ([]entry, error) {
	es, err := x.entries(vault)
	if err != nil {
		return nil, err
	}
	var out []entry
	for _, en := range es {
		if inTrash(en.plain) {
			out = append(out, en)
		}
	}
	return out, nil
}

// inTrash reports whether p is a plaintext in the trash (a directory record is never moved there by the CLI).
func inTrash(p *items.Plain) bool {
	if p == nil {
		return false
	}
	return p.InTrash()
}

// findTrashed finds an item of the trash by exact title or by an id prefix of at least 4 hex digits.
func (x *device) findTrashed(vault logs.ID, name string) (entry, error) {
	es, err := x.trashed(vault)
	if err != nil {
		return entry{}, err
	}
	var hits []entry
	for _, en := range es {
		if en.plain.Title == name {
			hits = append(hits, en)
		}
	}
	if len(hits) == 0 && len(name) >= 4 {
		for _, en := range es {
			if strings.HasPrefix(en.id.String(), strings.ToLower(name)) {
				hits = append(hits, en)
			}
		}
	}
	switch len(hits) {
	case 0:
		return entry{}, cliError("no item " + name + " in the trash")
	case 1:
		return hits[0], nil
	}
	return entry{}, usageErr("%q matches %d items in the trash; use the id", name, len(hits))
}

// trashItem moves an item to the trash (TR-1): the same plaintext with the trash time, attachments carried over.
func (x *device) trashItem(ctx context.Context, vault, item logs.ID, p *items.Plain) error {
	if err := devicelayer.EndAgent(ctx, x.conn, p); err != nil {
		return err
	}
	now := x.e.clock()
	err := x.writeItemWith(ctx, vault, item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		cp, err := currentPlain(cur)
		if err != nil {
			return nil, err
		}
		q := *cp
		q.Trashed = max(now, 1)
		return carryAttachments(k, cur, &q)
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Moved %q to the trash (%s); 'symbolon trash restore' brings it back, it is purged after %d days.\n",
		p.Title, shortID(item), items.TrashRetention/86400)
	return nil
}

// purgeItem deletes an item for good (TR-4): a tombstone through a head, then the server drops the older
// revisions and the attachments (TR-5).
// Another device's change since the item was shown (it may have been restored) keeps it: a purge cannot be undone.
func (x *device) purgeItem(ctx context.Context, vault, item logs.ID, p *items.Plain, ok bool) error {
	seen, _ := x.eng.VaultState(vault).Lookup(items.ID(item)) // the caller read the item
	if !ok {
		if !yes(x.e, fmt.Sprintf("Delete %q for good? This cannot be undone. [y/N] ", p.Title)) {
			return cliError("not deleted")
		}
	}
	vaults, err := x.readVaults()
	if err != nil {
		return err
	}
	if err := x.layer().EndPurged(ctx, x.conn, vaults, p); err != nil {
		return err
	}
	var rev uint64
	err = x.writeItemWith(ctx, vault, item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		if _, err := seenOnly(cur, seen); err != nil {
			return nil, err
		}
		rev = k.Rev()
		return &items.Plain{Type: items.TypeTombstone}, nil
	})
	if errors.Is(err, devicelayer.ErrSavedUnread) { // no later command finds the item in the trash to do it
		_ = x.conn.PurgeItem(ctx, vault, item, rev)
		return err
	}
	if err != nil {
		return err
	}
	if err := x.conn.PurgeItem(ctx, vault, item, rev); err != nil {
		return fmt.Errorf("the item is deleted, but the server did not drop its older revisions: %w", err)
	}
	fmt.Fprintf(x.e.stdout, "Deleted %q for good (%s).\n", p.Title, shortID(item))
	return nil
}

func trashList(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "trash list", "[--vault V]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vault, err := x.resolveVault(*vaultName)
	if err != nil {
		return err
	}
	es, err := x.trashed(vault)
	if err != nil {
		return err
	}
	if len(es) == 0 {
		fmt.Fprintln(e.stdout, "The trash is empty.")
		return nil
	}
	now := e.clock()
	for _, en := range es {
		fmt.Fprintf(e.stdout, "%s  %-10s  %-32s  trashed %s, %s\n", shortID(en.id), en.plain.Type, oneLine(en.plain.Title),
			time.Unix(int64(en.plain.Trashed), 0).UTC().Format(time.DateOnly), purgeIn(en.plain, now)) //nolint:gosec // G115: a Unix time from a validated plaintext
	}
	return nil
}

// purgeIn describes when an item in the trash is due for purging (TR-3).
func purgeIn(p *items.Plain, now uint64) string {
	if p.TrashExpired(now) {
		return "due for purging"
	}
	since := uint64(0)
	if now > p.Trashed {
		since = now - p.Trashed
	}
	return fmt.Sprintf("purged in %d days", (items.TrashRetention-since+86399)/86400)
}

func trashRestore(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "trash restore", "<item> [--vault V]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("trash restore <item>")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vault, err := x.resolveVault(*vaultName)
	if err != nil {
		return err
	}
	en, err := x.findTrashed(vault, pos[0])
	if err != nil {
		return err
	}
	err = x.writeItemWith(ctx, vault, en.id, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		cp, err := currentPlain(cur)
		if err != nil {
			return nil, err
		}
		q := *cp
		q.Trashed = 0
		return carryAttachments(k, cur, &q)
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Restored %q (%s).\n", en.plain.Title, shortID(en.id))
	return nil
}

func trashPurge(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "trash purge", "[<item>] [--vault V] [--yes]")
	vaultName := fs.String("vault", "", "vault name (default: the personal vault)")
	ok := fs.Bool("yes", false, "do not ask")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageErr("trash purge [<item>]")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vault, err := x.resolveVault(*vaultName)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		en, err := x.findTrashed(vault, pos[0])
		if err != nil {
			return err
		}
		return x.purgeItem(ctx, vault, en.id, en.plain, *ok)
	}
	es, err := x.trashed(vault)
	if err != nil {
		return err
	}
	n := 0
	for _, en := range es {
		if !en.plain.TrashExpired(e.clock()) {
			continue
		}
		if err := x.purgeItem(ctx, vault, en.id, en.plain, true); err != nil {
			return err
		}
		n++
	}
	fmt.Fprintf(e.stdout, "Purged %d item(s) that were in the trash for %d days or more.\n", n, items.TrashRetention/86400)
	return nil
}
