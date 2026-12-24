package main

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Attachments (spec/04 §4, docs/cli.md): attach uploads a file as a new attachment of an item, detach writes a
// revision without it, attachments lists them, download verifies every chunk and writes the file only when all of
// them arrived (AT-10).

// maxAttachment is the CLI's own size limit for one attachment (AT-8: the server has a quota besides).
const maxAttachment = 256 << 20

// listed reports whether an item is shown in lists and found by name: a supported or unsupported plaintext that is
// no tombstone, no directory record and not in the trash.
func listed(p *items.Plain) bool {
	if p == nil {
		return false
	}
	if p.IsTombstone() {
		return false
	}
	if devicelayer.IsRecord(p) {
		return false
	}
	return !p.InTrash()
}

// carryAttachments returns p with its attachments carried over from the accepted revision cur to the revision of k
// (AT-4): each attachment is looked up by id in cur's plaintext, so that a retry after a lost race re-wraps the keys
// of the winner's revision. An attachment that cur no longer carries fails the write.
func carryAttachments(k *items.RevisionKey, cur *items.Revision, p *items.Plain) (*items.Plain, error) {
	if len(p.Attachments) == 0 {
		return p, nil
	}
	refs, err := carryRefs(k, cur, p.Attachments)
	if err != nil {
		return nil, err
	}
	q := *p
	q.Attachments = refs
	return &q, nil
}

// carryRefs re-wraps the attachments with the ids of want from cur under k.
func carryRefs(k *items.RevisionKey, cur *items.Revision, want []items.AttachmentRef) ([]items.AttachmentRef, error) {
	if cur == nil {
		return nil, cliError("the item changed while writing; try again")
	}
	cp, err := cur.Plain()
	if err != nil {
		return nil, err
	}
	have := make([]items.AttachmentRef, 0, len(want))
	for _, w := range want {
		ref, ok := findRef(cp.Attachments, w.ID)
		if !ok {
			return nil, cliError("an attachment was removed while writing; try again")
		}
		have = append(have, ref)
	}
	return k.CarryAttachments(cur, have)
}

// findRef returns the attachment with id.
func findRef(refs []items.AttachmentRef, id items.ID) (items.AttachmentRef, bool) {
	for _, r := range refs {
		if r.ID == id {
			return r, true
		}
	}
	return items.AttachmentRef{}, false
}

// pickAttachment finds an attachment of p by exact name or by an id prefix of at least 4 hex digits.
func pickAttachment(p *items.Plain, name string) (items.AttachmentRef, error) {
	var hits []items.AttachmentRef
	for _, a := range p.Attachments {
		if a.Name == name {
			hits = append(hits, a)
		}
	}
	if len(hits) == 0 && len(name) >= 4 {
		for _, a := range p.Attachments {
			if strings.HasPrefix(logs.ID(a.ID).String(), strings.ToLower(name)) {
				hits = append(hits, a)
			}
		}
	}
	switch len(hits) {
	case 0:
		return items.AttachmentRef{}, cliError("the item has no attachment " + name)
	case 1:
		return hits[0], nil
	}
	return items.AttachmentRef{}, usageErr("%q matches %d attachments; use the id", name, len(hits))
}

// currentPlain returns the plaintext of the accepted revision cur (nil only for a new item, which attach and detach
// never write).
func currentPlain(cur *items.Revision) (*items.Plain, error) {
	if cur == nil {
		return nil, cliError("the item changed while writing; try again")
	}
	return cur.Plain()
}

func itemAttach(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item attach", "<item> <file> [--vault V] [--name NAME] [--media-type TYPE]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	name := fs.String("name", "", "name of the attachment (default: the file name)")
	mediaType := fs.String("media-type", "", "media type (default: from the file extension)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageErr("item attach <item> <file>")
	}
	f, err := os.Open(pos[1]) //nolint:gosec // G703: the file the user names to attach
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return usageErr("%s is not a regular file", pos[1])
	}
	if st.Size() > maxAttachment {
		return usageErr("%s is larger than %d MiB", pos[1], maxAttachment>>20)
	}
	n := norm.NFC.String(*name)
	if n == "" {
		n = norm.NFC.String(filepath.Base(pos[1]))
	}
	mt := *mediaType
	if mt == "" {
		mt = mime.TypeByExtension(filepath.Ext(pos[1]))
	}
	if mt == "" {
		mt = "application/octet-stream"
	}
	x, v, id, p, err := openItem(ctx, e, *vault, pos[:1])
	if err != nil {
		return err
	}
	if !attachable(p) {
		return cliError("items of type " + p.Type + " cannot carry attachments")
	}
	if len(p.Attachments) >= items.MaxAttachments {
		return cliError(fmt.Sprintf("an item carries at most %d attachments", items.MaxAttachments))
	}
	err = x.writeItemWith(ctx, v, id, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		cp, err := currentPlain(cur)
		if err != nil {
			return nil, err
		}
		carried, err := k.CarryAttachments(cur, cp.Attachments)
		if err != nil {
			return nil, err
		}
		if _, err := f.Seek(0, 0); err != nil {
			return nil, err
		}
		ref, err := sync.UploadAttachment(ctx, x.conn, v, k, n, norm.NFC.String(mt), uint64(st.Size()), f) //nolint:gosec // G115: a file size is not negative
		if err != nil {
			return nil, err
		}
		q := *cp
		carried = append(carried, *ref)
		q.Attachments = carried
		return &q, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Attached %s (%d bytes) to %q.\n", n, st.Size(), p.Title)
	return nil
}

func itemDetach(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item detach", "<item> <attachment> [--vault V]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageErr("item detach <item> <attachment>")
	}
	x, v, id, p, err := openItem(ctx, e, *vault, pos[:1])
	if err != nil {
		return err
	}
	ref, err := pickAttachment(p, pos[1])
	if err != nil {
		return err
	}
	if lastOfFile(p) {
		return cliError("a file item needs an attachment; remove the item instead")
	}
	err = x.writeItemWith(ctx, v, id, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		cp, err := currentPlain(cur)
		if err != nil {
			return nil, err
		}
		var keep []items.AttachmentRef
		for _, a := range cp.Attachments {
			if a.ID != ref.ID {
				keep = append(keep, a)
			}
		}
		carried, err := k.CarryAttachments(cur, keep)
		if err != nil {
			return nil, err
		}
		q := *cp
		q.Attachments = carried
		return &q, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Detached %s from %q (earlier revisions keep it until the item is purged).\n", oneLine(ref.Name), p.Title)
	return nil
}

func itemAttachments(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item attachments", "<item> [--vault V]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	_, _, _, p, err := openItem(ctx, e, *vault, pos)
	if err != nil {
		return err
	}
	if len(p.Attachments) == 0 {
		fmt.Fprintln(e.stdout, "No attachments.")
		return nil
	}
	for _, a := range p.Attachments {
		fmt.Fprintf(e.stdout, "%s  %-32s  %-24s  %d bytes\n", shortID(logs.ID(a.ID)), oneLine(a.Name), oneLine(a.MediaType), a.Length)
	}
	return nil
}

// attachable reports whether items of p's type may carry attachments (04 §1.1: every known type but totp and the
// tombstone; unsupported types are never interpreted).
func attachable(p *items.Plain) bool {
	if !p.Supported() {
		return false
	}
	return p.Type != items.TypeTOTP
}

// lastOfFile reports whether p is a file item with a single attachment (which it requires).
func lastOfFile(p *items.Plain) bool {
	if p.Type != items.TypeFile {
		return false
	}
	return len(p.Attachments) == 1
}

// mayWrite refuses an existing path unless force is set.
func mayWrite(path string, force bool) error {
	if force {
		return nil
	}
	if _, err := os.Lstat(path); err == nil {
		return cliError(path + " exists; add --force to replace it")
	}
	return nil
}

// downloadName returns the file name an attachment is saved under without --out: the base name of its (untrusted)
// name, refused when it is empty, starts with a dot or names a directory.
func downloadName(name string) (string, error) {
	base := filepath.Base(name)
	if base != name {
		return "", usageErr("the attachment name %q is not a plain file name; use --out", name)
	}
	if strings.HasPrefix(base, ".") {
		return "", usageErr("the attachment name %q starts with a dot; use --out", name)
	}
	return base, nil
}

func itemDownload(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "item download", "<item> <attachment> [--vault V] [--rev N] [--out FILE] [--force]")
	vault := fs.String("vault", "", "vault name (default: the personal vault)")
	rev := fs.Int("rev", -1, "download the attachment of this earlier revision (see item history)")
	out := fs.String("out", "", "file to write (default: the attachment's name in the current directory)")
	force := fs.Bool("force", false, "replace an existing file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageErr("item download <item> <attachment>")
	}
	x, r, err := downloadRevision(ctx, e, *vault, pos[0], *rev)
	if err != nil {
		return err
	}
	p, err := r.Plain()
	if err != nil {
		return err
	}
	ref, err := pickAttachment(p, pos[1])
	if err != nil {
		return err
	}
	path := *out
	if path == "" {
		if path, err = downloadName(ref.Name); err != nil {
			return err
		}
	}
	if err := mayWrite(path, *force); err != nil {
		return err
	}
	if err := x.download(ctx, logs.ID(r.Header.Vault), r, &ref, path); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Saved %s (%d bytes, every chunk verified).\n", oneLine(path), ref.Length)
	return nil
}

// downloadRevision returns the revision whose attachments item download reads: the accepted revision of a live
// item, or with --rev (rev >= 0) the verified earlier revision rev of a live item or one in the trash (HI-2). The
// attachment is then opened with that revision's IK (AT-10), so a member needs the TK of its epoch (HI-5).
func downloadRevision(ctx context.Context, e *env, vault, name string, rev int) (*device, *items.Revision, error) {
	if rev >= 0 {
		x, _, r, err := olderRevision(ctx, e, vault, name, rev)
		return x, r, err
	}
	x, v, id, _, err := openItem(ctx, e, vault, []string{name})
	if err != nil {
		return nil, nil, err
	}
	r, err := x.eng.Open(v, id)
	return x, r, err
}

// download writes the verified attachment to a temporary file next to path and renames it only when every chunk
// arrived and verified (AT-10); otherwise the temporary file is removed.
func (x *device) download(ctx context.Context, v logs.ID, rev *items.Revision, ref *items.AttachmentRef, path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".symbolon-download-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	derr := sync.DownloadAttachment(ctx, x.conn, v, rev, ref, tmp)
	cerr := tmp.Close()
	if err := errors.Join(derr, cerr); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
