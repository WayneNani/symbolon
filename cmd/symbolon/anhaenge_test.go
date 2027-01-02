package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Attachments, trash and history (spec/04 §4–§6, AP 2.6) in the CLI. The memserver attachment calls count as
// transport calls, so the fault sweeps break them too.

func (c memConn) PutChunk(ctx context.Context, v, item, att logs.ID, i uint64, chunk []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutChunk(ctx, v, item, att, i, chunk)
}

func (c memConn) CommitAttachment(ctx context.Context, v, att logs.ID, n uint64) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CommitAttachment(ctx, v, att, n)
}

func (c memConn) GetChunk(ctx context.Context, v, att logs.ID, i uint64) ([]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetChunk(ctx, v, att, i)
}

func (c memConn) PurgeItem(ctx context.Context, v, item logs.ID, rev uint64) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PurgeItem(ctx, v, item, rev)
}

// tempFile writes n random bytes (or data) to a new file and returns its path.
func tempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	noErr(t, os.WriteFile(p, data, 0o600))
	return p
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// purgeAtServer drops the older revisions and attachments of an item at the server behind the CLI's back (a
// server that withholds history, 04 §7 T1/T8).
func purgeAtServer(t *testing.T, w *world, c *cli, title string) {
	t.Helper()
	x := openDeviceForTest(t, c)
	id, _, err := x.findItem(x.personal(), title)
	noErr(t, err)
	tr, _ := x.eng.VaultState(x.personal()).Lookup(items.ID(id))
	noErr(t, w.srv.Session(x.d.Log().Account()).PurgeItem(context.Background(), x.personal(), id, tr.Rev))
}

// TestAttachmentCLI: attach, list, download (verified, never over an existing file), carry over on edit, detach
// and the input checks (docs/cli.md, spec/04 AT-4, AT-10).
func TestAttachmentCLI(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "Bank", "--password")
	report := randomBytes(items.ChunkSize + 4000)
	rp := tempFile(t, "report.bin", report)
	if out := a.must("", "item", "attach", "Bank", rp); !strings.Contains(out, "Attached report.bin (1052576 bytes)") {
		t.Fatalf("attach: %s", out)
	}
	a.must("", "item", "attach", "Bank", tempFile(t, "notes.txt", []byte("hello")), "--name", "Notes")
	out := a.must("", "item", "attachments", "Bank")
	if !strings.Contains(out, "report.bin") || !strings.Contains(out, "Notes") || !strings.Contains(out, "text/plain") {
		t.Fatalf("attachments: %s", out)
	}
	dst := filepath.Join(t.TempDir(), "out.bin")
	if out := a.must("", "item", "download", "Bank", "report.bin", "--out", dst); !strings.Contains(out, "every chunk verified") {
		t.Fatalf("download: %s", out)
	}
	got, err := os.ReadFile(dst)
	noErr(t, err)
	if !bytes.Equal(got, report) {
		t.Fatal("downloaded data differs")
	}
	a.fail("exists; add --force", "", "item", "download", "Bank", "report.bin", "--out", dst)
	a.must("", "item", "download", "Bank", "Notes", "--out", dst, "--force")
	if got, _ := os.ReadFile(dst); string(got) != "hello" {
		t.Fatalf("forced download: %q", got)
	}

	// An edit carries the attachments over (AT-4); the old chunks stay readable through the new revision.
	a.must("", "item", "edit", "Bank", "--username", "bob")
	a.must("", "item", "download", "Bank", "report.bin", "--out", filepath.Join(t.TempDir(), "again"))

	// Names from other writers are untrusted: without --out only a plain file name that does not exist here.
	a.must("", "item", "attach", "Bank", tempFile(t, "x", []byte("1")), "--name", ".bashrc")
	a.fail("starts with a dot", "", "item", "download", "Bank", ".bashrc")
	a.must("", "item", "attach", "Bank", tempFile(t, "y", []byte("2")), "--name", "dir/evil")
	a.fail("not a plain file name", "", "item", "download", "Bank", "dir/evil")
	a.must("", "item", "attach", "Bank", tempFile(t, "z", []byte("3")), "--name", "attach_cmds.go")
	a.fail("exists; add --force", "", "item", "download", "Bank", "attach_cmds.go")
	a.must("", "item", "attach", "Bank", tempFile(t, "z2", []byte("4")), "--name", "attach_cmds.go")
	a.fail("matches 2 attachments", "", "item", "download", "Bank", "attach_cmds.go")
	a.fail("no attachment", "", "item", "download", "Bank", "missing")
	a.fail("no attachment", "", "item", "download", "Bank", "abc")
	a.must("", "item", "attach", "Bank", tempFile(t, "raw", []byte("r")), "--media-type", "text/csv", "--name", "data")
	if out := a.must("", "item", "attachments", "Bank"); !strings.Contains(out, "text/csv") {
		t.Fatalf("explicit media type: %s", out)
	}

	// Detach by id prefix.
	x := openDeviceForTest(t, a)
	_, p, err := x.findItem(x.personal(), "Bank")
	noErr(t, err)
	notes, _ := pickAttachment(p, "Notes")
	if out := a.must("", "item", "detach", "Bank", logs.ID(notes.ID).String()[:6]); !strings.Contains(out, "Detached Notes") {
		t.Fatalf("detach: %s", out)
	}
	if out := a.must("", "item", "attachments", "Bank"); strings.Contains(out, "Notes") {
		t.Fatalf("detached attachment listed: %s", out)
	}
	a.fail("no attachment", "", "item", "detach", "Bank", "Notes")
	a.must("pw\n", "item", "add", "--title", "Empty", "--password")
	if out := a.must("", "item", "attachments", "Empty"); !strings.Contains(out, "No attachments.") {
		t.Fatalf("no attachments: %s", out)
	}

	// Input checks.
	a.fail("invalid usage", "", "item", "attach", "Bank")
	a.fail("invalid usage", "", "item", "detach", "Bank")
	a.fail("invalid usage", "", "item", "download", "Bank")
	a.fail("no such file", "", "item", "attach", "Bank", filepath.Join(t.TempDir(), "missing"))
	a.fail("not a regular file", "", "item", "attach", "Bank", t.TempDir())
	big := filepath.Join(t.TempDir(), "big")
	f, err := os.Create(big)
	noErr(t, err)
	noErr(t, f.Truncate(maxAttachment+1))
	noErr(t, f.Close())
	a.fail("larger than 256 MiB", "", "item", "attach", "Bank", big)
	writeRaw(t, a, "", &items.Plain{Type: items.TypeTOTP, Title: "otp", TOTP: &items.TOTP{Secret: []byte{1}}})
	a.fail("cannot carry attachments", "", "item", "attach", "otp", rp)
	future := logs.NewID()
	writeRawAt(t, a, "", future, &items.Plain{Type: "x-future", Title: "future"})
	a.fail("cannot carry attachments", "", "item", "attach", future.String()[:8], rp)
	a.fail("no item", "", "item", "attach", "nothing", rp)
	a.fail("no item", "", "item", "attachments", "nothing")
	a.fail("no item", "", "item", "detach", "nothing", "x")
	a.fail("no item", "", "item", "download", "nothing", "x")
	a.fail("invalid usage", "", "item", "attach", "--nope")
	a.fail("invalid usage", "", "item", "detach", "--nope")
	a.fail("invalid usage", "", "item", "download", "--nope")
	a.fail("invalid usage", "", "item", "attachments", "--nope")

	// A file item keeps its last attachment; an item carries at most 64.
	ctx := context.Background()
	x = openDeviceForTest(t, a)
	file := logs.NewID()
	noErr(t, x.writeItemWith(ctx, x.personal(), file, func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		ref, err := sync.UploadAttachment(ctx, x.conn, x.personal(), k, "doc.pdf", "application/pdf", 3, strings.NewReader("pdf"))
		if err != nil {
			return nil, err
		}
		return &items.Plain{Type: items.TypeFile, Title: "doc", Attachments: []items.AttachmentRef{*ref}}, nil
	}))
	noErr(t, x.save())
	a.fail("needs an attachment", "", "item", "detach", "doc", "doc.pdf")
	a.must("", "item", "attach", "doc", tempFile(t, "second.pdf", []byte("2")))
	a.must("", "item", "detach", "doc", "doc.pdf")
	x = openDeviceForTest(t, a)
	full := logs.NewID()
	noErr(t, x.writeItemWith(ctx, x.personal(), full, func(k *items.RevisionKey, _ *items.Revision) (*items.Plain, error) {
		p := &items.Plain{Type: items.TypeNote, Title: "full"}
		for range items.MaxAttachments {
			ref, err := k.SealAttachment("a", "text/plain", 1, strings.NewReader("a"),
				func(items.ID, uint64, []byte) error { return nil })
			noErr(t, err)
			p.Attachments = append(p.Attachments, *ref)
		}
		return p, nil
	}))
	noErr(t, x.save())
	a.fail("at most 64 attachments", "", "item", "attach", "full", rp)

	// A server that drops the chunks: the download fails and leaves no file (AT-10, T1).
	purgeAtServer(t, w, a, "Bank")
	lost := filepath.Join(t.TempDir(), "lost")
	a.fail("missing", "", "item", "download", "Bank", "report.bin", "--out", lost)
	if _, err := os.Stat(lost); err == nil {
		t.Fatal("a failed download left a file")
	}
	a.fail("", "", "item", "download", "Bank", "report.bin", "--out", filepath.Join(t.TempDir(), "no", "dir"))
}

// TestPurgeIn (04 TR-3): a time in the future counts from now, and what no client purges by itself says so.
func TestPurgeIn(t *testing.T) {
	const now = 1_800_000_000
	for trashed, want := range map[uint64]string{
		now:                            "purged in 30 days",
		now + 5*86400:                  "purged in 30 days",
		now - items.TrashRetention + 1: "purged in 1 days",
		now - items.TrashRetention:     "due for purging",
		1:                              "purged only by name",
	} {
		if got := purgeIn(&items.Plain{Type: items.TypeNote, Trashed: trashed}, now); got != want {
			t.Errorf("trashed %d: %q, want %q", trashed, got, want)
		}
	}
	if got := purgeIn(&items.Plain{Type: items.TypeAgent, Trashed: now}, now); got != "purged only by name" {
		t.Errorf("agent: %q", got)
	}
}

// TestTrashCLI: rm moves to the trash, restore brings an item back, purge deletes for good (one item, or every
// item older than 30 days); trashed items are hidden from lists and lookups (spec/04 §5).
func TestTrashCLI(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "Mail", "--password")
	a.must("", "item", "attach", "Mail", tempFile(t, "key.txt", []byte("k")))
	a.must("pw\n", "item", "add", "--title", "Old", "--password")
	if out := a.must("", "trash", "list"); !strings.Contains(out, "The trash is empty.") {
		t.Fatalf("empty trash: %s", out)
	}
	if out := a.must("", "item", "rm", "Mail"); !strings.Contains(out, "Moved \"Mail\" to the trash") {
		t.Fatalf("rm: %s", out)
	}
	if out := a.must("", "item", "list"); strings.Contains(out, "Mail") {
		t.Fatalf("trashed item listed: %s", out)
	}
	a.fail("no item", "", "item", "get", "Mail")
	out := a.must("", "trash", "list")
	if !strings.Contains(out, "Mail") || !strings.Contains(out, "purged in 30 days") {
		t.Fatalf("trash list: %s", out)
	}
	a.must("", "trash", "restore", "Mail")
	a.must("", "item", "download", "Mail", "key.txt", "--out", filepath.Join(t.TempDir(), "k"))
	if out := a.must("", "item", "history", "Mail"); !strings.Contains(out, "restored from the trash") ||
		!strings.Contains(out, "moved to the trash") || !strings.Contains(out, "changed attachment") {
		t.Fatalf("history: %s", out)
	}

	// Purge one item: confirmation, then a tombstone and the server drops the rest.
	a.must("", "item", "rm", "Mail")
	a.fail("not deleted", "n\n", "trash", "purge", "Mail")
	if out := a.must("y\n", "trash", "purge", "Mail"); !strings.Contains(out, "Deleted \"Mail\" for good") {
		t.Fatalf("purge: %s", out)
	}
	a.fail("no item Mail in the trash", "", "trash", "restore", "Mail")

	// Retention: only items in the trash for 30 days are purged without a name.
	a.must("", "item", "rm", "Old")
	if out := a.must("", "trash", "purge"); !strings.Contains(out, "Purged 0 item(s)") {
		t.Fatalf("early purge: %s", out)
	}
	w.clock += items.TrashRetention
	if out := a.must("", "trash", "list"); !strings.Contains(out, "due for purging") {
		t.Fatalf("due: %s", out)
	}
	if out := a.must("", "trash", "purge"); !strings.Contains(out, "Purged 1 item(s)") {
		t.Fatalf("retention purge: %s", out)
	}

	// Lookup by id prefix and ambiguity in the trash.
	a.must("pw\n", "item", "add", "--title", "Twin", "--password")
	a.must("", "item", "rm", "Twin")
	a.must("pw\n", "item", "add", "--title", "Twin", "--password")
	a.must("", "item", "rm", "Twin")
	a.fail("matches 2 items in the trash", "", "trash", "restore", "Twin")
	id := strings.Fields(a.must("", "trash", "list"))[0]
	a.must("", "trash", "restore", id)
	a.fail("no item zzzz in the trash", "", "trash", "restore", "zzzz")
	a.fail("no item zz in the trash", "", "trash", "restore", "zz")

	// Usage.
	a.fail("invalid usage", "", "trash")
	a.fail("invalid usage", "", "trash", "empty")
	a.fail("invalid usage", "", "trash", "restore")
	a.fail("invalid usage", "", "trash", "purge", "a", "b")
	for _, sub := range []string{"list", "restore", "purge"} {
		a.fail("invalid usage", "", "trash", sub, "--nope")
		a.fail("no vault named", "", "trash", sub, "x", "--vault", "nowhere")
	}
	a.fail("invalid usage", "", "item", "rm", "--nope")
	a.fail("no vault named", "", "trash", "list", "--vault", "nowhere")
}

// TestHistoryCLI: history with change summaries and depth, diff with masked secrets and --reveal, revisions that
// are not available, and a server that withholds history (spec/04 §6, §7 T1/T8).
func TestHistoryCLI(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("old-pw\n", "item", "add", "--title", "Shop", "--username", "al", "--password")
	a.must("new-pw\n", "item", "edit", "Shop", "--password")
	a.must("", "item", "edit", "Shop", "--url", "https://shop.example.org")
	a.must("", "item", "edit", "Shop", "--url", "https://shop.example.org")
	a.must("", "item", "edit", "Shop", "--url", "https://shop2.example.org")
	out := a.must("", "item", "history", "Shop")
	for _, want := range []string{"rev 4", "(current)", "no changes", "changed url", "changed field:password", "rev 0",
		"by me"} {
		if !strings.Contains(out, want) {
			t.Fatalf("history lacks %q: %s", want, out)
		}
	}
	if out := a.must("", "item", "history", "Shop", "--depth", "1"); strings.Contains(out, "rev 1") {
		t.Fatalf("depth 1: %s", out)
	}
	out = a.must("", "item", "diff", "Shop", "--from", "0", "--to", "2")
	if d := a.must("", "item", "diff", "Shop"); !strings.Contains(d, "- url: https://shop.example.org") ||
		!strings.Contains(d, "+ url: https://shop2.example.org") {
		t.Fatalf("url diff: %s", d)
	}
	if !strings.Contains(out, "~ field:password: ******** -> ********") || !strings.Contains(out, "+ url: https://shop.example.org") ||
		strings.Contains(out, "new-pw") || !strings.Contains(out, "--reveal") {
		t.Fatalf("diff: %s", out)
	}
	out = a.must("", "item", "diff", "Shop", "--from", "2", "--to", "0", "--reveal")
	if !strings.Contains(out, "~ field:password: new-pw -> old-pw") || !strings.Contains(out, "- url: https://shop.example.org") {
		t.Fatalf("diff --reveal: %s", out)
	}
	if out := a.must("", "item", "diff", "Shop", "--from", "2", "--to", "3"); !strings.Contains(out, "no differences") {
		t.Fatalf("diff of the last change: %s", out)
	}
	a.fail("revision 7 is not available", "", "item", "diff", "Shop", "--from", "0", "--to", "7")
	a.fail("revision 9 is not available", "", "item", "diff", "Shop", "--from", "9")
	a.fail("invalid usage", "", "item", "history", "Shop", "--depth", "0")
	a.fail("invalid usage", "", "item", "history", "Shop", "--depth", "101")
	a.fail("invalid usage", "", "item", "history")
	a.fail("invalid usage", "", "item", "diff")
	a.fail("invalid usage", "", "item", "history", "--nope")
	a.fail("invalid usage", "", "item", "diff", "--nope")
	a.fail("no item", "", "item", "history", "nothing")
	a.fail("no item", "", "item", "diff", "nothing")
	a.fail("no vault named", "", "item", "history", "Shop", "--vault", "nowhere")

	// TOTP changes are shown without values.
	a.must("JBSWY3DPEHPK3PXP\n", "item", "edit", "Shop", "--totp")
	if out := a.must("", "item", "diff", "Shop", "--reveal"); !strings.Contains(out, "+ totp: (secret)") {
		t.Fatalf("totp diff: %s", out)
	}

	// History of an item in the trash.
	a.must("", "item", "rm", "Shop")
	if out := a.must("", "item", "history", "Shop"); !strings.Contains(out, "moved to the trash") {
		t.Fatalf("trashed history: %s", out)
	}
	a.must("", "trash", "restore", "Shop")

	// A server that drops the history (T8): the verified part is shown, then the error.
	purgeAtServer(t, w, a, "Shop")
	r := a.fail("withholds older revisions", "", "item", "history", "Shop")
	if !strings.Contains(r.out, "(current)") {
		t.Fatalf("withheld history: %s", r.out)
	}
	a.fail("revision 0 is not available", "", "item", "diff", "Shop", "--from", "0")
}

// TestAnhaengeFaults breaks every transport call of the AP 2.6 commands once, each time in a fresh world: every run
// ends with success or an error message.
func TestAnhaengeFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "Doc", "--password")
	file := tempFile(t, "a.bin", randomBytes(items.ChunkSize+1))
	a.must("", "item", "attach", "Doc", file)
	a.must("pw2\n", "item", "edit", "Doc", "--password")
	a.must("pw\n", "item", "add", "--title", "Bin", "--password")
	a.must("", "item", "rm", "Bin")
	skip := openCost(t, faultCall, base, a)
	out := t.TempDir()
	for name, args := range map[string][]string{
		"attach":   {"item", "attach", "Doc", file},
		"detach":   {"item", "detach", "Doc", "a.bin"},
		"download": {"item", "download", "Doc", "a.bin", "--out", filepath.Join(out, "x"), "--force"},
		"history":  {"item", "history", "Doc"},
		"diff":     {"item", "diff", "Doc"},
		"rm":       {"item", "rm", "Doc"},
		"restore":  {"trash", "restore", "Bin"},
		"purge":    {"trash", "purge", "Bin", "--yes"},
		"revision": {"item", "restore", "Doc", "--rev", "1"},
		"old-file": {"item", "download", "Doc", "a.bin", "--rev", "1", "--out", filepath.Join(out, "y"), "--force"},
	} {
		t.Run(name, func(t *testing.T) {
			freshSweepFrom(t, faultCall, base, skip, func(w *world) result { return w.of(a).run("", args...) })
		})
	}
}

// TestAnhaengeReadFaults breaks every read of a vault's items once (env.entries) and returns plaintexts outside the
// schema once, for the AP 2.6 commands.
func TestAnhaengeReadFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "Doc", "--password")
	a.must("", "item", "attach", "Doc", tempFile(t, "a.bin", []byte("abc")))
	a.must("", "item", "edit", "Doc", "--username", "u")
	a.must("pw\n", "item", "add", "--title", "Bin", "--password")
	a.must("", "item", "rm", "Bin")
	out := t.TempDir()
	for _, f := range []fault{faultRead, faultAlien} {
		for name, args := range map[string][]string{
			"attach":   {"item", "attach", "Doc", tempFile(t, "b.bin", []byte("b"))},
			"detach":   {"item", "detach", "Doc", "a.bin"},
			"download": {"item", "download", "Doc", "a.bin", "--out", filepath.Join(out, "x"), "--force"},
			"history":  {"item", "history", "Bin"},
			"list":     {"trash", "list"},
			"restore":  {"trash", "restore", "Bin"},
			"purge":    {"trash", "purge", "Bin", "--yes"},
			"expired":  {"trash", "purge"},
			"revision": {"item", "restore", "Doc", "--rev", "0"},
			"old-file": {"item", "download", "Doc", "a.bin", "--rev", "1", "--out", filepath.Join(out, "y"), "--force"},
		} {
			t.Run(fmt.Sprint(f, name), func(t *testing.T) {
				freshSweep(t, f, base, func(w *world) result { return w.of(a).run("", args...) })
			})
		}
	}
}

// TestAnhaengeHelpers covers the guards of the helpers that the commands reach only with a lying server or a
// concurrent writer.
func TestAnhaengeHelpers(t *testing.T) {
	t.Parallel()
	if listed(nil) || inTrash(nil) {
		t.Fatal("nil plaintext listed or in the trash")
	}
	k := items.NewRevisionKey(items.ID{1}, items.ID{2}, 1, &items.Hash{3})
	if _, err := carryRefs(k, nil, []items.AttachmentRef{{}}); err == nil {
		t.Fatal("carry without a revision")
	}
	if _, err := currentPlain(nil); err == nil {
		t.Fatal("plaintext without a revision")
	}
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw\n", "item", "add", "--title", "Doc", "--password")
	x := openDeviceForTest(t, a)
	id, _, err := x.findItem(x.personal(), "Doc")
	noErr(t, err)
	cur, err := x.eng.Open(x.personal(), id)
	noErr(t, err)
	// An attachment that the current revision no longer carries (a concurrent detach) fails the write.
	if _, err := carryAttachments(x.eng.VaultState(x.personal()).NextRevisionKey(items.ID(id)), cur,
		&items.Plain{Type: items.TypeNote, Attachments: []items.AttachmentRef{{ID: items.ID{9}}}}); err == nil {
		t.Fatal("carried an attachment the revision does not have")
	}
	if got := changeSummary(cur, cur); got != "no changes" {
		t.Fatalf("summary: %s", got)
	}
}
