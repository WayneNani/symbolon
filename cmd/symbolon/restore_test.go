package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// plainOf returns the accepted plaintext of a live item of the personal vault.
func plainOf(t *testing.T, c *cli, title string) *items.Plain {
	t.Helper()
	x := openDeviceForTest(t, c)
	_, p, err := x.findItem(x.personal(), title)
	noErr(t, err)
	return p
}

// TestRestoreCLI (04 HI-8, OI-61): item restore --rev N writes the content of revision N as the next revision,
// signed by this device and chained through prev, with the attachments of revision N carried over and pw_changed
// set by IT-14 against the accepted revision; item download --rev N reads an attachment of an earlier revision.
func TestRestoreCLI(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	data := randomBytes(items.ChunkSize + 10)
	a.must("pw1\n", "item", "add", "--title", "Doc", "--password")        // rev 0
	a.must("", "item", "attach", "Doc", tempFile(t, "a.bin", data))       // rev 1
	a.must("pw2\n", "item", "edit", "Doc", "--password")                  // rev 2
	a.must("", "item", "detach", "Doc", "a.bin")                          // rev 3
	a.must("", "item", "edit", "Doc", "--url", "https://doc.example.org") // rev 4
	changed := plainOf(t, a, "Doc").PwChanged

	// The attachment of an earlier revision.
	a.fail("no attachment a.bin", "", "item", "download", "Doc", "a.bin")
	dst := filepath.Join(t.TempDir(), "a.bin")
	a.must("", "item", "download", "Doc", "a.bin", "--rev", "1", "--out", dst)
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("download --rev 1: %v", err)
	}
	a.fail("no attachment a.bin", "", "item", "download", "Doc", "a.bin", "--rev", "0", "--out", dst, "--force")

	// Restore revision 1: password pw1, the attachment back, no URL; the chain goes on (HI-1).
	w.clock += 1000
	if out := a.must("", "item", "restore", "Doc", "--rev", "1"); !strings.Contains(out, `Restored revision 1 of "Doc" as revision 5.`) {
		t.Fatalf("restore: %s", out)
	}
	p := plainOf(t, a, "Doc")
	if p.PwChanged != uint64(w.clock) || len(p.URLs) != 0 || len(p.Attachments) != 1 {
		t.Fatalf("restored plaintext: pw_changed %d (clock %d, before %d), urls %v, %d attachments", p.PwChanged,
			w.clock, changed, p.URLs, len(p.Attachments))
	}
	if out := a.must("", "item", "get", "Doc", "--field", "password", "--reveal"); out != "pw1\n" {
		t.Fatalf("restored password: %q", out)
	}
	a.must("", "item", "download", "Doc", "a.bin", "--out", dst, "--force")
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, data) {
		t.Fatal("restored attachment differs")
	}
	out := a.must("", "item", "history", "Doc", "--depth", "5")
	for _, want := range []string{"rev 5    by me", "(current)", "rev 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("history after the restore lacks %q: %s", want, out)
		}
	}
	// Revision 0 has the same password: pw_changed stays (IT-14), the attachment goes.
	w.clock += 1000
	a.must("", "item", "restore", "Doc", "--rev", "0")
	if p := plainOf(t, a, "Doc"); p.PwChanged != uint64(w.clock)-1000 || len(p.Attachments) != 0 {
		t.Fatalf("restore of rev 0: pw_changed %d, %d attachments", p.PwChanged, len(p.Attachments))
	}

	// An item in the trash comes back live.
	a.must("", "item", "rm", "Doc")
	a.must("", "item", "restore", "Doc", "--rev", "5")
	if out := a.must("", "trash", "list"); strings.Contains(out, "Doc") {
		t.Fatalf("restored item still in the trash: %s", out)
	}
	if p := plainOf(t, a, "Doc"); len(p.Attachments) != 1 {
		t.Fatalf("restore out of the trash: %d attachments", len(p.Attachments))
	}

	// Input checks.
	a.fail("needs --rev", "", "item", "restore", "Doc")
	a.fail("name exactly one item", "", "item", "restore", "--rev", "1")
	a.fail("earlier revision than the current one (8)", "", "item", "restore", "Doc", "--rev", "8")
	a.fail("earlier revision than the current one", "", "item", "restore", "Doc", "--rev", "9")
	a.fail("earlier revision than the current one", "", "item", "download", "Doc", "a.bin", "--rev", "8")
	a.fail("no item", "", "item", "restore", "nothing", "--rev", "0")
	a.fail("no item", "", "item", "download", "nothing", "a.bin", "--rev", "0")
	a.fail("no vault named", "", "item", "restore", "Doc", "--rev", "0", "--vault", "nowhere")
	a.fail("invalid usage", "", "item", "restore", "--nope")
	w.cli().fail("no Symbolon device", "", "item", "restore", "Doc", "--rev", "0")
}

// TestRestoreUnsupported: a revision of a type this client does not interpret is not restored (IT-9).
func TestRestoreUnsupported(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	writeRawAt(t, a, "", lowID(1), &items.Plain{Type: "x-future", Title: "F"})
	writeRawAt(t, a, "", lowID(1), &items.Plain{Type: items.TypeNote, Title: "F"})
	a.fail("does not support (x-future)", "", "item", "restore", "F", "--rev", "0")
}

// TestRestoreWindow: --rev reaches at most maxHistoryDepth revisions back (HI-3).
func TestRestoreWindow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	for i := range maxHistoryDepth + 2 {
		writeRawAt(t, a, "", lowID(1), &items.Plain{Type: items.TypeNote, Title: "N", Notes: strconv.Itoa(i)})
	}
	a.fail("one of the last 100 revisions (1 to 100)", "", "item", "restore", "N", "--rev", "0")
	a.must("", "item", "restore", "N", "--rev", "1")
	if p := plainOf(t, a, "N"); p.Notes != "1" {
		t.Fatalf("restored notes %q", p.Notes)
	}
}

// TestRule_HI8_ForgedRestore (04 §7 T1, T6; G1): a malicious server that withholds the revision to restore, or
// serves another validly signed revision in its place, makes item restore and item download --rev fail; nothing is
// written.
func TestRule_HI8_ForgedRestore(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("pw1\n", "item", "add", "--title", "Doc", "--password")
	a.must("", "item", "attach", "Doc", tempFile(t, "a.bin", []byte("abc")))
	a.must("pw2\n", "item", "edit", "Doc", "--password")
	a.must("other\n", "item", "add", "--title", "Other", "--password")
	a.must("again\n", "item", "edit", "Other", "--password")
	x := openDeviceForTest(t, a)
	doc, _, err := x.findItem(x.personal(), "Doc")
	noErr(t, err)
	other, _, err := x.findItem(x.personal(), "Other")
	noErr(t, err)
	forged, ok := w.srv.Blob(x.personal(), sync.BlobRef{Item: other, Rev: 0})
	if !ok {
		t.Fatal("no revision 0 of Other")
	}
	writes := w.srv.Writes()
	dst := filepath.Join(t.TempDir(), "a.bin")
	cases := [][]string{{"item", "restore", "Doc", "--rev", "1"}, {"item", "restore", "Doc", "--rev", "0"},
		{"item", "download", "Doc", "a.bin", "--rev", "1", "--out", dst}}

	// Another validly signed revision in place of Doc's earlier ones: its hash is not the prev of the successor
	// (HI-2), so the revision counts as withheld. Withholding them is the same to the client (HI-4).
	for name, tamper := range map[string]func(sync.BlobData) []sync.BlobData{
		"forged":   func(b sync.BlobData) []sync.BlobData { b.Bytes = forged; return []sync.BlobData{b} },
		"withheld": func(sync.BlobData) []sync.BlobData { return nil },
	} {
		w.blobTamper = func(out []sync.BlobData) []sync.BlobData {
			var kept []sync.BlobData
			for _, b := range out {
				if b.Item != doc || b.Rev > 1 {
					kept = append(kept, b)
					continue
				}
				kept = append(kept, tamper(b)...)
			}
			return kept
		}
		for _, args := range cases {
			if r := a.run("", args...); r.code == 0 || !strings.Contains(r.err, "withholds revision") {
				t.Fatalf("%s: %v: %+v", name, args, r)
			}
		}
	}
	if w.srv.Writes() != writes {
		t.Fatal("a refused restore wrote to the server")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("a refused download left a file: %v", err)
	}
	w.blobTamper = nil
	a.must("", "item", "restore", "Doc", "--rev", "1")
	if p := plainOf(t, a, "Doc"); p.Fields[0].Value != "pw1" || p.Title != "Doc" || logs.ID(p.Attachments[0].ID) == (logs.ID{}) {
		t.Fatalf("restore after the server behaves: %+v", p.Fields)
	}
}
