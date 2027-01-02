package vaultapp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// TestRestoreVersion (04 HI-8, HI-9; OI-61): an older version with an attachment that the current one dropped is
// saved from the history and restored as a new version with its attachment; the history keeps every version.
func TestRestoreVersion(t *testing.T) {
	w, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	id := d.ID
	src := filepath.Join(t.TempDir(), "vertrag.pdf")
	data := bytes.Repeat([]byte("v1"), 500)
	must(t, os.WriteFile(src, data, 0o600))
	x.dt.openPath = src
	a, err := x.b.AddAttachment(id) // rev 1
	must(t, err)
	must(t, x.b.RemoveAttachment(id, a.ID)) // rev 2
	d, err = x.b.GetItem(id)
	must(t, err)
	must(t, x.b.UpdateItem(id, ItemDraft{Type: "login", Title: "Mail neu", Fields: []DraftField{
		{ID: ptr(d.Fields[0].ID), Kind: "username"}, {Kind: "password", Value: ptr("ein neues Passwort 99")}}})) // rev 3

	files, err := x.b.GetVersionAttachments(id, 1)
	must(t, err)
	if len(files) != 1 || files[0].Name != "vertrag.pdf" {
		t.Fatalf("files of rev 1 %+v", files)
	}
	if files, _ := x.b.GetVersionAttachments(id, 3); len(files) != 0 {
		t.Fatalf("files of rev 3 %+v", files)
	}
	ok, err := x.b.SaveVersionAttachment(id, 1, files[0].ID)
	must(t, err)
	if ok {
		t.Fatal("cancelled save reported success")
	}
	dst := filepath.Join(t.TempDir(), "alt.pdf")
	x.dt.savePath = dst
	ok, err = x.b.SaveVersionAttachment(id, 1, files[0].ID)
	must(t, err)
	if got, _ := os.ReadFile(dst); !ok || !bytes.Equal(got, data) {
		t.Fatal("saved file differs")
	}
	_, err = x.b.SaveVersionAttachment(id, 1, "zz")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.SaveVersionAttachment(id, 1, logs.NewID().String())
	wantCode(t, err, CodeNotFound)

	wantCode(t, x.b.RestoreVersion(id, 3), CodeInvalid) // the current version
	for _, rev := range []uint64{9, items.HistoryDepth + 9} {
		wantCode(t, x.b.RestoreVersion(id, rev), CodeWithheld)
		_, err := x.b.GetVersionAttachments(id, rev)
		wantCode(t, err, CodeWithheld)
		_, err = x.b.SaveVersionAttachment(id, rev, files[0].ID)
		wantCode(t, err, CodeWithheld)
	}
	wantCode(t, x.b.RestoreVersion("zz", 1), CodeNotFound)

	must(t, x.b.RestoreVersion(id, 1)) // rev 4
	r, err := x.b.GetItem(id)
	must(t, err)
	if r.Title != "Mail" || len(r.Attachments) != 1 || r.Versions == 0 {
		t.Fatalf("restored %+v", r)
	}
	pw, err := x.b.RevealField(id, r.Fields[1].ID)
	must(t, err)
	if pw != "correct horse battery staple 42!" {
		t.Fatalf("restored password %q", pw)
	}
	h, err := x.b.GetHistory(id)
	must(t, err)
	if len(h.Versions) != 5 || h.Versions[0].Rev != 4 {
		t.Fatalf("history %+v", h.Versions)
	}
	// The restored attachment is still served (AT-11: chunks stay until the item is purged).
	dst2 := filepath.Join(t.TempDir(), "neu.pdf")
	x.dt.savePath = dst2
	ok, err = x.b.SaveAttachment(id, r.Attachments[0].ID)
	must(t, err)
	if got, _ := os.ReadFile(dst2); !ok || !bytes.Equal(got, data) {
		t.Fatal("restored attachment differs")
	}

	// Another device wrote in between: the restore is refused, the UI reloads.
	x.w.net.onPutHead = nil
	cur, err := x.b.GetItem(id)
	must(t, err)
	w.phone.put(w.phone.personal(), mustKey(t, cur.ID).item, &items.Plain{Type: items.TypeLogin, Title: "vom Telefon"})
	wantCode(t, x.b.RestoreVersion(id, 2), CodeNotFound)
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	wantCode(t, x.b.RestoreVersion(id, 1), CodeLocked)
}

// TestRestoreAgent (04 TR-2, HI-8; 23 AG-5): an agent record comes back neither from the trash nor from an older version, whoever
// wrote it or moved it to the trash.
func TestRestoreAgent(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	old := uint64(f.clock.Now().Unix()) - 86400
	own, trashed, foreign := key{f.secrets, logs.NewID()}, key{f.shared, logs.NewID()}, key{f.shared, logs.NewID()}
	f.phone.put(own.vault, own.item, agentPlain(logs.ID{1}, 0))
	f.phone.put(own.vault, own.item, agentPlain(logs.ID{2}, 0))
	f.bob.put(trashed.vault, trashed.item, agentPlain(logs.ID{3}, old))
	f.bob.put(foreign.vault, foreign.item, agentPlain(logs.ID{4}, 0))
	x.syncs()
	refused := func(err error) {
		t.Helper()
		if codeOf(err) != CodeAgentRestore {
			t.Fatal(err)
		}
	}
	refused(x.b.RestoreVersion(itemID(own), 0))
	must(t, x.b.MoveToTrash(itemID(own)))
	must(t, x.b.MoveToTrash(itemID(foreign)))
	heads := f.heads(f.secrets) + f.heads(f.shared)
	for _, k := range []key{own, trashed, foreign} {
		refused(x.b.RestoreItem(itemID(k)))
	}
	if x.inBin() != 3 || f.heads(f.secrets)+f.heads(f.shared) != heads {
		t.Fatalf("%d in the trash", x.inBin())
	}
}

// TestRestoreUnsupported: a version of a type this client does not know is neither restored nor read.
func TestRestoreUnsupported(t *testing.T) {
	w := newWorld(t)
	item := logs.NewID()
	w.phone.put(w.phone.personal(), item, &items.Plain{Type: "future-type", Title: "neu"})
	w.phone.put(w.phone.personal(), item, &items.Plain{Type: items.TypeNote, Title: "Notiz"})
	x := w.desk()
	x.pair()
	id := itemID(key{vault: w.phone.personal(), item: item})
	wantCode(t, x.b.RestoreVersion(id, 0), CodeInvalid)
	_, err := x.b.GetVersionAttachments(id, 0)
	wantCode(t, err, CodeInvalid)
	_, err = x.b.SaveVersionAttachment(id, 0, "zz")
	wantCode(t, err, CodeInvalid)
}

func mustKey(t *testing.T, id string) key {
	t.Helper()
	k, err := parseItemID(id)
	must(t, err)
	return k
}
