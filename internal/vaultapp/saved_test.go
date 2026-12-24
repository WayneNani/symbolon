package vaultapp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// A change that the server took, but that the app could not read back (devicelayer.ErrSavedUnread, OI-308): it is saved, and
// whoever hears of a failure would enter it twice.

// unread lets the server take the next change of v and then withhold the vault's log until the returned function runs.
func (n *memNet) unread(v logs.ID) (after func()) {
	n.onPutHead = func() { n.onPutHead, n.noLogs = nil, []logs.ID{v} }
	return func() { n.onPutHead, n.noLogs = nil, nil }
}

// TestSavedUnread: create, update, trash, restore and purge report the code of a saved change, whatever kept the app from
// reading it back, and each is done once.
func TestSavedUnread(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	run := func(op func() error) {
		t.Helper()
		after := f.net.unread(f.shared)
		wantCode(t, op(), CodeSavedUnread)
		after()
		_, err := x.b.SyncNow()
		must(t, err)
	}
	titled := func(title string) (ids []string) {
		for _, it := range f.sharedItems(x) {
			if it.Title == title {
				ids = append(ids, it.ID)
			}
		}
		return ids
	}
	run(func() error {
		id, err := x.b.CreateItem(f.shared.String(), ItemDraft{Type: "note", Title: "einmal"})
		if id != "" && err == nil {
			t.Error("no error")
		}
		return err
	})
	ids := titled("einmal")
	if len(ids) != 1 {
		t.Fatalf("saved %d times", len(ids))
	}
	id := ids[0]
	run(func() error { return x.b.UpdateItem(id, ItemDraft{Type: "note", Title: "anders"}) })
	if got := titled("anders"); !slices.Equal(got, ids) {
		t.Fatalf("got %v", got)
	}
	// Contents that are withheld give the same answer as a log that is.
	f.net.onPutHead = func() { f.net.onPutHead, f.net.hide = nil, []logs.ID{f.shared} }
	wantCode(t, x.b.UpdateItem(id, ItemDraft{Type: "note", Title: "wieder"}), CodeSavedUnread)
	f.net.hide = nil
	_, err := x.b.SyncNow()
	must(t, err)
	if got := titled("wieder"); !slices.Equal(got, ids) {
		t.Fatalf("got %v", got)
	}
	run(func() error { return x.b.MoveToTrash(id) })
	run(func() error { return x.b.RestoreItem(id) })
	must(t, x.b.MoveToTrash(id))

	// The older revisions go although the tombstone was not read back: nothing asks for it later.
	k := mustKey(t, id)
	old, _ := x.app.s.eng.VaultState(f.shared).Lookup(items.ID(k.item))
	ref := []sync.BlobRef{{Item: k.item, Rev: old.Rev, Hash: logs.Hash(old.Blob)}}
	stored := func() int {
		bs, err := f.srv.Session(f.bob.acct()).GetBlobs(f.ctx, f.shared, ref)
		if err != nil && !errors.Is(err, sync.ErrNotFound) && !errors.Is(err, sync.ErrMissing) {
			t.Fatal(err)
		}
		return len(bs)
	}
	if stored() != 1 {
		t.Fatal("setup: no older revision")
	}
	run(func() error { return x.b.PurgeItem(id) })
	if stored() != 0 {
		t.Fatal("the server still holds the older revision")
	}
	trash, err := x.b.ListTrash()
	must(t, err)
	if len(trash) != 0 {
		t.Fatalf("trash %+v", trash)
	}
}

// TestSavedUnreadSubmission: a submission whose item is saved leaves the inbox, so that it cannot be imported twice; one
// whose item is not saved stays.
func TestSavedUnreadSubmission(t *testing.T) {
	w, x := paired(t)
	_, err := x.b.CreateRequestLink(wlan(x.personalID()))
	must(t, err)
	must(t, w.submit(x.clip.get(), "", "netz", "geheim"))
	in, err := x.b.GetRequestInbox()
	must(t, err)
	x.app.s.vaults[0].writable = false
	_, err = x.b.AcceptSubmission(in[0].RequestID, 1, nil)
	wantCode(t, err, CodeWriteLost)
	if in, err := x.b.GetRequestInbox(); err != nil || len(in) != 1 {
		t.Fatalf("inbox %+v, %v", in, err)
	}
	x.app.s.vaults[0].writable = true
	after := w.net.unread(w.phone.personal())
	_, err = x.b.AcceptSubmission(in[0].RequestID, 1, nil)
	wantCode(t, err, CodeSavedUnread)
	after()
	if in, err := x.b.GetRequestInbox(); err != nil || len(in) != 0 {
		t.Fatalf("inbox %+v, %v", in, err)
	}
}

// TestSavedUnreadBrowser: the extension offers a login again after a failure, so what is saved is no failure to it.
func TestSavedUnreadBrowser(t *testing.T) {
	w, x := paired(t)
	s := x.app.s
	tg := target(t, "https://new.example.org", "")
	ask := func(r browserext.Request) {
		t.Helper()
		defer w.net.unread(w.phone.personal())()
		_, err := s.browserWrite(w.ctx, r)
		must(t, err)
	}
	ask(browserext.Request{Op: browserext.OpSave, Origin: "https://new.example.org", Title: "Neu", Username: "a", Password: "p"})
	_, err := x.b.SyncNow()
	must(t, err)
	cs := s.browserCandidates(tg)
	if len(cs) != 1 {
		t.Fatalf("saved %d times", len(cs))
	}
	ask(browserext.Request{Op: browserext.OpUpdate, Target: tg, ID: cs[0].ID, Password: "q"})
	_, err = x.b.SyncNow()
	must(t, err)
	if e, err := s.item(cs[0].ID); err != nil || firstField(e.plain, items.KindPassword) != "q" {
		t.Fatalf("not updated: %v", err)
	}
}

// TestSavedUnreadImport: a batch that was only not read back does not end an import; a later one settles it, and after the
// last one the user hears that everything is saved.
func TestSavedUnreadImport(t *testing.T) {
	for _, c := range []struct {
		name  string
		items int
		code  Code
	}{{"settled", importBatch + 1, ""}, {"last", importBatch, CodeSavedUnread}} {
		t.Run(c.name, func(t *testing.T) {
			w, x := paired(t)
			var csv strings.Builder
			csv.WriteString("title,username,password,url\n")
			for i := range c.items {
				fmt.Fprintf(&csv, "Site %d,user%d,pw%d,https://s%d.example.org\n", i, i, i, i)
			}
			x.importFile("export.csv", []byte(csv.String()))
			_, err := x.b.ChooseImportFile()
			must(t, err)
			x.preview(ImportRequest{})
			_ = w.net.unread(w.phone.personal())
			w.clock.onSleep = func() { w.net.noLogs = nil } // the server is back before the second attempt
			before := len(x.app.s.entries)
			r, err := x.b.ImportCommit()
			if c.code == "" {
				must(t, err)
				if r.Imported != c.items {
					t.Fatalf("result %+v", r)
				}
			} else {
				wantCode(t, err, c.code)
			}
			w.net.noLogs = nil
			_, err = x.b.SyncNow()
			must(t, err)
			if n := len(x.app.s.entries) - before; n != c.items {
				t.Fatalf("%d items imported", n)
			}
		})
	}
}
