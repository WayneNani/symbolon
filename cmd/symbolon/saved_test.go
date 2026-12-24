package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// unread lets the server take the next change and then withhold the log of v; the returned function serves it again.
func (w *world) unread(v logs.ID) (after func()) {
	w.onPutHead = func() { w.hidden = []logs.ID{v} }
	return func() { w.onPutHead, w.hidden = nil, nil }
}

// TestSavedUnread (OI-308): a change that the server took, but that could not be read back, is reported as saved and is
// there once afterwards; a purge drops the older revisions all the same.
func TestSavedUnread(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	v := openDeviceForTest(t, a).personal()
	saved := func(stdin string, args ...string) {
		t.Helper()
		after := w.unread(v)
		r := a.run(stdin, args...)
		after()
		if r.code == 0 || !strings.Contains(r.err, "SAVED, but not read back yet") || strings.Contains(r.err, "NOT SAVED") {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	saved("", "item", "add", "--title", "once", "--type", "note", "--notes", "n")
	if n := strings.Count(a.must("", "item", "list"), "once"); n != 1 {
		t.Fatalf("saved %d times", n)
	}
	a.must("", "item", "rm", "once")
	x := openDeviceForTest(t, a)
	es, err := x.trashed(v)
	noErr(t, err)
	old, _ := x.eng.VaultState(v).Lookup(items.ID(es[0].id))
	ref := []sync.BlobRef{{Item: es[0].id, Rev: old.Rev, Hash: logs.Hash(old.Blob)}}
	held := func() int {
		bs, _ := w.srv.Session(x.d.Log().Account()).GetBlobs(t.Context(), v, ref)
		return len(bs)
	}
	if held() != 1 {
		t.Fatal("setup: no older revision")
	}
	saved("", "trash", "purge", "once", "--yes")
	if held() != 0 {
		t.Fatal("the server still holds the older revision")
	}
	if out := a.must("", "trash", "list"); strings.Contains(out, "once") {
		t.Fatalf("still in the trash: %s", out)
	}
}

// TestSavedUnreadVault: a new vault whose name record was not read back still gets its record in the directory, without
// which no command would find it.
func TestSavedUnreadVault(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	x := openDeviceForTest(t, a)
	w.onPutHead = func() {
		vs, err := w.srv.Session(x.d.Log().Account()).ListVaults(t.Context())
		noErr(t, err)
		for _, m := range vs {
			if m.ID != x.personal() {
				w.hidden = append(w.hidden, m.ID)
			}
		}
	}
	r := a.run("", "vault", "create", "--shared", "home")
	w.hidden = nil
	if r.code == 0 || !strings.Contains(r.err, "SAVED, but not read back yet") {
		t.Fatalf("%+v", r)
	}
	a.must("", "item", "add", "--vault", "home", "--type", "note", "--title", "first")
}

// TestSavedUnreadImport: a batch that was only not read back does not end the import.
func TestSavedUnreadImport(t *testing.T) {
	for name, n := range map[string]int{"settled by the next head": importBatch + 1, "the last head": importBatch} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := w.cli()
			a.initAccount("alice")
			after := w.unread(openDeviceForTest(t, a).personal())
			w.onSleep = func() bool { w.hidden = nil; return false }
			r := a.run("", "import", tempFile(t, "many.csv", manyCSV(n)))
			after()
			if last := n == importBatch; last != (r.code != 0) || last != strings.Contains(r.err, "SAVED, but not read back yet") {
				t.Fatalf("%+v", r)
			}
			if got := strings.Count(a.must("", "item", "list"), "site-"); got != n {
				t.Fatalf("%d items, want %d", got, n)
			}
		})
	}
}

// TestDescribeSaved: the message of a saved change comes first, and the reason keeps its own hint.
func TestDescribeSaved(t *testing.T) {
	err := fmt.Errorf("%w: %w", devicelayer.ErrSavedUnread, &sync.SentError{Err: sync.ErrRollback})
	if got := describe(err); !strings.HasPrefix(got, "SAVED") || !strings.Contains(got, "rollback") {
		t.Fatalf("got %q", got)
	}
	if got := describe(&sync.SentError{Err: sync.ErrRollback}); strings.Contains(got, "SAVED") { // a head without a change
		t.Fatalf("got %q", got)
	}
	if got := describe(devicelayer.ErrSavedUnread); got != devicelayer.ErrSavedUnread.Error() {
		t.Fatalf("got %q", got)
	}
}
