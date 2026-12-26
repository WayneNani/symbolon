package main

import (
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestEditAfterLostRace (OI-77): another device lost the head race for an item after its blob of the next revision
// was stored (04 SY-3), so that blob sits at the server under the revision number every later write computes. The
// CLI still edits the item (the server stores by content, SY-6), and the history shows only accepted versions.
func TestEditAfterLostRace(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("hunter2\n", "item", "add", "--type", "login", "--title", "mail", "--password")

	// The loser: revision 1 of the item, sealed on the accepted head and uploaded without a head.
	x := openDeviceForTest(t, a)
	vault := x.personal()
	id, _, err := x.findItem(vault, "mail")
	noErr(t, err)
	pos, epoch := x.eng.Position(vault)
	tk, err := x.eng.Keys().TK(items.ID(vault), epoch)
	noErr(t, err)
	k := x.eng.VaultState(vault).NextRevisionKey(items.ID(id))
	s, err := items.Seal(k, tk, x.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.eng.Author()},
		&items.Plain{Type: items.TypeLogin, Title: "lost"})
	noErr(t, err)
	noErr(t, x.conn.PutBlobs(context.Background(), vault, sync.BlobData{Item: id, Rev: k.Rev(), Bytes: s.Bytes}))

	a.must("", "item", "edit", "mail", "--title", "mail2")
	a.must("", "item", "edit", "mail2", "--title", "mail3")
	out := a.must("", "item", "history", "mail3")
	if strings.Count(out, "rev ") != 3 || !strings.Contains(out, "rev 2") || !strings.Contains(out, "rev 0") {
		t.Fatalf("history: %s", out)
	}
	if out := a.must("", "item", "get", "mail3"); strings.Contains(out, "lost") {
		t.Fatalf("the loser was accepted: %s", out)
	}
}

// TestWriteAfterRotationRace (04 SY-3): while a member writes, an admin removes another member, which rotates the
// vault, and writes an item. The member's lost race is repeated under the new vault key: for one item and for the
// batch of an import.
func TestWriteAfterRotationRace(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	joinOrg(a, c, "fam")
	a.must("", "vault", "create", "--shared", "home")
	a.must("", "share", "home", "--with", "bob", "--role", "write")
	csv := tempFile(t, "logins.csv", []byte("name,url,username,password\none,https://one.example,u,p\ntwo,https://two.example,u,p\n"))
	epoch := uint64(0)
	for _, tc := range []struct {
		name string
		run  func()
		want []string
	}{
		{"one item", func() {
			b.must("pw\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
		},
			[]string{"wifi"}},
		{"import", func() { b.must("", "import", csv, "--vault", "home") }, []string{"one", "two"}},
	} {
		a.must("", "share", "home", "--with", "carol")
		x := openDeviceForTest(t, a)
		v, err := x.resolveVault("home")
		noErr(t, err)
		raced := false
		w.onPutHead = func() {
			raced = true
			ctx := context.Background()
			_, err := x.eng.Revoke(ctx, x.d, v, []logs.ID{w.handles["carol"]})
			noErr(t, err)
			noErr(t, x.writeItem(ctx, v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "after " + tc.name}))
		}
		tc.run()
		epoch++
		if _, got := x.eng.Position(v); !raced || got != epoch {
			t.Fatalf("%s: raced %v, epoch %d, want %d", tc.name, raced, got, epoch)
		}
		hasAll(t, tc.name, a.must("", "item", "list", "--vault", "home"), append(tc.want, "after "+tc.name)...)
	}
}

// TestWriteLosesRaces (04 SY-3): three lost races in a row end with the change in the vault once, for one item and for the
// batch of an import. Against somebody who wins every time the command says that nothing was saved.
func TestWriteLosesRaces(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	b.must("", "vault", "create", "--shared", "home")
	b.must("", "share", "home", "--with", "alice", "--role", "write")
	csv := tempFile(t, "logins.csv", []byte("name,url,username,password\none,https://one.example,u,p\ntwo,https://two.example,u,p\n"))
	x := openDeviceForTest(t, b)
	v, err := x.resolveVault("home")
	noErr(t, err)
	races := 0
	var race func()
	race = func() {
		if races--; races > 0 {
			defer func() { w.onPutHead = race }()
		}
		ctx := context.Background()
		noErr(t, x.layer().SyncVault(ctx, v))
		noErr(t, x.writeItem(ctx, v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "winner"}))
	}
	for i, args := range [][]string{{"item", "add", "--vault", "home", "--type", "note", "--title", "mine"},
		{"import", csv, "--vault", "home"}} {
		races, w.onPutHead = 3, race
		a.must("", args...)
		if races != 0 {
			t.Fatalf("%v: %d races left", args, races)
		}
		list := a.must("", "item", "list", "--vault", "home")
		for name, n := range map[string]int{"winner": 3 * (i + 1), "mine": 1, "one": i, "two": i} {
			if got := strings.Count(list, name+"\n") + strings.Count(list, name+" "); got != n {
				t.Fatalf("%v: %s is listed %d times, want %d:\n%s", args, name, got, n, list)
			}
		}
	}
	races, w.onPutHead = 1000, race
	a.fail("NOT SAVED", "", "item", "add", "--vault", "home", "--type", "note", "--title", "never")
	w.onPutHead = nil
	if list := a.must("", "item", "list", "--vault", "home"); strings.Contains(list, "never") {
		t.Fatalf("saved:\n%s", list)
	}
}

// TestWriteAccessLost (05 RV-9): bob's role is lowered at the server while he writes. If the log follows, or if nothing
// follows, nothing is saved and the command says so; if the role comes back, the change is saved. Ctrl-C ends the wait.
func TestWriteAccessLost(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.must("", "vault", "create", "--shared", "home")
	a.must("", "share", "home", "--with", "bob", "--role", "write")
	v, err := openDeviceForTest(t, a).resolveVault("home")
	noErr(t, err)
	role := func(r string) { w.srv.SetRole(v, w.handles["bob"], r) }
	add := func(title string) []string {
		return []string{"item", "add", "--vault", "home", "--type", "note", "--title", title}
	}
	lower := func() { role("read") }
	saved := func(title string, want bool) {
		t.Helper()
		if got := strings.Contains(a.must("", "item", "list", "--vault", "home"), title); got != want {
			t.Fatalf("%s: saved %v", title, got)
		}
	}
	w.onPutHead, w.onSleep = lower, func() bool { role("write"); return false }
	b.must("", add("waited")...)
	saved("waited", true)
	w.onPutHead = lower
	b.fail("NOT SAVED", "", add("refused")...)
	saved("refused", false)
	role("write")
	w.onPutHead, w.sleepErr = lower, context.Canceled
	b.fail("context canceled", "", add("interrupted")...)
	w.sleepErr = nil
	role("write")
	w.onPutHead = func() {
		lower()
		w.onSleep = func() bool { a.must("", "unshare", "home", "--with", "bob"); return false }
	}
	r := b.fail("NOT SAVED", "", add("removed")...)
	if !strings.Contains(r.err, "enter it again in a vault that you can write to") {
		t.Fatalf("stderr %s", r.err)
	}
	saved("removed", false)
}
