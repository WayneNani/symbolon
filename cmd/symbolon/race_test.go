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
	noErr(t, x.conn.PutBlob(context.Background(), vault, sync.BlobData{Item: id, Rev: k.Rev(), Bytes: s.Bytes}))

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
