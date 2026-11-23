package main

import (
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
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
