package harness_test

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// sealSecret seals the next revision of an item in a vault on the device's accepted head without writing it.
func sealSecret(t *testing.T, x *device, vault, item logs.ID, name string) *items.Sealed {
	t.Helper()
	pos, epoch := x.e.Position(vault)
	tk, err := x.e.Keys().TK(items.ID(vault), epoch)
	noErr(t, err)
	s, err := items.Seal(x.e.VaultState(vault).NextRevisionKey(items.ID(item)), tk, x.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()},
		&items.Plain{Type: items.TypeAPIKey, Title: name, Fields: []items.Field{{Kind: items.KindAPIKey, Value: name}}})
	noErr(t, err)
	return s
}

// history returns the titles of an item's accepted revision and its verified history, newest first.
func history(t *testing.T, x *device, vault, item logs.ID) []string {
	t.Helper()
	cur, hist, err := x.e.History(x.n.ctx, vault, item, items.HistoryDepth)
	noErr(t, err)
	var out []string
	for _, r := range append([]*items.Revision{cur}, hist...) {
		p, err := r.Plain()
		noErr(t, err)
		out = append(out, p.Title)
	}
	return out
}

// TestRule_SY6_RaceLosers (OI-77; 04 SY-3, SY-6, HD-5, HI-1, HI-2): blobs that no head references sit at the
// server under the revision numbers of an item. An honest writer that lost the head race leaves one; a malicious
// co-writer stores validly signed revisions it never puts in a head and garbage under the item's current and next
// numbers, to freeze the item or to slip a revision into it. The server stores by content and replaces nothing, so
// every writer keeps writing, and readers fetch only the blobs the heads and prev name. A malicious server that
// serves a loser for a requested triple or for prev gets the response refused.
func TestRule_SY6_RaceLosers(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	mallory := f.join(t, "mallory", alice, alice)
	vault := shareWith(t, alice, logs.RoleWrite, mallory)
	mustRead(t, mallory, vault, 1)
	item := logs.NewID()
	writeSecret(t, alice, vault, item, "v0", "s0")
	_, err := mallory.e.SyncVault(n.ctx, vault)
	noErr(t, err)

	// An honest race loser: alice seals revision 1, mallory moves the head first (another item).
	lost := sealSecret(t, alice, vault, item, "alice lost")
	step, err := alice.e.NextHead(vault, alice.d.Identity(), []*items.Sealed{lost})
	noErr(t, err)
	writeSecret(t, mallory, vault, logs.NewID(), "other", "x")
	_, err = alice.e.WriteHead(n.ctx, vault, step, []*items.Sealed{lost})
	wantAny(t, "lost race", err, sync.ErrConflict)

	// The co-writer's blobs: a validly signed revision 1 without a head, garbage under revisions 0, 1 and 2. The
	// same bytes again are refused: nothing at the server is replaced.
	tr := mallory.transport()
	planted := sealSecret(t, mallory, vault, item, "planted")
	for i, b := range []sync.BlobData{{Item: item, Rev: 1, Bytes: planted.Bytes}, {Item: item, Rev: 0, Bytes: []byte{1}},
		{Item: item, Rev: 1, Bytes: []byte{2}}, {Item: item, Rev: 2, Bytes: []byte{3}}} {
		noErr(t, tr.PutBlobs(n.ctx, vault, b))
		if i == 0 {
			wantAny(t, "same bytes again", tr.PutBlobs(n.ctx, vault, b), sync.ErrConflict)
		}
	}
	if b, ok := n.back.Blob(vault, sync.BlobRef{Item: item, Rev: 1, Hash: logs.Hash(lost.Triple().Blob)}); !ok ||
		string(b) != string(lost.Bytes) {
		t.Fatal("the race loser is not stored as uploaded")
	}

	// Every writer keeps writing the item: the loser after a sync, then the co-writer.
	writeSecret(t, alice, vault, item, "v1", "s1")
	writeSecret(t, mallory, vault, item, "v2", "s2")
	writeSecret(t, alice, vault, item, "v3", "s3")
	if got := history(t, alice, vault, item); len(got) != 4 || got[0] != "v3" || got[1] != "v2" || got[2] != "v1" ||
		got[3] != "v0" {
		t.Fatalf("history %v", got)
	}

	// A device that holds no blobs fetches every accepted triple by its hash and sees no loser.
	fresh := n.attach("alice-fresh", alice.d)
	_, err = fresh.e.LoadKeyring(n.ctx, alice.d)
	noErr(t, err)
	titles := mustRead(t, fresh, vault, 3)
	for _, title := range titles {
		if title == "planted" || title == "alice lost" {
			t.Fatalf("a loser was accepted: %v", titles)
		}
	}

	// Malicious server: it serves the planted revision (validly signed, same rev and prev as the accepted
	// revision 1) for revision 1, to a device that needs the blob and to the history.
	from := sync.BlobRef{Item: item, Rev: 1, Hash: logs.Hash(planted.Triple().Blob)}
	n.srv.Add(harness.Move(harness.Sel{Op: harness.OpGetBlobs, ID: vault}, n.back, vault, from,
		sync.BlobRef{Item: item, Rev: 1}))
	_, _, err = alice.e.History(n.ctx, vault, item, items.HistoryDepth)
	wantAny(t, "history with a loser for prev", err, sync.ErrMissing)
	other := n.attach("alice-other", alice.d)
	_, err = other.e.LoadKeyring(n.ctx, alice.d)
	noErr(t, err)
	_, err = other.e.LoadVaultKeys(n.ctx, other.d, vault)
	noErr(t, err)
	noErr(t, other.e.SyncVaultLog(n.ctx, vault))
	before := other.e.State()
	_, err = other.e.SyncVault(n.ctx, vault)
	wantAny(t, "loser for a requested triple", err, sync.ErrMissing)
	unchanged(t, "loser served", before, other.e.State())
	n.srv.Reset()
	mustRead(t, other, vault, 3)
}

// TestRule_SY8_WithheldLogEnd (04 SY-8): the server serves a new head of a shared vault but withholds the end of a log
// that the head names: the vault log or its author's account log. The client fetches that log once more, as it does for
// an honest race, and then stops with the rollback alarm; it accepts nothing and does not loop.
func TestRule_SY8_WithheldLogEnd(t *testing.T) {
	f := newFamily(t)
	n, alice, bob := f.n, f.alice, f.join(t, "bob", f.alice, f.alice)
	vault := shareWith(t, alice, logs.RoleRead, bob)
	mustRead(t, bob, vault, 1)
	vaultEnd, accountEnd := alice.e.VaultLog(vault).Len(), alice.d.Log().Len()
	alice.pair("phone")
	_, err := alice.e.SyncAccount(n.ctx)
	noErr(t, err)
	noErr(t, alice.e.Grant(n.ctx, alice.d, vault, []sync.Share{{Account: acctOf(f.join(t, "carol", alice, alice)), Role: logs.RoleRead}}))
	writeSecret(t, alice, vault, logs.NewID(), "new", "s")
	for _, tc := range []struct {
		log logs.LogID
		end uint64
	}{
		{logs.LogID{Kind: logs.KindVault, ID: vault}, vaultEnd},
		{logs.LogID{Kind: logs.KindAccount, ID: acctOf(alice)}, accountEnd},
	} {
		fetches := 0
		n.srv.Add(harness.Mutation{Name: "withhold the end", Sel: harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog,
			Kind: tc.log.Kind, ID: tc.log.ID}, Edit: func(_ harness.Call, p *harness.Payload) {
			fetches++
			p.Bytes = slices.DeleteFunc(p.Bytes, func(b []byte) bool {
				e, err := logs.Decode(b)
				return err == nil && e.Seq >= tc.end
			})
		}})
		before := bob.e.State().Counter
		_, err := bob.e.SyncVault(n.ctx, vault)
		wantAny(t, string(tc.log.Kind), err, sync.ErrRollback)
		if fetches != 2 || bob.e.State().Counter != before || len(bob.e.VaultState(vault).Triples()) != 1 {
			t.Fatalf("%s log: %d fetches, %d items", tc.log.Kind, fetches, len(bob.e.VaultState(vault).Triples()))
		}
		n.srv.Reset()
	}
	mustRead(t, bob, vault, 2)
}

// TestRule_SY9_AcknowledgedWrites: a server that acknowledges writes and does not keep them. No operation is reported as
// done, no member loses access on paper only, and the same operation works on the honest server.
func TestRule_SY9_AcknowledgedWrites(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob, carol := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)
	vault := shareWith(t, alice, logs.RoleWrite, bob)
	mustRead(t, bob, vault, 1)
	mustRead(t, alice, vault, 1)
	phone := alice.pair("phone")
	_, err := alice.e.SyncAccount(n.ctx)
	noErr(t, err)
	drop := func(op harness.Op) {
		n.srv.Reset()
		n.srv.Add(harness.DropAll(harness.Sel{Clients: []string{"alice"}, Op: op}))
	}
	revoke := func() error { _, err := alice.e.Revoke(n.ctx, alice.d, vault, []logs.ID{acctOf(bob)}); return err }
	head := func() error {
		st, err := alice.e.NextHead(vault, alice.d.Identity(), nil)
		noErr(t, err)
		_, err = alice.e.WriteHead(n.ctx, vault, st, nil)
		return err
	}
	remove := func() error {
		out, err := alice.d.RemoveAndRotate(logs.ReasonRemoval, alice.e.VaultLog(alice.vault), phone.d.Authority())
		noErr(t, err)
		if err := alice.e.Publish(n.ctx, out); err != nil {
			noErr(t, alice.d.Discard())
			return err
		}
		return nil
	}
	grant := func() error {
		return alice.e.Grant(n.ctx, alice.d, vault, []sync.Share{{Account: acctOf(carol), Role: logs.RoleRead}})
	}
	for _, tc := range []struct {
		name string
		drop harness.Op
		op   func() error
	}{
		{"head", harness.OpPutHead, head},
		{"grant", harness.OpAppendLog, grant},
		{"device", harness.OpAppendLog, remove},
		{"revoke", harness.OpAppendLog, revoke},
		{"wrap", harness.OpPutEnvelope, revoke},
	} {
		drop(tc.drop)
		wantAny(t, tc.name, tc.op(), sync.ErrNotStored)
		mustRead(t, bob, vault, 1) // the server's mirror and the log still agree
	}
	n.srv.Reset()
	// The removals that did not land had taken bob's right to write at the server. Alice's next run gives it back (05 RV-9).
	if role := n.back.Role(vault, acctOf(bob)); role != "read" {
		t.Fatalf("bob's role at the server is %q", role)
	}
	_, err = alice.e.Resume(n.ctx)
	noErr(t, err)
	// Another writer's head stands at the position, and the chain goes on after it.
	replaced := false
	n.srv.Add(harness.Mutation{Name: "replace the head", Sel: harness.Sel{Clients: []string{"alice"}, Op: harness.OpPutHead},
		Edit: func(_ harness.Call, p *harness.Payload) {
			if !replaced {
				replaced, p.Bytes = true, nil
				writeSecret(t, bob, vault, logs.NewID(), "one", "s")
				writeSecret(t, bob, vault, logs.NewID(), "two", "s")
			}
		}})
	wantAny(t, "replaced head", head(), sync.ErrNotStored)
	n.srv.Reset()
	for _, op := range []func() error{head, grant, remove, revoke} {
		noErr(t, op())
	}
	if _, err := readVault(bob, vault); err == nil {
		t.Fatal("bob still reads the vault")
	}
}
