package sync_test

// Named tests of rules that other tests covered without naming them (review note H2 of 2026-12-21).

import (
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// servedVault decodes the vault log the server holds.
func servedVault(t *testing.T, w *world, v logs.ID) []*logs.Entry {
	t.Helper()
	var out []*logs.Entry
	for _, b := range w.srv.Log(vaultID(v)) {
		e, err := logs.Decode(b)
		ok(t, err)
		out = append(out, e)
	}
	return out
}

// VL-8: a revoke is followed by the revoker's rotate in the same operation, so new revisions use the new epoch.
func TestRule_VL8_RevokeRotatesInOneOperation(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b, c)
	before := len(servedVault(t, w, v))
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	got := servedVault(t, w, v)
	if len(got) != before+2 || got[before].Type != logs.TypeRevoke || got[before+1].Type != logs.TypeRotate {
		t.Fatalf("revoke wrote %d entries", len(got)-before)
	}
	if a.e.VaultLog(v).Epoch() != 1 || a.e.VaultLog(v).RotationPending() {
		t.Fatal("epoch not rotated")
	}
	c.mustRead(t, v, 1)
	a.writeIn(v, logs.NewID(), login("after"))
	c.mustRead(t, v, 2) // carol opens the revision of epoch 1 with the TK of the rotate's envelope
}

// RV-1: the rotation's envelopes go to every principal active after the revokes except the own account, which keeps
// the new TK in its keyring; a revoked account gets none.
func TestRule_RV1_EnvelopesAfterRevoke(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b, c)
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	served := servedVault(t, w, v)
	var body logs.VaultRotateBody
	ok(t, cbor.Unmarshal(served[len(served)-1].Body, &body))
	if len(body.Envelopes) != 1 || body.Envelopes[0].Principal != acct(c) {
		t.Fatalf("rotate envelopes %+v, want carol only", body.Envelopes)
	}
	for _, e := range w.srv.Envelopes(acct(b)) {
		if e.LogSeq != nil && *e.LogSeq == served[len(served)-1].Seq {
			t.Fatal("the revoked account got the new TK")
		}
	}
	a.writeIn(v, logs.NewID(), login("epoch 1"))
	c.mustRead(t, v, 2)
	w.srv.SetRole(v, acct(b), memserver.RoleRead) // a server that keeps serving bob
	_, err = b.read(v)
	want(t, err, sync.ErrNoKey)
	a.reopen() // alice reads epoch 1 from her keyring
	a.mustRead(t, v, 2)
}

// RV-4: an entry the rules reject is validated on a scratch copy and never reaches the server.
func TestRule_RV4_NoInvalidUpload(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b)
	served, writes := len(w.srv.Log(vaultID(v))), w.srv.Writes()
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleWrite}}), logs.ErrMalformed) // VL-3
	_, err := b.e.Revoke(w.ctx, b.d, v, []logs.ID{acct(a)})
	want(t, err, logs.ErrUnauthorised)
	if len(w.srv.Log(vaultID(v))) != served || w.srv.Writes() != writes {
		t.Fatal("a rejected entry reached the server")
	}
}

// SH-4: a grant pins the recipient as tofu; an account the client validates only because it authored something is
// pinned as seen.
func TestRule_SH4_PinStates(t *testing.T) {
	f := newFam(t)
	a := f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	a.grant(t, v, logs.RoleRead, c)
	if p, _ := a.e.Pin(acct(b)); p.State != sync.PinTOFU {
		t.Fatalf("grant: %+v", p)
	}
	b.mustRead(t, v, 1)
	b.writeIn(v, logs.NewID(), login("by bob"))
	c.mustRead(t, v, 2) // carol never accepted bob: she validates his log only as an author
	if p, found := c.e.Pin(acct(b)); !found || p.State != sync.PinSeen {
		t.Fatalf("author: %+v %v", p, found)
	}
}

// TR-6: moving to the trash, restoring and purging are writes: a reader cannot do them, nor can a member removed
// from the vault; an item a removed member trashed stays in the trash until a remaining writer restores it.
func TestRule_TR6_TrashIsAWrite(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	item := logs.NewID()
	a.writeIn(v, item, login("mail"))
	a.grant(t, v, logs.RoleWrite, b)
	a.grant(t, v, logs.RoleRead, c)
	b.mustRead(t, v, 2)
	c.mustRead(t, v, 2)
	trashed := login("mail")
	trashed.Trashed = 1_700_000_000
	heads := len(w.srv.Heads(v))
	if _, err := c.tryWrite(v, item, trashed); err == nil {
		t.Fatal("a reader moved an item to the trash")
	}
	if len(w.srv.Heads(v)) != heads {
		t.Fatal("the reader's head reached the server")
	}
	b.writeIn(v, item, trashed)
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	restored := login("mail")
	heads = len(w.srv.Heads(v))
	if _, err := b.tryWrite(v, item, restored); err == nil {
		t.Fatal("a removed member restored an item")
	}
	if len(w.srv.Heads(v)) != heads {
		t.Fatal("the removed member's head reached the server")
	}
	c.mustRead(t, v, 2)
	rev, err := c.e.Open(v, item)
	ok(t, err)
	if pl, err := rev.Plain(); err != nil || !pl.InTrash() {
		t.Fatalf("not in the trash: %v", err)
	}
	a.mustRead(t, v, 2)
	a.writeIn(v, item, restored)
	c.mustRead(t, v, 2)
}
