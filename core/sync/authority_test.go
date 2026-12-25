package sync_test

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestAlternativeAnchor (OI-26, AN-1): a head signed with an identity that a later rotate superseded is accepted
// once a later vault-log entry by another principal removes the author's write; entries that do not remove it, or
// that the author signed itself, do not anchor.
func TestAlternativeAnchor(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	item := logs.NewID()
	b.writeIn(v.id, item, login("by bob, epoch 0 identity"))
	// Bob rotates his account identity; alice has not seen bob's head yet.
	ok(t, b.e.SyncVaultLog(w.ctx, b.vault))
	out, err := b.d.Rotate(logs.ReasonScheduled, b.e.VaultLog(b.vault))
	ok(t, err)
	ok(t, b.e.Publish(w.ctx, out))
	// An entry by alice that leaves bob's write in place does not anchor bob's head.
	v.appendTo(t, a, logs.TypeAnchor, logs.AnchorBody{})
	before, _ := a.e.VaultState(v.id).Head()
	_, err = a.e.SyncVault(w.ctx, v.id)
	want(t, err, logs.ErrAnchorPending)
	if after, _ := a.e.VaultState(v.id).Head(); after != before {
		t.Fatal("an unanchored head was accepted")
	}
	// Alice takes bob's write away: the removal by another principal anchors the head (AN-1).
	v.appendTo(t, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: b.d.Log().Account(), Role: logs.RoleRead,
		Head: served(t, w, v.id)})
	revs, err := a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	if len(revs) != 1 || revs[0].Header.Item != items.ID(item) {
		t.Fatalf("revisions %+v", revs)
	}

	// Alice writes, rotates and anchors the vault log herself: her own entry does not anchor her old head for
	// another verifier (bob), only a later head of hers would.
	a.writeIn(v.id, logs.NewID(), login("by alice, epoch 0 identity"))
	ok(t, a.e.SyncVaultLog(w.ctx, a.vault))
	out, err = a.d.Rotate(logs.ReasonScheduled, a.e.VaultLog(a.vault))
	ok(t, err)
	ok(t, a.e.Publish(w.ctx, out))
	v.appendTo(t, a, logs.TypeAnchor, logs.AnchorBody{})
	_, err = b.e.SyncVault(w.ctx, v.id)
	want(t, err, logs.ErrAnchorPending)
	_, err = a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	a.writeIn(v.id, logs.NewID(), login("by alice, epoch 1 identity"))
	_, err = b.e.SyncVault(w.ctx, v.id)
	ok(t, err)
}

func TestKeyring(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	k := sync.NewKeyring()
	if _, err := k.TK(items.ID(v.id), 0); err == nil {
		t.Fatal("empty keyring returned a key")
	}
	vl := b.e.VaultLog(v.id)
	want(t, k.Add(vl, 0, bytes.Repeat([]byte{1}, 32)), logs.ErrTKCommit)
	ok(t, k.Add(vl, 0, v.tk))
	ok(t, k.Add(vl, 0, v.tk))
	if tk, err := k.TK(items.ID(v.id), 0); err != nil || !bytes.Equal(tk, v.tk) {
		t.Fatal(err)
	}
	// An envelope signed by bob (not the signer of the grant) is rejected (SC-6, R11).
	payload, err := cbor.Marshal(logs.TKPayload{First: 0, TKs: [][]byte{v.tk}})
	ok(t, err)
	env, err := crypto.SCSeal(b.d.Identity(), b.d.Identity().Bundle(), logs.TKContextBytes(v.id, 0, b.d.Log().Account()), payload)
	ok(t, err)
	want(t, k.AddEnvelope(vl, b.d.Identity(), b.d.Log().Account(), v.entries[1].Hash(), env), logs.ErrEnvelope)
}
