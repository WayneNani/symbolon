package harness_test

// Release of accounts that cannot anchor a vault log (spec/03 AN-4, 04 HD-3, 05 RV-2b, OI-297): a vault admin that
// set its own role to read and then rotated left the vault log waiting for an anchor it may not append, and a removed
// authority of a self-demoted admin, with the server, left a head waiting for an anchor its account cannot write.

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// selfDemotedVault: alice owns a shared vault in which carol is admin and bob, made admin, wrote an item, set his own
// role to read and rotated. The vault log waits for bob's anchor for everyone.
func selfDemotedVault(t *testing.T) (*family, logs.ID, *device, *device) {
	t.Helper()
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob, carol := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)
	vault := shareWith(t, alice, logs.RoleWrite, bob, carol)
	for _, x := range []*device{bob, carol} {
		appendAs(t, alice, vault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acctOf(x), Role: logs.RoleAdmin}, true)
		n.back.SetRole(vault, acctOf(x), memserver.RoleAdmin)
	}
	mustRead(t, carol, vault, 1)
	mustRead(t, bob, vault, 1)
	writeSecret(t, bob, vault, logs.NewID(), "BOB", "written by bob")
	appendAs(t, bob, vault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acctOf(bob), Role: logs.RoleRead}, true)
	rotateAccount(t, bob)
	bob.reopen()
	return f, vault, bob, carol
}

// appendVaultEntry appends a vault-log entry as the server would, on the log it holds: any bytes, signed by id at
// account position ref.
func appendVaultEntry(t *testing.T, n *net, vault logs.ID, typ string, body any, id *crypto.AuthorityKeys,
	account logs.ID, ref logs.LogRef) {
	t.Helper()
	raw := n.back.Log(logs.LogID{Kind: logs.KindVault, ID: vault})
	last, err := logs.Decode(raw[len(raw)-1])
	noErr(t, err)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: account, Ref: ref}}})
	noErr(t, err)
	en = en.Sign(id)
	noErr(t, n.back.Session(account).AppendLog(bgCtx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(),
		Bytes: en.Encode()}))
}

// vaultLen returns the number of entries the server holds for a vault log.
func vaultLen(n *net, vault logs.ID) int {
	return len(n.back.Log(logs.LogID{Kind: logs.KindVault, ID: vault}))
}

// TestRule_AN4_ReleaseWithheld (03 AN-4, 05 RV-2b): bob and carol gave up their admin role and rotated. The server shows
// carol's rotation only after alice saw the list with bob alone. The vault log and the head chain are the same as before,
// but the release would cover carol as well: alice's client signs nothing and shows the list again.
func TestRule_AN4_ReleaseWithheld(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	members := []*device{f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)}
	vault := shareWith(t, alice, logs.RoleAdmin, members...)
	for i, x := range members {
		mustRead(t, x, vault, 1+i)
		writeSecret(t, x, vault, logs.NewID(), "ITEM", "by a later reader")
		appendAs(t, x, vault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acctOf(x), Role: logs.RoleRead,
			Head: servedEnd(t, x.transport(), vault)}, true)
	}
	carol := logs.LogID{Kind: logs.KindAccount, ID: acctOf(members[1])}
	known := len(n.back.Log(carol))
	for _, x := range members {
		rotateAccount(t, x)
	}
	hidden := len(n.back.Log(carol)) - known
	n.srv.Add(harness.Mutation{Name: "WithheldRotation", Sel: harness.Sel{Clients: []string{"alice"}, Op: harness.OpGetLog,
		ID: carol.ID}, Edit: func(_ harness.Call, p *harness.Payload) { p.Bytes = p.Bytes[:max(0, len(p.Bytes)-hidden)] }})
	shown, err := alice.e.ReleasableVault(n.ctx, vault)
	noErr(t, err)
	if !slices.Equal(shown.Accounts(), []logs.ID{acctOf(members[0])}) {
		t.Fatalf("shown %+v %+v", shown.Objects, shown.Heads)
	}
	n.srv.Reset()
	before := vaultLen(n, vault)
	if _, err := alice.e.ReleaseVault(n.ctx, alice.d, vault, shown); !errors.Is(err, sync.ErrConflict) || vaultLen(n, vault) != before {
		t.Fatalf("released what was not shown: %v", err)
	}
	again, err := alice.e.ReleasableVault(n.ctx, vault)
	noErr(t, err)
	if again.Mark != shown.Mark || len(again.Accounts()) != 2 {
		t.Fatalf("shown again %+v %+v", again.Objects, again.Heads)
	}
	_, err = alice.e.ReleaseVault(n.ctx, alice.d, vault, again)
	noErr(t, err)
	mustRead(t, alice, vault, 3)
}

// TestRule_AN4_VaultRelease (03 AN-4, AN-1, SR-4, 04 HD-3; 05 RV-2b; OI-297): the stuck vault log is released by an
// admin and the release path gives nobody power: the demoted account cannot release itself (its client refuses, and an
// entry the server stores for it stops every verifier with logs.ErrUnauthorised), an admin cannot be released, a
// release cannot be repeated, and a release the server appends with a removed authority of an admin leaves the log
// waiting: the obligations pass to that admin, whose client refuses to anchor over the stale entry. A head that a
// removed authority of a self-demoted admin placed with the server is shown with its position and accepted only by the
// release.
func TestRule_AN4_VaultRelease(t *testing.T) {
	t.Run("stuck log released", func(t *testing.T) {
		f, vault, bob, carol := selfDemotedVault(t)
		n, alice := f.n, f.alice
		for _, x := range []*device{alice, bob, carol} {
			if _, err := readVault(x, vault); !errors.Is(err, logs.ErrAnchorPending) {
				t.Fatalf("%s before the release: %v", x.name, err)
			}
		}
		if err := bob.e.RotateVault(n.ctx, bob.d, vault); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("bob anchors: %v", err)
		}
		r, err := carol.e.ReleasableVault(n.ctx, vault)
		noErr(t, err)
		if len(r.Objects) != 1 || r.Objects[0].Type != logs.TypeSetRole || r.Objects[0].Account != acctOf(bob) {
			t.Fatalf("shown %+v", r.Objects)
		}
		ids, err := carol.e.ReleaseVault(n.ctx, carol.d, vault, r)
		noErr(t, err)
		if !slices.Equal(ids, []logs.ID{acctOf(bob)}) {
			t.Fatalf("released %v", ids)
		}
		for _, x := range []*device{alice, bob, carol} {
			x.reopen()
			mustRead(t, x, vault, 2) // bob's item, anchored by the same release (HD-3)
			l := x.e.VaultLog(vault)
			if role, _ := l.RoleAt(acctOf(bob), l.Head()); role != logs.RoleRead {
				t.Fatalf("%s sees bob as %s", x.name, role)
			}
		}
		// Nothing is released twice.
		r, err = alice.e.ReleasableVault(n.ctx, vault)
		noErr(t, err)
		before := vaultLen(n, vault)
		if _, err := alice.e.ReleaseVault(n.ctx, alice.d, vault, r); !errors.Is(err, sync.ErrInvalid) {
			t.Fatalf("second release: %v", err)
		}
		if vaultLen(n, vault) != before {
			t.Fatal("a second release was uploaded")
		}
		// A release naming bob again, which a malicious admin's client stores, changes nothing (bob cannot anchor).
		appendAs(t, alice, vault, logs.TypeAnchor, logs.VaultAnchorBody{Release: []logs.ID{acctOf(bob)},
			Head: servedEnd(t, alice.transport(), vault)}, false)
		mustRead(t, carol, vault, 2)
	})
	t.Run("demoted account", func(t *testing.T) {
		f, vault, bob, carol := selfDemotedVault(t)
		n := f.n
		r, err := bob.e.ReleasableVault(n.ctx, vault)
		noErr(t, err)
		before := vaultLen(n, vault)
		if _, err := bob.e.ReleaseVault(n.ctx, bob.d, vault, r); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("bob releases himself: %v", err)
		}
		if vaultLen(n, vault) != before {
			t.Fatal("bob's client uploaded a release")
		}
		// The server stores bob's release anyway: every verifier refuses it (SR-4), nobody gains anything.
		appendVaultEntry(t, n, vault, logs.TypeAnchor, logs.AnchorBody{Release: []logs.ID{acctOf(bob)}}, bob.d.Identity(),
			acctOf(bob), bob.d.Log().Head())
		carol.reopen()
		if _, err := readVault(carol, vault); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("verifier of bob's release: %v", err)
		}
	})
	t.Run("admin not releasable", func(t *testing.T) {
		f, vault, _, carol := selfDemotedVault(t)
		appendVaultEntry(t, f.n, vault, logs.TypeAnchor, logs.AnchorBody{Release: []logs.ID{acctOf(f.alice)}},
			carol.d.Identity(), acctOf(carol), carol.d.Log().Head())
		f.alice.reopen()
		if _, err := readVault(f.alice, vault); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("release of an admin: %v", err)
		}
	})
	t.Run("server with a removed authority", func(t *testing.T) {
		f, vault, bob, carol := selfDemotedVault(t)
		n, alice := f.n, f.alice
		oldID, oldRef := carol.d.Identity(), carol.d.Log().Head()
		rotateAccount(t, carol)
		appendVaultEntry(t, n, vault, logs.TypeAnchor, logs.AnchorBody{Release: []logs.ID{acctOf(bob)}}, oldID,
			acctOf(carol), oldRef)
		alice.reopen()
		if _, err := readVault(alice, vault); !errors.Is(err, logs.ErrAnchorPending) {
			t.Fatalf("verifier after the stale release: %v", err)
		}
		r, err := alice.e.ReleasableVault(n.ctx, vault)
		noErr(t, err)
		if len(r.Objects) != 0 {
			t.Fatalf("bob's objects now wait for carol, who can anchor: %+v", r.Objects)
		}
		if err := carol.e.RotateVault(n.ctx, carol.d, vault); !errors.Is(err, logs.ErrStaleIdentity) {
			t.Fatalf("carol anchors over the stale release: %v", err)
		}
	})
	t.Run("forged head released", func(t *testing.T) {
		// Review finding S2: bob rotated, then demoted himself (with his new identity); a removed authority with his
		// old identity and the server writes a head at a position before the demotion.
		f := newFamily(t)
		n, alice := f.n, f.alice
		bob := f.join(t, "bob", alice, alice)
		vault := shareWith(t, alice, logs.RoleWrite, bob)
		appendAs(t, alice, vault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acctOf(bob), Role: logs.RoleAdmin}, true)
		n.back.SetRole(vault, acctOf(bob), memserver.RoleAdmin)
		mustRead(t, bob, vault, 1)
		mustRead(t, alice, vault, 1)
		oldID, oldRef := bob.d.Identity(), bob.d.Log().Head()
		before, _ := bob.e.Position(vault)
		rotateAccount(t, bob)
		appendAs(t, bob, vault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acctOf(bob), Role: logs.RoleRead}, true)
		mustRead(t, alice, vault, 1)
		n.back.SetRole(vault, acctOf(bob), memserver.RoleWrite) // the server still takes bob's heads
		cur, _ := bob.e.VaultState(vault).Head()
		prev := cur.Hash
		author := bob.e.Author()
		author.Ref = items.LogRef{Seq: oldRef.Seq, Hash: items.Hash(oldRef.Hash)}
		h := items.Head{V: 1, Vault: items.ID(vault), Seq: cur.Seq + 1, Prev: &prev, VaultLog: before, Author: author,
			Items: items.ItemsHash(bob.e.VaultState(vault).Triples())}
		sh := itemsSignHead(t, oldID, h)
		dec, err := items.DecodeSignedHead(sh)
		noErr(t, err)
		rec := sync.HeadRecord{Head: sh, Changes: []items.Triple{}}
		noErr(t, n.back.Session(acctOf(bob)).PutHead(bgCtx, vault, sync.HeadAppend{Seq: h.Seq, Prev: (*logs.Hash)(&prev),
			Hash: logs.Hash(dec.HeadHash), Record: rec.Encode()}))
		if _, err := readVault(alice, vault); !errors.Is(err, logs.ErrAnchorPending) {
			t.Fatalf("before the release: %v", err)
		}
		r, err := alice.e.ReleasableVault(n.ctx, vault)
		noErr(t, err)
		if len(r.Objects) != 0 || len(r.Heads) != 1 || r.Heads[0].Account != acctOf(bob) || r.Heads[0].Seq != h.Seq ||
			r.Mark.Head != logs.BindHead(logs.HeadRef{Seq: h.Seq, Hash: logs.Hash(dec.HeadHash)}) {
			t.Fatalf("shown %+v %+v %+v", r.Objects, r.Heads, r.Mark)
		}
		// bob cannot release himself, also not for a head.
		if _, err := bob.e.ReleaseVault(n.ctx, bob.d, vault, r); err == nil {
			t.Fatal("bob released himself")
		}
		_, err = alice.e.ReleaseVault(n.ctx, alice.d, vault, r)
		noErr(t, err)
		mustRead(t, alice, vault, 1) // the forged head changes no item; it is accepted (AN-4 residual)
	})
}
