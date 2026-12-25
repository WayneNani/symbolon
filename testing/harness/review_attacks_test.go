package harness_test

// Findings of the log review of 2026-12-21 against a malicious server (spec/06 rows "A machine takes over the id of
// a revoked account" and "Alternative anchor by an unrelated entry"): a vault admin with the server reuses a revoked
// account's principal id for a machine (S1), and a removed authority of a self-demoted writer, with the server,
// places a head before the demotion and waits for any entry of another admin (S2).

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// lastVaultEntry returns the last entry of x's validated copy of a vault log after syncing it.
func lastVaultEntry(t *testing.T, x *device, vault logs.ID) *logs.Entry {
	t.Helper()
	noErr(t, x.e.SyncVaultLog(x.n.ctx, vault))
	v := x.e.VaultLog(vault)
	e, _ := v.Entry(v.Len() - 1)
	return e
}

// appendAs appends an entry signed by x's current identity to a vault log through the server, without the client's
// own checks (a malicious admin's client, or an honest one through AppendVault when check is true).
func appendAs(t *testing.T, x *device, vault logs.ID, typ string, body any, check bool) {
	t.Helper()
	en := vaultEntryBy(t, vault, lastVaultEntry(t, x, vault), x, typ, body)
	if check {
		noErr(t, x.e.AppendVault(x.n.ctx, vault, []*logs.Entry{en}))
		return
	}
	noErr(t, x.n.back.Session(acctOf(x)).AppendLog(bgCtx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev,
		Hash: en.Hash(), Bytes: en.Encode()}))
}

// TestRule_VL3_MachineTakesAccountID (03 VL-3, SR-5; review finding S1): bob wrote a head that carol has not seen
// yet; alice revokes bob and then, as a malicious admin with the server, grants a machine under bob's principal id.
// Carol's replay rejects the grant (logs.ErrMalformed, VL-3) instead of crashing when she checks bob's head at its old
// position (a nil account reference in SR-5).
func TestRule_VL3_MachineTakesAccountID(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob, carol := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)
	vault := shareWith(t, alice, logs.RoleWrite, bob, carol)
	mustRead(t, carol, vault, 1)
	mustRead(t, bob, vault, 1)
	writeSecret(t, bob, vault, logs.NewID(), "BOB", "written by bob")
	_, err := alice.e.Revoke(n.ctx, alice.d, vault, []logs.ID{acctOf(bob)})
	noErr(t, err)
	id := acctOf(bob)
	appendAs(t, alice, vault, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Machine: &id},
		Bundle: logs.KeyOf(bob.d.Identity().Bundle()), Role: logs.RoleRead, Epoch: 1, Envelope: logs.Hash{1}}, false)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("client crashed: %v", r)
		}
	}()
	if _, err := readVault(carol, vault); !errors.Is(err, logs.ErrMalformed) {
		t.Fatalf("carol: %v", err)
	}
}

// forgeOldHead stores a head by bob's superseded identity id, at his account position ref and a vault-log position
// before it, at the end of the chain that bob accepted: what a removed authority with his old identity can write with
// the server.
func forgeOldHead(t *testing.T, bob *device, vault logs.ID, id *crypto.AuthorityKeys, ref logs.LogRef, at items.LogRef) logs.HeadBinding {
	t.Helper()
	cur, _ := bob.e.VaultState(vault).Head()
	prev := cur.Hash
	author := bob.e.Author()
	author.Ref = items.LogRef{Seq: ref.Seq, Hash: items.Hash(ref.Hash)}
	h := items.Head{V: 1, Vault: items.ID(vault), Seq: cur.Seq + 1, Prev: &prev, VaultLog: at, Author: author,
		Items: items.ItemsHash(bob.e.VaultState(vault).Triples())}
	sh := itemsSignHead(t, id, h)
	dec, err := items.DecodeSignedHead(sh)
	noErr(t, err)
	rec := sync.HeadRecord{Head: sh, Changes: []items.Triple{}}
	noErr(t, bob.n.back.Session(acctOf(bob)).PutHead(bgCtx, vault, sync.HeadAppend{Seq: h.Seq, Prev: (*logs.Hash)(&prev),
		Hash: logs.Hash(dec.HeadHash), Record: rec.Encode()}))
	return logs.BindHead(logs.HeadRef{Seq: h.Seq, Hash: logs.Hash(dec.HeadHash)})
}

// TestRule_HD3_UnrelatedEntryNoAnchor (04 HD-3, 03 AN-1, OI-26; review finding S2): bob, a vault admin, rotates his
// account. A removed authority holding bob's old identity, with the server, writes a head at a vault-log position
// before the rotation. Bob demotes himself to read with a client that names this head unchecked. Alice's sync waits for
// its anchor (logs.ErrAnchorPending); an unrelated entry of alice (an empty anchor) does not anchor it, only a release
// of bob (AN-4) does.
func TestRule_HD3_UnrelatedEntryNoAnchor(t *testing.T) {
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
	forgeOldHead(t, bob, vault, oldID, oldRef, before)
	appendAs(t, bob, vault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acctOf(bob), Role: logs.RoleRead,
		Head: servedEnd(t, bob.transport(), vault)}, false)
	if _, err := readVault(alice, vault); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("before any entry: %v", err)
	}

	appendAs(t, alice, vault, logs.TypeAnchor, logs.AnchorBody{}, true)
	if _, err := readVault(alice, vault); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("after an unrelated entry: %v", err)
	}
	appendAs(t, alice, vault, logs.TypeAnchor, logs.VaultAnchorBody{Release: []logs.ID{acctOf(bob)},
		Head: servedEnd(t, alice.transport(), vault)}, true)
	mustRead(t, alice, vault, 1)
}
