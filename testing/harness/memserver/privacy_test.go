package memserver_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestDeleteAccount mirrors the deletion rules of server/ (spec/05 §15.1): blockers, the handle check, what goes
// and what stays.
func TestDeleteAccount(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a, b := logs.ID{1}, logs.ID{2}
	s.SetHandle(a, "alice")
	s.SetHandle(b, "bob")
	sa, sb := s.Session(a), s.Session(b)
	shared, personal, org := logs.ID{8}, logs.ID{9}, logs.ID{7}
	h0 := logs.Hash{1}
	for _, v := range []logs.ID{shared, personal} {
		is(t, "create", sa.CreateVault(ctx, v), nil)
		is(t, "genesis", sa.AppendLog(ctx, logs.LogID{Kind: logs.KindVault, ID: v}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
		is(t, "blob", sa.PutBlob(ctx, v, sync.BlobData{Item: v, Bytes: []byte{1}}), nil)
	}
	is(t, "account genesis", sa.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: a}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	s.SetRole(shared, b, memserver.RoleRead)
	is(t, "org", sa.CreateOrg(ctx, org), nil)
	if _, err := sb.GetBlobs(ctx, shared, []sync.BlobRef{{Item: shared, Hash: sync.Hash(crypto.Hash([]byte{1}))}}); err != nil {
		t.Fatal(err)
	}

	blockers, err := sa.DeleteAccount(ctx, "alice")
	is(t, "blocked", err, memserver.ErrBlocked)
	if len(blockers) != 1 || blockers[0].Org || blockers[0].ID != shared || blockers[0].Members != 1 {
		t.Fatalf("blockers %+v", blockers)
	}
	_, _, err = sb.VaultAudit(ctx, shared, 0, 10)
	is(t, "audit by a reader", err, sync.ErrForbidden)
	recs, more, err := sa.VaultAudit(ctx, shared, 0, 10)
	if err != nil || len(recs) != 1 || more || recs[0].Account != b || recs[0].Kind != "item" {
		t.Fatalf("audit %+v %v %v", recs, more, err)
	}

	s.SetRole(shared, b, memserver.RoleAdmin)
	if len(sa.DeletionBlockers(ctx)) != 0 {
		t.Fatal("blockers after the handover")
	}
	_, err = sa.DeleteAccount(ctx, "bob")
	is(t, "other handle", err, sync.ErrForbidden)
	if _, err := sa.DeleteAccount(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	_, err = sa.DeleteAccount(ctx, "alice")
	is(t, "twice", err, sync.ErrForbidden)
	if !s.Deleted(a) || s.Deleted(b) {
		t.Fatal("Deleted")
	}
	if got, err := sb.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: a}, 0); err != nil || len(got) != 1 {
		t.Fatalf("bob reads alice's log: %d %v", len(got), err)
	}
	if _, err := sb.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: personal}, 0); err != nil {
		t.Fatalf("personal vault: %v", err) // gone: reads as empty
	}
	if s.Log(logs.LogID{Kind: logs.KindVault, ID: personal}) != nil {
		t.Fatal("personal vault log kept")
	}
	recs, _, err = sb.VaultAudit(ctx, shared, recs[0].Cursor+1, 10)
	if err != nil || len(recs) != 1 {
		t.Fatalf("audit before a cursor %+v %v", recs, err)
	}
	recs, more, err = sb.VaultAudit(ctx, shared, 0, 0)
	if err != nil || len(recs) != 0 || !more {
		t.Fatalf("audit page of 0 %+v %v %v", recs, more, err)
	}

	// Carol leaves nothing behind: her account log goes too.
	c := logs.ID{3}
	s.SetHandle(c, "carol")
	sc := s.Session(c)
	is(t, "carol genesis", sc.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: c}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	if _, err := sc.DeleteAccount(ctx, "carol"); err != nil {
		t.Fatal(err)
	}
	if s.Log(logs.LogID{Kind: logs.KindAccount, ID: c}) != nil {
		t.Fatal("carol's account log kept")
	}
}

// TestExportServerData: JSON with the caller's handle, memberships and access records.
func TestExportServerData(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a := logs.ID{1}
	s.SetHandle(a, "alice")
	sa := s.Session(a)
	is(t, "create", sa.CreateVault(ctx, logs.ID{9}), nil)
	is(t, "org", sa.CreateOrg(ctx, logs.ID{7}), nil)
	if _, err := sa.PutEnvelope(ctx, sync.Envelope{ID: logs.ID{5}, Recipient: []byte{1}, Payload: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := sa.GetEnvelopes(ctx, []byte{1}, 0); err != nil {
		t.Fatal(err)
	}
	doc, err := sa.ExportServerData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Format  string            `json:"format"`
		Account map[string]string `json:"account"`
		Vaults  []any             `json:"vault_memberships"`
		Orgs    []any             `json:"org_memberships"`
		Access  struct {
			Records []memserver.AccessRecord `json:"records"`
		} `json:"access"`
	}
	if err := json.Unmarshal(doc, &got); err != nil || got.Format != "symbolon-server-export" ||
		got.Account["handle"] != "alice" || len(got.Vaults) != 1 || len(got.Orgs) != 1 || len(got.Access.Records) != 1 {
		t.Fatalf("export %s %v", doc, err)
	}
	if len(s.Access()) != 1 {
		t.Fatal("Access")
	}
}

// TestDeleteFormerMember: an account that was removed from a vault before its deletion keeps its account log (the
// vault log still names it in the grant, VL-3), and the remaining members read it; a clone keeps the deletion.
func TestDeleteFormerMember(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a, d := logs.ID{1}, logs.ID{4}
	s.SetHandle(d, "dave")
	sa, sd := s.Session(a), s.Session(d)
	v := logs.ID{9}
	is(t, "create", sa.CreateVault(ctx, v), nil)
	h0 := logs.Hash{1}
	is(t, "dave genesis", sd.AppendLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: d}, sync.Append{Seq: 0, Hash: h0, Bytes: []byte{1}}), nil)
	s.SetRole(v, d, memserver.RoleRead)
	s.SetRole(v, d, "")
	if _, err := sd.DeleteAccount(ctx, "dave"); err != nil {
		t.Fatal(err)
	}
	if got, err := sa.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: d}, 0); err != nil || len(got) != 1 {
		t.Fatalf("alice reads the former member's log: %d %v", len(got), err)
	}
	if !s.Clone().Deleted(d) {
		t.Fatal("clone lost the deletion")
	}
}

// TestFormerCoMembers mirrors migration 00011 (spec/05 SH-2a): the cut-off is the other account's log length when
// the last shared vault or admitted org membership ended, in both directions; it only grows; invitations never
// count; a deleted account's cut-offs go (AD-5 alone).
func TestFormerCoMembers(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a, b, c := logs.ID{1}, logs.ID{2}, logs.ID{3}
	s.SetHandle(b, "bob")
	sa, sb, sc := s.Session(a), s.Session(b), s.Session(c)
	heads := map[logs.ID]*logs.Hash{}
	next := byte(0)
	grow := func(sess *memserver.Session, id logs.ID, n int) {
		l := logs.LogID{Kind: logs.KindAccount, ID: id}
		have, err := sess.GetLog(ctx, l, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			next++
			h := logs.Hash{next}
			is(t, "append", sess.AppendLog(ctx, l, sync.Append{Seq: uint64(len(have) + i), Prev: heads[id], Hash: h,
				Bytes: []byte{1}}), nil)
			heads[id] = &h
		}
	}
	reads := func(what string, sess *memserver.Session, of logs.ID, want int) {
		t.Helper()
		got, err := sess.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: of}, 0)
		if want < 0 {
			is(t, what, err, sync.ErrNotFound)
			return
		}
		if err != nil || len(got) != want {
			t.Fatalf("%s: %d entries, %v; want %d", what, len(got), err, want)
		}
	}
	grow(sa, a, 1)
	grow(sb, b, 2)
	v, org := logs.ID{8}, logs.ID{7}
	is(t, "vault", sa.CreateVault(ctx, v), nil)
	is(t, "vault genesis", sa.AppendLog(ctx, logs.LogID{Kind: logs.KindVault, ID: v}, sync.Append{Hash: logs.Hash{1}, Bytes: []byte{1}}), nil)
	is(t, "org", sa.CreateOrg(ctx, org), nil)
	s.SetRole(v, b, memserver.RoleRead)
	reads("co-member", sa, b, 2)

	// Bob leaves the vault; they share no org (bob is in none): both keep a prefix.
	s.SetRole(v, b, "")
	grow(sb, b, 1)
	reads("former co-member", sa, b, 2)
	reads("bob reads alice", sb, a, 1)
	reads("carol never shared", sc, b, -1)

	// Sharing again through the org, then the admitted membership ends by becoming an invitation: the cut-off grows.
	is(t, "bob in the vault again", sa.SetVaultMember(ctx, v, b, memserver.RoleRead, 0), sync.ErrForbidden) // no org
	inviteAndRedeem(t, sa, sb, org)
	is(t, "admit bob", sa.SetOrgMember(ctx, org, b, memserver.OrgMember), nil)
	reads("shares again", sa, b, 3)
	grow(sb, b, 1)
	is(t, "an unknown role leaves bob in place", sa.SetOrgMember(ctx, org, b, "boss"), sync.ErrInvalid)
	is(t, "bob invited again", sa.SetOrgMember(ctx, org, b, memserver.OrgInvited), nil)
	grow(sb, b, 1)
	is(t, "the invited bob leaves", sa.SetOrgMember(ctx, org, b, ""), nil)
	reads("former co-member again", sa, b, 4)

	// A vault membership through SetVaultMember: carol joins the org, the vault, and leaves both.
	inviteAndRedeem(t, sa, sc, org)
	is(t, "admit carol", sa.SetOrgMember(ctx, org, c, memserver.OrgMember), nil)
	is(t, "carol in the vault", sa.SetVaultMember(ctx, v, c, memserver.RoleRead, 0), nil)
	is(t, "carol leaves the org", sa.SetOrgMember(ctx, org, c, ""), nil)
	reads("carol still shares the vault", sa, c, 0)
	is(t, "the last admin cannot leave", sa.SetVaultMember(ctx, v, a, "", 0), sync.ErrInvalid)
	is(t, "carol leaves the vault", sa.SetVaultMember(ctx, v, c, "", 0), nil)
	reads("carol, a former co-member", sa, c, 0)

	// Bob deletes his account: AD-5 alone (alice is in the org and the vault bob was in: all of his log).
	if _, err := sb.DeleteAccount(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	reads("deleted bob", sa, b, 5)
	reads("alice for the deleted bob", sb, a, -1)
}

// inviteAndRedeem lets the session joiner redeem a fresh invitation of the org that admin administers.
func inviteAndRedeem(t *testing.T, admin, joiner *memserver.Session, org logs.ID) {
	t.Helper()
	secret := []byte{byte(len(org)), 1, 2, 3}
	is(t, "invite", admin.CreateOrgInvite(context.Background(), org, logs.NewID(), sync.InviteHash(secret)), nil)
	is(t, "redeem", joiner.RedeemOrgInvite(context.Background(), org, secret), nil)
}

// TestVaultHistory mirrors migration 00012 (spec/05 SH-2b, OI-80): the members of a vault, also those that join
// later, read a former member's log up to its length when the membership ended; the cut-off only grows; strangers
// and members of other vaults read nothing; the readable prefix is the larger of SH-2a's and SH-2b's; a reader
// that leaves the vault loses it; a deleted account is governed by AD-5 alone.
func TestVaultHistory(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a, b, c, d, e, f := logs.ID{1}, logs.ID{2}, logs.ID{3}, logs.ID{4}, logs.ID{5}, logs.ID{6}
	s.SetHandle(b, "bob")
	sa, sb, sc, sd, se, sf := s.Session(a), s.Session(b), s.Session(c), s.Session(d), s.Session(e), s.Session(f)
	heads := map[logs.ID]*logs.Hash{}
	next := byte(0)
	grow := func(id logs.ID, n int) {
		sess := s.Session(id)
		l := logs.LogID{Kind: logs.KindAccount, ID: id}
		have, err := sess.GetLog(ctx, l, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			next++
			h := logs.Hash{next}
			is(t, "append", sess.AppendLog(ctx, l, sync.Append{Seq: uint64(len(have) + i), Prev: heads[id], Hash: h,
				Bytes: []byte{1}}), nil)
			heads[id] = &h
		}
	}
	reads := func(what string, sess *memserver.Session, want int) {
		t.Helper()
		got, err := sess.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: b}, 0)
		if want < 0 {
			is(t, what, err, sync.ErrNotFound)
			return
		}
		if err != nil || len(got) != want {
			t.Fatalf("%s: %d entries, %v; want %d", what, len(got), err, want)
		}
	}
	v, w, org := logs.ID{8}, logs.ID{9}, logs.ID{7}
	is(t, "vault", sa.CreateVault(ctx, v), nil)
	is(t, "vault genesis", sa.AppendLog(ctx, logs.LogID{Kind: logs.KindVault, ID: v}, sync.Append{Hash: logs.Hash{1}, Bytes: []byte{1}}), nil)
	is(t, "other vault", sa.CreateVault(ctx, w), nil)
	is(t, "org", sa.CreateOrg(ctx, org), nil)
	s.SetRole(w, e, memserver.RoleRead)
	s.SetRole(v, b, memserver.RoleRead)
	grow(b, 2)
	s.SetRole(v, b, "")
	s.SetRole(v, b, "") // not a member: nothing changes
	grow(b, 1)

	// Carol joins after bob left: she reads his log up to the end of his membership.
	s.SetRole(v, c, memserver.RoleRead)
	reads("later joiner", sc, 2)
	reads("former co-member (SH-2a)", sa, 2)
	reads("stranger", sd, -1)
	reads("member of another vault", se, -1)

	// Bob becomes a member again (the whole log) and leaves again: the cut-off moves forward.
	s.SetRole(v, b, memserver.RoleWrite)
	reads("bob a member again", sc, 3)
	grow(b, 1)
	is(t, "bob leaves through the mirror", sa.SetVaultMember(ctx, v, b, "", 0), nil)
	grow(b, 1)
	reads("cut-off moved", sc, 4)
	clone := s.CloneWithClock(func() uint64 { return 1000 })

	// Carol and bob share the org, then bob leaves it: SH-2a's cut-off is larger and wins.
	inviteAndRedeem(t, sa, sb, org)
	is(t, "admit bob", sa.SetOrgMember(ctx, org, b, memserver.OrgMember), nil)
	inviteAndRedeem(t, sa, sc, org)
	is(t, "admit carol", sa.SetOrgMember(ctx, org, c, memserver.OrgMember), nil)
	grow(b, 1)
	is(t, "bob leaves the org", sa.SetOrgMember(ctx, org, b, ""), nil)
	grow(b, 1)
	reads("the larger cut-off", sc, 6)

	// Frank joins the vault and leaves it: the vault's history goes with his membership.
	s.SetRole(v, f, memserver.RoleRead)
	reads("frank, a member", sf, 4)
	s.SetRole(v, f, "")
	reads("frank left the vault", sf, -1)
	reads("the clone keeps the vault cut-off", clone.Session(c), 4)

	// Bob deletes his account: AD-5 alone (carol is a member of a vault bob was in: all of his log).
	if _, err := sb.DeleteAccount(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	reads("deleted bob", sc, 7)
	reads("deleted bob, member of another vault", se, -1)
}
