package api_test

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// orgOf creates an org owned by c with its genesis and returns its id.
func orgOf(c *client) store.ID {
	org, _ := orgWithGenesis(c)
	return org
}

// orgWithGenesis creates an org owned by c with its genesis and returns its id and the genesis entry hash.
func orgWithGenesis(c *client) (store.ID, []byte) {
	ctx := context.Background()
	org := randID()
	must(c.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: org[:]})))
	g, h := appendEntry(0, nil)
	must(c.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: g})))
	return org, h
}

// invite lets c redeem a fresh invitation of admin's org; c is then invited, not admitted (SH-2).
func invite(admin, c *client, org store.ID) {
	ctx := context.Background()
	secret := randBytes(16)
	must(admin.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org[:], InviteId: randBytes(16),
		TokenHash: auth.OrgInviteHash(secret)})))
	must(c.share.RedeemOrgInvite(ctx, req(&symbolonv1.RedeemOrgInviteRequest{OrgId: org[:], Secret: secret})))
}

// join lets c redeem a fresh invitation of admin's org and admin admit it (role member, as after add-member).
func join(admin, c *client, org store.ID) {
	invite(admin, c, org)
	must(admin.share.SetOrgMember(context.Background(), req(&symbolonv1.SetOrgMemberRequest{OrgId: org[:],
		AccountId: c.account[:], Role: "member"})))
}

func vaultOf(c *client) store.ID {
	ctx := context.Background()
	v := randID()
	must(c.vault.CreateVault(ctx, req(&symbolonv1.CreateVaultRequest{VaultId: v[:]})))
	g, _ := appendEntry(0, nil)
	must(c.vault.AppendVaultLogEntry(ctx, req(&symbolonv1.AppendVaultLogEntryRequest{VaultId: v[:], Entry: g})))
	return v
}

func peerLog(c *client, of store.ID) error {
	_, err := c.share.GetPeerAccountLog(context.Background(), req(&symbolonv1.GetPeerAccountLogRequest{AccountId: of[:]}))
	return err
}

// peerPrefix returns how many entries of another account's log c reads and whether the server marks them as the
// prefix (a former co-member or a member of a vault the account left, SH-2a, SH-2b).
func peerPrefix(t *testing.T, c *client, of store.ID) (int, bool) {
	t.Helper()
	res := must(c.share.GetPeerAccountLog(context.Background(), req(&symbolonv1.GetPeerAccountLogRequest{AccountId: of[:]})))
	return len(res.Msg.GetEntries()), res.Msg.GetTruncated()
}

// grow appends n entries to the client's own account log after the genesis and earlier grow calls.
func (c *client) grow(t *testing.T, n int) {
	t.Helper()
	ctx := context.Background()
	res := must(c.acct.GetAccountLog(ctx, req(&symbolonv1.GetAccountLogRequest{})))
	entries := res.Msg.GetEntries()
	prev, seq := entries[len(entries)-1].GetEntryHash(), uint64(len(entries))
	for range n {
		entry, h := appendEntry(seq, prev)
		must(c.acct.AppendAccountLogEntry(ctx, req(&symbolonv1.AppendAccountLogEntryRequest{Entry: entry})))
		prev, seq = h, seq+1
	}
}

func setMember(c *client, vault, account store.ID, role string) error {
	_, err := c.share.SetVaultMember(context.Background(), req(&symbolonv1.SetVaultMemberRequest{VaultId: vault[:], LogSeq: new(uint64(0)),
		AccountId: account[:], Role: role}))
	return err
}

// TestSharingConsent: accounts see each other only through a shared org or vault, and org membership starts only
// with a redeemed invitation (the linking rule of SharingService).
func TestSharingConsent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob, carol := e.signUp("alice"), e.signUp("bob"), e.signUp("carol")
	vault := vaultOf(alice)

	expect(t, "alice reads bob before any link", peerLog(alice, bob.account), connect.CodeNotFound)
	expect(t, "alice reads her own log", peerLog(alice, alice.account), 0)
	expect(t, "alice adds a stranger to her vault", setMember(alice, vault, bob.account, "read"), connect.CodePermissionDenied)
	expect(t, "unknown account", peerLog(alice, randID()), connect.CodeNotFound)

	org, genesis := orgWithGenesis(alice)
	next, _ := appendEntry(1, genesis)
	must(alice.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: next})))
	orgLog := func(c *client) (int, error) {
		res, err := c.share.GetOrgLog(ctx, req(&symbolonv1.GetOrgLogRequest{OrgId: org[:]}))
		if err != nil {
			return 0, err
		}
		return len(res.Msg.GetEntries()), nil
	}
	expect(t, "bob reads the org log before joining", func() error {
		_, err := bob.share.GetOrgLog(ctx, req(&symbolonv1.GetOrgLogRequest{OrgId: org[:]}))
		return err
	}(), connect.CodePermissionDenied)
	_, err := bob.share.RedeemOrgInvite(ctx, req(&symbolonv1.RedeemOrgInviteRequest{OrgId: org[:], Secret: randBytes(16)}))
	expect(t, "redeem with a wrong secret", err, connect.CodeNotFound)

	secret := randBytes(16)
	must(alice.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org[:], InviteId: randBytes(16),
		TokenHash: auth.OrgInviteHash(secret)})))
	inv := must(alice.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))).Msg.GetInvites()
	if len(inv) != 1 || len(inv[0].GetRedeemedBy()) != 0 {
		t.Fatalf("open invitations: %v", inv)
	}
	must(bob.share.RedeemOrgInvite(ctx, req(&symbolonv1.RedeemOrgInviteRequest{OrgId: org[:], Secret: secret})))
	_, err = carol.share.RedeemOrgInvite(ctx, req(&symbolonv1.RedeemOrgInviteRequest{OrgId: org[:], Secret: secret}))
	expect(t, "redeem twice", err, connect.CodeNotFound)
	inv = must(alice.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))).Msg.GetInvites()
	if len(inv) != 1 || store.ID(inv[0].GetRedeemedBy()) != bob.account {
		t.Fatalf("redeemed invitation: %v", inv)
	}
	if got := must(bob.share.ListOrgInvites(ctx, req(&symbolonv1.ListOrgInvitesRequest{OrgId: org[:]}))).Msg.GetInvites(); len(got) != 0 {
		t.Fatalf("a member sees the invitations: %v", got)
	}

	// Invited, not admitted (SH-2, OI-44): bob reads the genesis of the org log and its author, the owner; the owner
	// reads bob (to compare his safety number); bob is linked to no admitted member and cannot be added to a vault.
	dave := e.signUp("dave")
	join(alice, dave, org)
	orgs := must(bob.share.ListOrgs(ctx, req(&symbolonv1.ListOrgsRequest{}))).Msg.GetOrgs()
	if len(orgs) != 1 || store.ID(orgs[0].GetId()) != org || orgs[0].GetRole() != "invited" {
		t.Fatalf("bob's orgs: %v", orgs)
	}
	if n, err := orgLog(bob); err != nil || n != 1 {
		t.Fatalf("an invited account reads %d org entries (%v), want the genesis only", n, err)
	}
	expect(t, "alice reads the invited bob", peerLog(alice, bob.account), 0)
	expect(t, "invited bob reads the owner (genesis author)", peerLog(bob, alice.account), 0)
	expect(t, "invited bob reads the member dave", peerLog(bob, dave.account), connect.CodeNotFound)
	expect(t, "member dave reads the invited bob", peerLog(dave, bob.account), connect.CodeNotFound)
	expect(t, "alice adds the invited bob to her vault", setMember(alice, vault, bob.account, "read"), connect.CodePermissionDenied)
	expect(t, "carol still reads nobody", peerLog(carol, alice.account), connect.CodeNotFound)

	// Admitted (role member, after add-member): the whole org log and the other members.
	must(alice.share.SetOrgMember(ctx, req(&symbolonv1.SetOrgMemberRequest{OrgId: org[:], AccountId: bob.account[:],
		Role: "member"})))
	expect(t, "alice reads bob after he joined", peerLog(alice, bob.account), 0)
	expect(t, "bob reads alice", peerLog(bob, alice.account), 0)
	expect(t, "bob reads dave", peerLog(bob, dave.account), 0)
	if n, err := orgLog(bob); err != nil || n != 2 {
		t.Fatalf("a member reads %d org entries (%v)", n, err)
	}

	// Members cannot append to the org log (only server-side owners and admins).
	g, _ := appendEntry(1, randBytes(32))
	_, err = bob.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: g}))
	expect(t, "a member appends", err, connect.CodePermissionDenied)

	// Now alice may add bob to her vault; bob then sees the vault, the vault co-membership keeps the link.
	if err := setMember(alice, vault, bob.account, "read"); err != nil {
		t.Fatal(err)
	}
	vaults := must(bob.share.ListVaults(ctx, req(&symbolonv1.ListVaultsRequest{}))).Msg.GetVaults()
	if len(vaults) != 1 || store.ID(vaults[0].GetId()) != vault || vaults[0].GetRole() != "read" {
		t.Fatalf("bob's vaults: %v", vaults)
	}
	expect(t, "a reader changes roles", setMember(bob, vault, bob.account, "admin"), connect.CodePermissionDenied)
	expect(t, "the last admin leaves", setMember(alice, vault, alice.account, ""), connect.CodeInvalidArgument)
	expect(t, "promote bob", setMember(alice, vault, bob.account, "admin"), 0)
	expect(t, "alice leaves, bob stays admin", setMember(bob, vault, alice.account, ""), 0)
	expect(t, "alice is no admin any more", setMember(alice, vault, bob.account, ""), connect.CodePermissionDenied)

	// Org roles: only current members change; an owner remains.
	set := func(c *client, account store.ID, role string) error {
		_, err := c.share.SetOrgMember(ctx, req(&symbolonv1.SetOrgMemberRequest{OrgId: org[:], AccountId: account[:], Role: role}))
		return err
	}
	expect(t, "carol is no member", set(alice, carol.account, "member"), connect.CodeNotFound)
	expect(t, "bob is no admin", set(bob, bob.account, "owner"), connect.CodePermissionDenied)
	expect(t, "the last owner leaves", set(alice, alice.account, ""), connect.CodeInvalidArgument)
	expect(t, "an unknown role", set(alice, bob.account, "boss"), connect.CodeInvalidArgument)
	// A group manager appends to the org log (OL-3, OI-43) but does not change the mirror.
	expect(t, "make bob a manager", set(alice, bob.account, "manager"), 0)
	g, _ = appendEntry(2, randBytes(32))
	_, err = bob.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: g}))
	expect(t, "a manager appends with a wrong prev", err, connect.CodeFailedPrecondition)
	expect(t, "a manager changes the mirror", set(bob, dave.account, "admin"), connect.CodePermissionDenied)
	expect(t, "make bob admin", set(alice, bob.account, "admin"), 0)
	g, _ = appendEntry(2, randBytes(32))
	_, err = bob.share.AppendOrgLogEntry(ctx, req(&symbolonv1.AppendOrgLogEntryRequest{OrgId: org[:], Entry: g}))
	expect(t, "an admin appends with a wrong prev", err, connect.CodeFailedPrecondition)
	bob.grow(t, 1)
	expect(t, "remove bob", set(alice, bob.account, ""), 0)
	// Alice left the vault and bob the org: no link remains. They keep reading each other's log up to this moment
	// (former co-members, SH-2a), and nothing written later.
	bob.grow(t, 2)
	if n, truncated := peerPrefix(t, alice, bob.account); n != 2 || !truncated {
		t.Fatalf("alice reads %d entries of bob's log (truncated %v), want the prefix of 2", n, truncated)
	}
	alice.grow(t, 1)
	if n, truncated := peerPrefix(t, bob, alice.account); n != 2 || truncated {
		t.Fatalf("bob reads %d entries of alice's log (truncated %v), want all: she authored his vault's log", n, truncated)
	}
	if n, truncated := peerPrefix(t, dave, bob.account); n != 2 || !truncated {
		t.Fatalf("dave (shared only the org with bob) reads %d entries (truncated %v), want the prefix of 2", n, truncated)
	}
	expect(t, "carol never shared anything with bob", peerLog(carol, bob.account), connect.CodeNotFound)
}

// TestSharingEnvelopes: TK envelopes go to member accounts of a vault and are read only by their recipient.
func TestSharingEnvelopes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob, carol := e.signUp("alice"), e.signUp("bob"), e.signUp("carol")
	org := orgOf(alice)
	join(alice, bob, org)
	join(alice, carol, org)
	vault := vaultOf(alice)
	put := func(to store.ID, payload string) error {
		_, err := alice.share.PutVaultEnvelope(ctx, req(&symbolonv1.PutVaultEnvelopeRequest{VaultId: vault[:], AccountId: to[:],
			EnvelopeId: randBytes(16), LogSeq: 1, Payload: []byte(payload)}))
		return err
	}
	expect(t, "envelope to a non-member", put(bob.account, "x"), connect.CodePermissionDenied)
	if err := setMember(alice, vault, bob.account, "read"); err != nil {
		t.Fatal(err)
	}
	if err := setMember(alice, vault, carol.account, "write"); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if err := put(bob.account, "env-"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := put(carol.account, "carol"); err != nil {
		t.Fatal(err)
	}
	id := randBytes(16)
	must(alice.share.PutVaultEnvelope(ctx, req(&symbolonv1.PutVaultEnvelopeRequest{VaultId: vault[:], AccountId: bob.account[:],
		EnvelopeId: id, Payload: []byte("dup")})))
	_, err := alice.share.PutVaultEnvelope(ctx, req(&symbolonv1.PutVaultEnvelopeRequest{VaultId: vault[:], AccountId: bob.account[:],
		EnvelopeId: id, Payload: []byte("dup")}))
	expect(t, "same envelope id", err, connect.CodeAlreadyExists)

	res := must(bob.share.GetVaultEnvelopes(ctx, req(&symbolonv1.GetVaultEnvelopesRequest{VaultId: vault[:], PageSize: 8})))
	if len(res.Msg.GetEnvelopes()) != 8 || !res.Msg.GetHasMore() || res.Msg.GetEnvelopes()[0].GetLogSeq() != 1 {
		t.Fatalf("first page: %d %v", len(res.Msg.GetEnvelopes()), res.Msg.GetHasMore())
	}
	after := res.Msg.GetEnvelopes()[7].GetCursor()
	res = must(bob.share.GetVaultEnvelopes(ctx, req(&symbolonv1.GetVaultEnvelopesRequest{VaultId: vault[:], AfterCursor: after, PageSize: 64})))
	if len(res.Msg.GetEnvelopes()) != 13 || res.Msg.GetHasMore() {
		t.Fatalf("second page: %d", len(res.Msg.GetEnvelopes()))
	}
	for _, env := range res.Msg.GetEnvelopes() {
		if string(env.GetPayload()) == "carol" {
			t.Fatal("bob reads carol's envelope")
		}
	}
	var fetched int
	if err := e.db.Admin.QueryRow(ctx, "select count(*) from app.access_log where kind = 'vault-envelope'").Scan(&fetched); err != nil {
		t.Fatal(err)
	}
	if fetched != 22 { // 8 + 13 returned, plus the look-ahead row of the first page (as app.fetch_envelopes)
		t.Fatalf("audited fetches: %d", fetched)
	}

	// A removed member reads no envelopes and no log any more, but stays visible as an author.
	if err := setMember(alice, vault, bob.account, ""); err != nil {
		t.Fatal(err)
	}
	_, err = bob.share.GetVaultEnvelopes(ctx, req(&symbolonv1.GetVaultEnvelopesRequest{VaultId: vault[:]}))
	expect(t, "removed member reads envelopes", err, connect.CodePermissionDenied)

	// Authors: carol writes a head, leaves the org and the vault keeps her visible to alice.
	must(carol.vault.PutHead(ctx, req(&symbolonv1.PutHeadRequest{VaultId: vault[:], LogSeq: new(uint64(0)), HeadHash: randBytes(32), Head: []byte("h")})))
	if _, err := e.db.Admin.Exec(ctx, "delete from app.org_members where account_id = $1", carol.account); err != nil {
		t.Fatal(err)
	}
	if err := setMember(alice, vault, carol.account, ""); err != nil {
		t.Fatal(err)
	}
	if n, truncated := peerPrefix(t, alice, carol.account); n != 1 || truncated {
		t.Fatalf("alice reads the author carol: %d entries (truncated %v), want all", n, truncated)
	}
	alice.grow(t, 1)
	if n, truncated := peerPrefix(t, carol, alice.account); n != 1 || !truncated {
		t.Fatalf("carol reads %d entries of alice's log (truncated %v), want the prefix of 1 (SH-2a)", n, truncated)
	}
}

// TestOrgInviteLimit: at most 32 open invitations per org.
func TestOrgInviteLimit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	org := orgOf(alice)
	for range 32 {
		must(alice.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org[:], InviteId: randBytes(16),
			TokenHash: randBytes(32)})))
	}
	_, err := alice.share.CreateOrgInvite(ctx, req(&symbolonv1.CreateOrgInviteRequest{OrgId: org[:], InviteId: randBytes(16),
		TokenHash: randBytes(32)}))
	expect(t, "33rd invitation", err, connect.CodeResourceExhausted)
	_, err = alice.share.CreateOrg(ctx, req(&symbolonv1.CreateOrgRequest{OrgId: org[:]}))
	expect(t, "org id taken", err, connect.CodeAlreadyExists)
}
