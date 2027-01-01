package store_test

import (
	"math"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestSharing covers the server-side membership mirror (spec/05 §8, §9): orgs and their invitations, vault
// membership that requires a shared org, TK envelopes for members only, and who may read whose account log.
func TestSharing(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	bob := w.signUp("bob")
	carol := w.signUp("carol")

	// Orgs and invitations.
	org := rid()
	is(t, "create org without vault.write", w.st.CreateOrg(w.ctx, alice.with(store.VaultRead), org), store.ErrForbidden)
	is(t, "create org", w.st.CreateOrg(w.ctx, alice.full, org), nil)
	if role, err := w.st.OrgRole(w.ctx, alice.full, org); err != nil || role != "owner" {
		t.Errorf("OrgRole: %q %v", role, err)
	}
	_, err := w.st.OrgRole(w.ctx, bob.full, org)
	is(t, "bob's org role", err, store.ErrNotFound)

	secret := rnd(32)
	if _, err := w.st.CreateOrgInvite(w.ctx, alice.full, org, rid(), secret); err != nil {
		t.Fatal(err)
	}
	_, err = w.st.CreateOrgInvite(w.ctx, bob.full, org, rid(), rnd(32))
	is(t, "outsider invites", err, store.ErrForbidden)
	is(t, "wrong secret", w.st.RedeemOrgInvite(w.ctx, bob.full, org, rnd(32)), store.ErrNotFound)
	is(t, "redeem without vault.write", w.st.RedeemOrgInvite(w.ctx, bob.with(store.VaultRead), org, secret), store.ErrForbidden)
	is(t, "redeem", w.st.RedeemOrgInvite(w.ctx, bob.full, org, secret), nil)
	is(t, "redeem twice", w.st.RedeemOrgInvite(w.ctx, carol.full, org, secret), store.ErrNotFound)
	if role, err := w.st.OrgRole(w.ctx, bob.full, org); err != nil || role != "invited" { // not admitted yet (SH-2)
		t.Errorf("bob's role after redeeming: %q %v", role, err)
	}
	_, err = w.st.CreateOrgInvite(w.ctx, bob.full, org, rid(), rnd(32))
	is(t, "invited account invites", err, store.ErrForbidden)
	invites, err := w.st.ListOrgInvites(w.ctx, alice.full, org, 9)
	if err != nil || len(invites) != 1 || invites[0].RedeemedBy != bob.id {
		t.Errorf("ListOrgInvites: %+v %v", invites, err)
	}
	is(t, "admit bob", w.st.SetOrgMember(w.ctx, alice.full, org, bob.id, "member"), nil)
	_, err = w.st.CreateOrgInvite(w.ctx, bob.full, org, rid(), rnd(32))
	is(t, "plain member invites", err, store.ErrForbidden)
	if used, err := w.st.ListOrgInvites(w.ctx, alice.full, org, 9); err != nil || len(used) != 0 {
		t.Errorf("ListOrgInvites after the admission: %+v %v", used, err)
	}
	if seen, err := w.st.ListOrgInvites(w.ctx, carol.full, org, 9); err != nil || len(seen) != 0 {
		t.Errorf("outsider lists invitations: %+v %v", seen, err)
	}
	_, err = w.st.ListOrgInvites(w.ctx, alice.full, org, -1)
	fails(t, "negative limit", err)
	for i := range 32 {
		if _, err := w.st.CreateOrgInvite(w.ctx, alice.full, org, rid(), rnd(32)); err != nil {
			t.Fatalf("invite %d: %v", i, err)
		}
	}
	_, err = w.st.CreateOrgInvite(w.ctx, alice.full, org, rid(), rnd(32))
	is(t, "33rd open invitation", err, store.ErrRateLimited)

	// Org roles.
	is(t, "member changes roles", w.st.SetOrgMember(w.ctx, bob.full, org, bob.id, "owner"), store.ErrForbidden)
	is(t, "change a non-member", w.st.SetOrgMember(w.ctx, alice.full, org, carol.id, "admin"), store.ErrNotFound)
	is(t, "unknown role", w.st.SetOrgMember(w.ctx, alice.full, org, bob.id, "root"), store.ErrInvalid)
	is(t, "remove the last owner", w.st.SetOrgMember(w.ctx, alice.full, org, alice.id, ""), store.ErrInvalid)
	is(t, "promote bob", w.st.SetOrgMember(w.ctx, alice.full, org, bob.id, "admin"), nil)

	// Vault membership needs a shared org.
	vault := w.newChains(alice, 1, 0).vault
	is(t, "add carol (no shared org)", w.st.SetVaultMember(w.ctx, alice.full, vault, carol.id, "read", 0), store.ErrForbidden)
	is(t, "non-admin adds a member", w.st.SetVaultMember(w.ctx, bob.full, vault, bob.id, "admin", 0), store.ErrForbidden)
	is(t, "add bob", w.st.SetVaultMember(w.ctx, alice.full, vault, bob.id, "read", 0), nil)
	is(t, "remove the last admin", w.st.SetVaultMember(w.ctx, alice.full, vault, alice.id, "", 0), store.ErrInvalid)
	if role, err := w.st.VaultRole(w.ctx, bob.full, vault); err != nil || role != "read" {
		t.Errorf("bob's vault role: %q %v", role, err)
	}

	members, more, err := w.st.ListVaultMembers(w.ctx, alice.full, vault, store.ID{}, 1)
	if err != nil || len(members) != 1 || !more {
		t.Fatalf("ListVaultMembers: %+v %v %v", members, more, err)
	}
	last, more, err := w.st.ListVaultMembers(w.ctx, alice.full, vault, members[0].ID, 1)
	if err != nil || len(last) != 1 || more || members[0].ID == last[0].ID || members[0].Role == last[0].Role {
		t.Errorf("ListVaultMembers page 2: %+v %v %v", last, more, err)
	}
	if end, more, err := w.st.ListVaultMembers(w.ctx, alice.full, vault, last[0].ID, 1); err != nil || len(end) != 0 || more {
		t.Errorf("ListVaultMembers after the last: %+v %v %v", end, more, err)
	}
	for name, id := range map[string]store.Identity{"a reader": bob.full, "a stranger": carol.full, "no vault.read": alice.with(store.VaultWrite)} {
		_, _, err := w.st.ListVaultMembers(w.ctx, id, vault, store.ID{}, 9)
		is(t, name+" lists the members", err, store.ErrForbidden)
	}
	_, _, err = w.st.ListVaultMembers(w.ctx, alice.full, rid(), store.ID{}, 9)
	is(t, "members of a missing vault", err, store.ErrForbidden)

	// TK envelopes for members only.
	var cursor int64
	for i := range 2 {
		c, err := w.st.PutVaultEnvelope(w.ctx, alice.full, vault, bob.id, store.VaultEnvelope{ID: rid(), LogSeq: int64(i), Payload: []byte{byte(i)}})
		if err != nil || c <= cursor {
			t.Fatalf("PutVaultEnvelope %d: %d %v", i, c, err)
		}
		cursor = c
	}
	_, err = w.st.PutVaultEnvelope(w.ctx, alice.full, vault, carol.id, store.VaultEnvelope{ID: rid(), Payload: []byte("x")})
	is(t, "envelope for a non-member", err, store.ErrForbidden)
	_, err = w.st.PutVaultEnvelope(w.ctx, bob.full, vault, bob.id, store.VaultEnvelope{ID: rid(), Payload: []byte("x")})
	is(t, "envelope from a non-admin", err, store.ErrForbidden)
	page, more, err := w.st.GetVaultEnvelopes(w.ctx, bob.full, vault, 0, 1)
	if err != nil || len(page) != 1 || !more {
		t.Fatalf("vault envelopes: %+v %v %v", page, more, err)
	}
	rest, more, err := w.st.GetVaultEnvelopes(w.ctx, bob.full, vault, page[0].Cursor, 1)
	if err != nil || len(rest) != 1 || more || rest[0].Cursor != cursor {
		t.Errorf("last vault envelope: %+v %v %v", rest, more, err)
	}
	if e, _, err := w.st.GetVaultEnvelopes(w.ctx, carol.full, vault, 0, 9); err != nil || len(e) != 0 {
		t.Errorf("carol reads bob's envelopes: %d %v", len(e), err)
	}
	_, _, err = w.st.GetVaultEnvelopes(w.ctx, bob.full, vault, 0, math.MaxInt32)
	fails(t, "limit beyond the integer range", err)

	// Listings, paged by id.
	second := rid()
	if err := w.st.CreateVault(w.ctx, bob.full, second); err != nil {
		t.Fatal(err)
	}
	first, more, err := w.st.ListVaults(w.ctx, bob.full, store.ID{}, 1)
	if err != nil || len(first) != 1 || !more {
		t.Fatalf("ListVaults: %+v %v %v", first, more, err)
	}
	next, more, err := w.st.ListVaults(w.ctx, bob.full, first[0].ID, 1)
	if err != nil || len(next) != 1 || more || next[0].ID == first[0].ID {
		t.Errorf("ListVaults page 2: %+v %v %v", next, more, err)
	}
	if v, _, err := w.st.ListVaults(w.ctx, bob.with(store.VaultWrite), store.ID{}, 9); err != nil || len(v) != 0 {
		t.Errorf("ListVaults without vault.read: %d %v", len(v), err)
	}
	if orgs, more, err := w.st.ListOrgs(w.ctx, bob.full, store.ID{}, 9); err != nil || len(orgs) != 1 || more || orgs[0].Role != "admin" {
		t.Errorf("ListOrgs: %+v %v %v", orgs, more, err)
	}
	_, _, err = w.st.ListOrgs(w.ctx, bob.full, store.ID{}, -2)
	fails(t, "ListOrgs with a negative limit", err)

	// Who may read whose account log.
	for _, tc := range []struct {
		name    string
		id      store.Identity
		account store.ID
		want    error
	}{
		{"own account", alice.full, alice.id, nil},
		{"vault and org co-member", alice.full, bob.id, nil},
		{"stranger", alice.full, carol.id, store.ErrNotFound},
		{"stranger reads alice", carol.full, alice.id, store.ErrNotFound},
		{"own account without account.read", alice.with(store.VaultRead), alice.id, store.ErrNotFound},
		{"without account.read", alice.with(store.VaultRead), bob.id, store.ErrNotFound},
		{"without an account", store.Identity{Machine: rid(), Privileges: store.AllPrivileges}, bob.id, store.ErrNotFound},
	} {
		_, err := w.st.GetPeerLog(w.ctx, tc.id, tc.account, 0, 1)
		is(t, tc.name, err, tc.want)
		// The function itself answers no more, and the table shows no other account's log.
		entries := w.asSession(tc.id, "select count(*) from app.fetch_peer_log($1, 0, 10)", tc.account)
		if (entries > 0) != (tc.want == nil) {
			t.Errorf("%s: fetch_peer_log returns %d entries", tc.name, entries)
		}
		if n := w.asSession(tc.id, "select count(*) from app.log_entries where log_kind = 'account' and log_id <> $1", tc.id.Account); n != 0 {
			t.Errorf("%s: the table shows %d entries of other accounts", tc.name, n)
		}
	}
}
