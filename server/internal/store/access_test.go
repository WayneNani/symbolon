package store_test

import (
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestAccessRequests covers the access-request relay (spec/15 §4 AR-8, migration 00015): who may store, list and
// delete, the limits, expiry, and the clean-up with the vault and the requester's account.
func TestAccessRequests(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol, eve := w.signUp("alice"), w.signUp("bob"), w.signUp("carol"), w.signUp("eve")
	org, vault := rid(), rid()
	is(t, "org", w.st.CreateOrg(w.ctx, alice.full, org), nil)
	for _, m := range []*member{bob, carol} {
		if _, err := w.db.Admin.Exec(w.ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')",
			org, m.id); err != nil {
			t.Fatal(err)
		}
	}
	is(t, "vault", w.st.CreateVault(w.ctx, alice.full, vault), nil)
	later := time.Now().Add(time.Hour)
	r := rid()
	is(t, "request", w.st.PutAccessRequest(w.ctx, bob.full, vault, r, []byte{1}, later), nil)
	is(t, "same id", w.st.PutAccessRequest(w.ctx, carol.full, vault, r, []byte{1}, later), store.ErrConflict)
	is(t, "stranger requests", w.st.PutAccessRequest(w.ctx, eve.full, vault, rid(), []byte{1}, later), store.ErrForbidden)
	is(t, "read-only session requests", w.st.PutAccessRequest(w.ctx, bob.with(store.VaultRead), vault, rid(), []byte{1},
		later), store.ErrForbidden)
	is(t, "unknown vault", w.st.PutAccessRequest(w.ctx, bob.full, rid(), rid(), []byte{1}, later), store.ErrForbidden)
	is(t, "empty payload", w.st.PutAccessRequest(w.ctx, bob.full, vault, rid(), nil, later), store.ErrInvalid)

	list, err := w.st.ListAccessRequests(w.ctx, alice.with(store.VaultRead), vault)
	if err != nil || len(list) != 1 || list[0].ID != r || list[0].Requester != bob.id || list[0].Vault != vault ||
		list[0].Payload[0] != 1 || list[0].Created.IsZero() {
		t.Fatalf("list %+v %v", list, err)
	}
	_, err = w.st.ListAccessRequests(w.ctx, bob.full, vault)
	is(t, "requester lists the vault", err, store.ErrForbidden)
	_, err = w.st.ListAccessRequests(w.ctx, alice.with(store.VaultWrite), vault)
	is(t, "list without vault.read", err, store.ErrForbidden)
	own, err := w.st.ListOwnAccessRequests(w.ctx, bob.full)
	if err != nil || len(own) != 1 || own[0].ID != r {
		t.Fatalf("own %+v %v", own, err)
	}
	own, err = w.st.ListOwnAccessRequests(w.ctx, carol.full)
	if err != nil || len(own) != 0 {
		t.Fatalf("carol's own %+v %v", own, err)
	}

	// Expiry: capped at 8 days; listed until one day after; purged when the next request is stored.
	far := rid()
	is(t, "far expiry", w.st.PutAccessRequest(w.ctx, carol.full, vault, far, []byte{1}, time.Now().AddDate(1, 0, 0)), nil)
	if n := w.count("select count(*) from app.access_requests where id = $1 and expires_at < now() + interval '9 days'", far); n != 1 {
		t.Fatal("expiry not capped")
	}
	old := rid()
	is(t, "expired", w.st.PutAccessRequest(w.ctx, carol.full, vault, old, []byte{1}, time.Now().Add(-25*time.Hour)), nil)
	list, _ = w.st.ListAccessRequests(w.ctx, alice.full, vault)
	if len(list) != 2 {
		t.Fatalf("an expired request is listed: %d", len(list))
	}
	is(t, "request (purges)", w.st.PutAccessRequest(w.ctx, carol.full, vault, rid(), []byte{1}, later), nil)
	if n := w.count("select count(*) from app.access_requests where id = $1", old); n != 0 {
		t.Fatal("expired request kept")
	}

	// At most 8 live requests per requester (carol has 2) and 32 per vault.
	for range 6 {
		is(t, "fill carol", w.st.PutAccessRequest(w.ctx, carol.full, vault, rid(), []byte{1}, later), nil)
	}
	is(t, "9th of carol", w.st.PutAccessRequest(w.ctx, carol.full, vault, rid(), []byte{1}, later), store.ErrRateLimited)
	fill := func(m *member, n int) {
		for range n {
			is(t, "fill", w.st.PutAccessRequest(w.ctx, m.full, vault, rid(), []byte{1}, later), nil)
		}
	}
	others := []*member{alice}
	for i := range 3 {
		m := w.signUp("member-" + string(rune('a'+i)))
		if _, err := w.db.Admin.Exec(w.ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')",
			org, m.id); err != nil {
			t.Fatal(err)
		}
		others = append(others, m)
	}
	fill(bob, 7)
	fill(others[0], 8)
	fill(others[1], 8) // carol 8, bob 8, alice 8, member-a 8 = 32
	is(t, "33rd for the vault", w.st.PutAccessRequest(w.ctx, others[2].full, vault, rid(), []byte{1}, later),
		store.ErrRateLimited)

	// Delete: the vault's admins or the requester.
	is(t, "other member deletes", w.st.DeleteAccessRequest(w.ctx, carol.full, vault, r), store.ErrNotFound)
	is(t, "read-only session deletes", w.st.DeleteAccessRequest(w.ctx, alice.with(store.VaultRead), vault, r),
		store.ErrForbidden)
	is(t, "requester deletes", w.st.DeleteAccessRequest(w.ctx, bob.full, vault, r), nil)
	is(t, "delete again", w.st.DeleteAccessRequest(w.ctx, alice.full, vault, r), store.ErrNotFound)
	is(t, "admin deletes", w.st.DeleteAccessRequest(w.ctx, alice.full, vault, far), nil)

	// The requester's account is deleted: its requests go.
	if _, err := w.db.Admin.Exec(w.ctx, "update app.accounts set deleted_at = now() where id = $1", carol.id); err != nil {
		t.Fatal(err)
	}
	if n := w.count("select count(*) from app.access_requests where requester_id = $1", carol.id); n != 0 {
		t.Fatal("requests of a deleted account kept")
	}
	// The vault goes: its requests go.
	if _, err := w.db.Admin.Exec(w.ctx, "delete from app.past_members where vault_id = $1", vault); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "delete from app.vault_members where vault_id = $1", vault); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "delete from app.vaults where id = $1", vault); err != nil {
		t.Fatal(err)
	}
	if n := w.count("select count(*) from app.access_requests where vault_id = $1", vault); n != 0 {
		t.Fatal("requests of a deleted vault kept")
	}
}
