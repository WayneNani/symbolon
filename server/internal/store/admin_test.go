package store_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// TestStoredBundles: the operator reads the key bundles of all accounts and machines, from a database of any schema
// version; one it may not read is an error, never an empty list.
func TestStoredBundles(t *testing.T) {
	ctx := context.Background()
	bundles := func(url string) ([]store.StoredBundle, error) {
		a, err := store.OpenAdmin(ctx, url, false)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = a.Close(ctx) }()
		return a.StoredBundles(ctx)
	}
	if got, err := bundles(testdb.Empty(t, true)); err != nil || len(got) != 0 {
		t.Fatalf("empty database: %v %v", got, err)
	}
	db := testdb.New(t)
	account := store.ID{1}
	testdb.Exec(t, db.OwnerURL, `
		insert into app.accounts (id, handle) values ('01000000-0000-0000-0000-000000000000', 'alice');
		insert into app.authorities (account_id, id, kind, kid, bundle)
		values ('01000000-0000-0000-0000-000000000000', gen_random_uuid(), 'device', sha256('a'), '\x01');
		insert into app.machines (account_id, id, kid, bundle)
		values ('01000000-0000-0000-0000-000000000000', gen_random_uuid(), sha256('b'), '\x02')`)
	got, err := bundles(db.OwnerURL)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	for i, want := range []store.StoredBundle{{Account: account, Bundle: []byte{1}}, {Account: account, Machine: true, Bundle: []byte{2}}} {
		if got[i].Account != want.Account || got[i].Machine != want.Machine || !bytes.Equal(got[i].Bundle, want.Bundle) {
			t.Errorf("bundle %d: %+v", i, got[i])
		}
	}
	testdb.Exec(t, db.OwnerURL, "revoke select on app.machines from app_owner")
	if got, err := bundles(db.OwnerURL); err == nil {
		t.Fatalf("unreadable table: %v", got)
	}
}
