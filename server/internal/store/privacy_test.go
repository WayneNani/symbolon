package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// shareVault creates a vault of owner with a genesis entry and an item, adds member with role, and returns its id.
func (w *world) shareVault(owner, member *member, role string) store.ID {
	w.t.Helper()
	v := rid()
	is(w.t, "CreateVault", w.st.CreateVault(w.ctx, owner.full, v), nil)
	is(w.t, "genesis", w.st.AppendLog(w.ctx, owner.full, "vault", v, store.LogAppend{Seq: 0, EntryHash: rnd(32), Entry: []byte("g")}), nil)
	is(w.t, "item", w.st.PutItemBlob(w.ctx, owner.full, v, store.ItemBlob{ItemRef: store.ItemRef{Item: v}, Blob: []byte("b")}, itemQuota), nil)
	if member != nil {
		if _, err := w.db.Admin.Exec(w.ctx, "insert into app.vault_members (vault_id, account_id, role) values ($1, $2, $3)",
			v, member.id, role); err != nil {
			w.t.Fatal(err)
		}
	}
	return v
}

// TestDeleteAccount: blockers, the erasure through the runtime role and the owner role, and the tombstone
// (spec/05 §15.1 AD-3…AD-7).
func TestDeleteAccount(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	shared := w.shareVault(alice, bob, "read")
	w.shareVault(alice, nil, "")
	blockers, err := w.st.DeletionBlockers(w.ctx, alice.full)
	if err != nil || len(blockers) != 1 || blockers[0].Kind != "vault" || blockers[0].ID != shared || blockers[0].Members != 1 {
		t.Fatalf("blockers %+v %v", blockers, err)
	}
	is(t, "blocked", w.st.DeleteAccount(w.ctx, alice.full, alice.authority), store.ErrBlocked)
	_, err = w.st.DeletionBlockers(w.ctx, alice.with(store.AccountRead))
	is(t, "blockers without account.write", err, store.ErrForbidden)
	is(t, "delete without account.write", w.st.DeleteAccount(w.ctx, alice.with(store.AccountRead), alice.authority), store.ErrForbidden)

	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close(w.ctx) }()
	p, err := a.PreviewDeletion(w.ctx, "alice")
	if err != nil || p.Account != alice.id || len(p.Blockers) != 1 || p.VaultsGone != 1 || p.VaultsKept != 1 ||
		p.OrgsGone != 0 || p.OrgsKept != 0 || p.ActiveTokens != 1 || p.Machines != 0 {
		t.Fatalf("preview %+v %v", p, err)
	}
	is(t, "admin: blocked", a.DeleteAccount(w.ctx, "alice"), store.ErrBlocked)
	_, err = a.PreviewDeletion(w.ctx, "nobody")
	is(t, "preview of an unknown handle", err, store.ErrNotFound)
	is(t, "admin: unknown handle", a.DeleteAccount(w.ctx, "nobody"), store.ErrNotFound)

	// The runtime role erases carol (nothing shared); the owner role erases alice after the handover.
	is(t, "carol", w.st.DeleteAccount(w.ctx, carol.full, carol.authority), nil)
	is(t, "carol again", w.st.DeleteAccount(w.ctx, carol.full, carol.authority), store.ErrForbidden) // no identity any more
	if n := w.count("select count(*) from app.log_entries where log_kind = 'account' and log_id = $1", carol.id); n != 0 {
		t.Errorf("carol's account log: %d entries", n)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.vault_members set role = 'admin' where account_id = $1", bob.id); err != nil {
		t.Fatal(err)
	}
	is(t, "admin: alice", a.DeleteAccount(w.ctx, "alice"), nil)
	is(t, "admin: alice again", a.DeleteAccount(w.ctx, "alice"), store.ErrNotFound)
	if n := w.count("select count(*) from app.vaults where owner_account = $1", alice.id); n != 1 {
		t.Errorf("alice's vaults after the deletion: %d, want the shared one", n)
	}
	ok, err := w.st.MayReadAccount(w.ctx, bob.full, alice.id)
	if err != nil || !ok {
		t.Errorf("bob reads alice's log: %v %v", ok, err)
	}
	_, err = w.st.ResolveAccount(w.ctx, "alice")
	is(t, "resolve alice", err, store.ErrNotFound)
	w.signUp("alice") // the handle is free
}

// TestExportAndAudit: the export of the caller's metadata, the vault admins' view of the access records and their
// retention (EX-1, AU-1…AU-4).
func TestExportAndAudit(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	v := w.shareVault(alice, bob, "read")
	bobID := bob.full
	bobID.Authority = bob.authority
	for range 3 {
		if _, err := w.st.GetItemBlobs(w.ctx, bobID, v, []store.ItemRef{{Item: v, Rev: 0, Hash: sha256Of("b")}}); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := w.st.ExportAccount(w.ctx, bob.full)
	if err != nil {
		t.Fatal(err)
	}
	var export struct {
		Format string `json:"format"`
		Access struct {
			Truncated bool              `json:"truncated"`
			Records   []json.RawMessage `json:"records"`
		} `json:"access"`
	}
	if err := json.Unmarshal(doc, &export); err != nil || export.Format != "symbolon-server-export" ||
		len(export.Access.Records) != 3 || export.Access.Truncated {
		t.Fatalf("export %s %v", doc, err)
	}
	_, err = w.st.ExportAccount(w.ctx, bob.with(store.VaultRead))
	is(t, "export without account.read", err, store.ErrForbidden)

	recs, more, err := w.st.VaultAudit(w.ctx, alice.full, v, 0, 2)
	if err != nil || len(recs) != 2 || !more || recs[0].Account != bob.id || recs[0].Authority != bob.authority ||
		recs[0].Kind != "item" || recs[0].Object != v || recs[0].Number == nil || *recs[0].Number != 0 {
		t.Fatalf("audit %+v %v %v", recs, more, err)
	}
	rest, more, err := w.st.VaultAudit(w.ctx, alice.full, v, recs[1].Cursor, 10)
	if err != nil || len(rest) != 1 || more {
		t.Fatalf("rest %+v %v %v", rest, more, err)
	}
	_, _, err = w.st.VaultAudit(w.ctx, bob.full, v, 0, 10)
	is(t, "audit by a reader", err, store.ErrForbidden)

	// Retention: records older than the retention are purged, nothing else.
	if _, err := w.db.Admin.Exec(w.ctx, "insert into app.access_log (at, kind) values (now() - interval '100 days', 'old')"); err != nil {
		t.Fatal(err)
	}
	if n, err := w.st.PurgeAccessLog(w.ctx); err != nil || n != 1 {
		t.Errorf("purge: %d %v", n, err)
	}
	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close(w.ctx) }()
	if d, err := a.AccessLogRetention(w.ctx); err != nil || d != 90 {
		t.Errorf("retention %d %v", d, err)
	}
	is(t, "retention 0", a.SetAccessLogRetention(w.ctx, 0), store.ErrInvalid)
	is(t, "retention 1", a.SetAccessLogRetention(w.ctx, 1), nil)
	if _, err := w.db.Admin.Exec(w.ctx, "insert into app.access_log (at, kind) values (now() - interval '2 days', 'old')"); err != nil {
		t.Fatal(err)
	}
	if n, err := w.st.PurgeAccessLog(w.ctx); err != nil || n != 1 {
		t.Errorf("purge after the retention change: %d %v", n, err)
	}
	st := w.closed()
	_, err = st.PurgeAccessLog(w.ctx)
	fails(t, "purge on a closed store", err)
	_, _, err = st.VaultAudit(w.ctx, alice.full, v, 0, 1)
	fails(t, "audit on a closed store", err)
	_, err = st.DeletionBlockers(w.ctx, alice.full)
	fails(t, "blockers on a closed store", err)
	_ = a.Close(w.ctx)
	_, err = a.PreviewDeletion(context.Background(), "alice")
	fails(t, "preview on a closed connection", err)
}

// closed returns a second store on the same database, already closed.
func (w *world) closed() *store.Store {
	w.t.Helper()
	st, err := store.Open(w.ctx, w.db.AppURL, false)
	if err != nil {
		w.t.Fatal(err)
	}
	st.Close()
	return st
}
