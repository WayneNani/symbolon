package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// shareVault creates a vault of owner with a genesis entry and an item, adds member with role, and returns its id.
func (w *world) shareVault(owner, member *member, role string) store.ID {
	w.t.Helper()
	v := rid()
	is(w.t, "CreateVault", w.st.CreateVault(w.ctx, owner.full, v), nil)
	is(w.t, "genesis", w.st.AppendLog(w.ctx, owner.full, "vault", v, store.LogAppend{Seq: 0, EntryHash: rnd(32), Entry: []byte("g")}), nil)
	is(w.t, "item", w.st.PutItemBlobs(w.ctx, owner.full, v, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: v}, Blob: []byte("b")}), nil)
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

// TestDeleteAccountSlow: an erasure that outlasts the runtime role's statement timeout and the waiting client still
// finishes.
func TestDeleteAccountSlow(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	w.shareVault(alice, nil, "")
	w.exec(`create function app.slow() returns trigger language plpgsql set search_path = app, pg_temp
	        as $$ begin perform pg_sleep(0.4); return null; end $$`)
	w.exec("create trigger slow after delete on app.item_blobs for each statement execute function app.slow()")
	st, err := store.Open(w.ctx, w.db.AppURL+"&statement_timeout=100", false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(w.ctx, 200*time.Millisecond)
	defer cancel()
	is(t, "delete", st.DeleteAccount(ctx, alice.full, alice.authority), nil)
	if n := w.count("select count(*) from app.accounts where id = $1 and deleted_at is not null", alice.id); n != 1 {
		t.Error("the account is still there")
	}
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

	// Retention: rows older than the retention are purged, nothing else (AU-3, AU-7).
	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close(w.ctx) }()
	if r, err := a.Retention(w.ctx); err != nil || r != (store.Retention{AccessLog: 90, AuditLog: 365}) {
		t.Errorf("retention %+v %v", r, err)
	}
	is(t, "retention 0", a.SetRetention(w.ctx, store.Retention{AccessLog: 0, AuditLog: 1}), store.ErrInvalid)
	is(t, "retention 3651", a.SetRetention(w.ctx, store.Retention{AccessLog: 1, AuditLog: 3651}), store.ErrInvalid)
	purge := func(what string, access, audit int, want int) {
		t.Helper()
		if _, err := w.db.Admin.Exec(w.ctx, `with a as (insert into app.access_log (at, kind)
		       select now() - make_interval(days => $1), 'old')
		     insert into app.audit_log (at, table_name, op) select now() - make_interval(days => $2), 'test', 'OLD'
		       from generate_series(1, 2)`, access, audit); err != nil {
			t.Fatal(err)
		}
		logs := "select (select count(*) from app.access_log) + (select count(*) from app.audit_log where op <> 'PURGE')"
		n := w.count(logs)
		w.purge()
		if n -= w.count(logs); n != want {
			t.Errorf("%s: purged %d, want %d", what, n, want)
		}
	}
	purge("both", 100, 367, 3)
	purge("access record only", 100, 364, 1)
	is(t, "retention 1", a.SetRetention(w.ctx, store.Retention{AccessLog: 1, AuditLog: 3}), nil)
	purge("after the change", 2, 5, 5) // with the two of 364 days
	if n := w.count("select sum((detail ->> 'rows')::int) from app.audit_log where op = 'PURGE'"); n != 6 {
		t.Errorf("recorded deletions: %d rows, want 6", n)
	}
	purge("nothing but the access record", 2, 0, 1)
	if n := w.count("select count(*) from app.audit_log where op = 'PURGE'"); n != 2 {
		t.Errorf("%d records of deletions, want 2: a purge that deletes nothing leaves none", n)
	}
	st := w.closed()
	_, err = st.Purge(w.ctx)
	fails(t, "purge on a closed store", err)
	_, _, err = st.VaultAudit(w.ctx, alice.full, v, 0, 1)
	fails(t, "audit on a closed store", err)
	_, err = st.DeletionBlockers(w.ctx, alice.full)
	fails(t, "blockers on a closed store", err)
	_ = a.Close(w.ctx)
	_, err = a.PreviewDeletion(context.Background(), "alice")
	fails(t, "preview on a closed connection", err)
}

// purge runs one purge in which no batch is full.
func (w *world) purge() {
	w.t.Helper()
	if more, err := w.st.Purge(w.ctx); err != nil || more {
		w.t.Fatalf("purge: %v %v", more, err)
	}
}

// TestPurge: sessions go 30 days after their expiry and leave one audit row together; a purge that fails does not keep the
// others, and a full batch asks for another run.
func TestPurge(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	sessions := func(n, days int) {
		w.exec(`insert into app.sessions (token_hash, account_id, method, session_key, privileges, expires_at)
		        select sha256(uuid_send(gen_random_uuid())), $1, 'account', sha256(''), '{}',
		               date_trunc('day', now()) - make_interval(days => $2) from generate_series(1, $3)`, alice.id, days, n)
	}
	sessions(3, 31)
	sessions(2, 29)
	deleted := "select count(*) from app.audit_log where table_name = 'sessions' and op = 'DELETE'"
	purged := "select coalesce(sum((detail ->> 'rows')::int), 0) from app.audit_log where table_name = 'sessions' and op = 'PURGE'"
	w.purge()
	w.purge() // nothing left: no second row
	if n, gone, rows := w.count("select count(*) from app.sessions"), w.count(purged), w.count(deleted); n != 3 || gone != 3 || rows != 0 {
		t.Errorf("%d sessions left, %d recorded as purged, %d one by one", n, gone, rows)
	}
	if n := w.count("select count(*) from app.audit_log where op = 'PURGE'"); n != 1 {
		t.Errorf("%d audit rows of the purge", n)
	}
	sessions(10001, 40)
	w.exec("revoke execute on function app.purge_attachments() from app_rw")
	more, err := w.st.Purge(w.ctx)
	is(t, "without the purge of uploads", err, store.ErrForbidden)
	if n := w.count("select count(*) from app.sessions"); !more || n != 4 {
		t.Errorf("more %v, %d sessions", more, n)
	}
	is(t, "erase", w.st.DeleteAccount(w.ctx, alice.full, alice.authority), nil)
	if n := w.count(deleted); n != 3 {
		t.Errorf("%d sessions of the erased account recorded, want 3", n)
	}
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
