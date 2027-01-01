package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// Former co-members (spec/05 SH-2a, OI-59).

// grow appends n entries to m's account log.
func (w *world) grow(m *member, n int) {
	w.t.Helper()
	l, _, err := w.st.GetLog(w.ctx, m.full, store.KindAccount, m.id, 0, 256)
	if err != nil {
		w.t.Fatal(err)
	}
	prev, seq := l[len(l)-1].EntryHash, int64(len(l))
	for range n {
		h := rnd(32)
		is(w.t, "append", w.st.AppendLog(w.ctx, m.full, store.KindAccount, m.id,
			store.LogAppend{Seq: seq, PrevHash: prev, EntryHash: h, Entry: []byte("entry")}), nil)
		prev, seq = h, seq+1
	}
}

// exec runs statements as the superuser (the membership mirror is seeded and changed directly; its triggers fire).
func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Admin.Exec(w.ctx, sql, args...); err != nil {
		w.t.Fatal(err)
	}
}

// org creates an org of owner with the given further members and roles.
func (w *world) org(owner *member, members map[*member]string) store.ID {
	w.t.Helper()
	o := rid()
	is(w.t, "CreateOrg", w.st.CreateOrg(w.ctx, owner.full, o), nil)
	for m, role := range members {
		w.exec("insert into app.org_members (org_id, account_id, role) values ($1, $2, $3)", o, m.id, role)
	}
	return o
}

// peer returns what reader gets of another account's log: the number of entries and whether it is a prefix.
func (w *world) peer(reader *member, of store.ID) (int, bool, error) {
	l, err := w.st.GetPeerLog(w.ctx, reader.full, of, 0, 256)
	return len(l.Entries), l.Prefix, err
}

func (w *world) wantPeer(what string, reader *member, of store.ID, n int, prefix bool) {
	w.t.Helper()
	got, gotPrefix, err := w.peer(reader, of)
	if err != nil || got != n || gotPrefix != prefix {
		w.t.Errorf("%s: %d entries, prefix %v, %v; want %d, %v", what, got, gotPrefix, err, n, prefix)
	}
}

func (w *world) cutoff(reader, of *member) int {
	w.t.Helper()
	return w.count("select coalesce(max(upto), -1) from app.former_peers where reader_account = $1 and account_id = $2",
		reader.id, of.id)
}

// TestFormerPeers: the cut-off is the other account's log length when the last shared vault or org membership
// ended; former co-members read exactly that prefix; sharing again restores the full log and a later end moves the
// cut-off; invitations never count as sharing; a deleted account is governed by AD-5 alone.
func TestFormerPeers(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	vault := w.shareVault(alice, bob, "read")
	org := w.org(alice, map[*member]string{bob: "member", carol: "invited"})
	w.grow(bob, 2)
	w.wantPeer("co-member", alice, bob.id, 3, false)
	w.wantPeer("own log", alice, alice.id, 1, false)
	_, _, err := w.peer(carol, bob.id)
	is(t, "invited carol reads the member bob", err, store.ErrNotFound)
	_, err = w.st.GetPeerLog(w.ctx, alice.with(store.VaultRead), bob.id, 0, 10)
	is(t, "without account.read", err, store.ErrNotFound)

	// Leaving the vault: they still share the org, nothing is recorded.
	w.exec("delete from app.vault_members where vault_id = $1 and account_id = $2", vault, bob.id)
	if c := w.cutoff(alice, bob); c != -1 {
		t.Fatalf("cut-off while sharing the org: %d", c)
	}
	// Leaving the org ends the sharing: both directions, each with the other's length.
	w.exec("delete from app.org_members where org_id = $1 and account_id = $2", org, bob.id)
	if a, b := w.cutoff(alice, bob), w.cutoff(bob, alice); a != 3 || b != 1 {
		t.Fatalf("cut-offs %d (alice reads bob), %d (bob reads alice)", a, b)
	}
	w.grow(bob, 1)
	w.wantPeer("former co-member", alice, bob.id, 3, true)
	if l, err := w.st.GetPeerLog(w.ctx, alice.full, bob.id, 2, 256); err != nil || len(l.Entries) != 1 || l.More {
		t.Fatalf("from inside the prefix: %+v %v", l, err)
	}
	if l, err := w.st.GetPeerLog(w.ctx, alice.full, bob.id, 0, 2); err != nil || len(l.Entries) != 2 || !l.More {
		t.Fatalf("a page of the prefix: %+v %v", l, err)
	}
	if l, err := w.st.GetPeerLog(w.ctx, alice.full, bob.id, 3, 256); err != nil || len(l.Entries) != 0 || l.More {
		t.Fatalf("past the cut-off: %+v %v", l, err)
	}
	w.wantPeer("bob reads alice: an author in no vault of his", bob, alice.id, 1, true)
	_, _, err = w.peer(carol, bob.id)
	is(t, "invited carol never shared with bob", err, store.ErrNotFound)
	if n, _, err := w.st.GetLog(w.ctx, alice.full, store.KindAccount, bob.id, 0, 256); err != nil || len(n) != 0 {
		t.Fatalf("the table shows a former co-member's log: %d entries, %v", len(n), err)
	}

	// Sharing again: the full log; ending again moves the cut-off forward.
	w.exec("insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')", org, bob.id)
	w.wantPeer("shares again", alice, bob.id, 4, false)
	w.grow(bob, 1)
	w.exec("update app.org_members set role = 'invited' where org_id = $1 and account_id = $2", org, bob.id)
	if c := w.cutoff(alice, bob); c != 5 {
		t.Fatalf("cut-off after the second end: %d", c)
	}
	w.wantPeer("bob invited: the org's owner reads him in full (SH-2)", alice, bob.id, 5, false)
	w.exec("delete from app.org_members where org_id = $1 and account_id = $2", org, bob.id)
	if c := w.cutoff(alice, bob); c != 5 {
		t.Fatalf("cut-off after removing the invited bob: %d", c)
	}
	w.wantPeer("former co-member again", alice, bob.id, 5, true)
	// Removing an invited account ends nothing; promoting and demoting among admitted roles neither.
	w.exec("delete from app.org_members where org_id = $1 and account_id = $2", org, carol.id)
	w.exec("update app.org_members set role = 'admin' where org_id = $1 and account_id = $2", org, alice.id)
	if n := w.count("select count(*) from app.former_peers where reader_account = $1 or account_id = $1", carol.id); n != 0 {
		t.Fatalf("cut-offs of the invited carol: %d", n)
	}

	// Deletion: bob's rows go and AD-5 alone decides (alice is a member of an org bob was in: all of his log).
	is(t, "delete bob", w.st.DeleteAccount(w.ctx, bob.full, bob.authority), nil)
	if n := w.count("select count(*) from app.former_peers where reader_account = $1 or account_id = $1", bob.id); n != 0 {
		t.Fatalf("cut-offs of the deleted bob: %d", n)
	}
	w.wantPeer("deleted bob (AD-5)", alice, bob.id, 5, false)
}

// TestFormerPeersRace: two removals that end the sharing only together, run concurrently, record the pair (the
// second one waits for the first and sees it); an append to the account log that is in flight while the sharing
// ends is counted (the recording waits for it).
func TestFormerPeersRace(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	vault := w.shareVault(alice, bob, "read")
	org := w.org(alice, map[*member]string{bob: "member"})

	// The first transaction removes bob from the org and holds its locks.
	first, err := w.db.Admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(w.ctx) }()
	if _, err := first.Exec(w.ctx, "delete from app.org_members where org_id = $1 and account_id = $2", org, bob.id); err != nil {
		t.Fatal(err)
	}
	// The second removes bob from the vault and must wait for the first.
	done := w.concurrently("delete from app.vault_members where vault_id = $1 and account_id = $2", vault, bob.id)
	if err := first.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if a, b := w.cutoff(alice, bob), w.cutoff(bob, alice); a != 1 || b != 1 {
		t.Fatalf("concurrent removals: cut-offs %d, %d", a, b)
	}

	// An append of carol is in flight while she leaves alice's last vault: it is counted.
	carol := w.signUp("carol")
	v2 := w.shareVault(alice, carol, "read")
	app, err := w.db.Admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Rollback(w.ctx) }()
	var genesis []byte
	if err := app.QueryRow(w.ctx, "select entry_hash from app.log_entries where log_kind = 'account' and log_id = $1 and seq = 0",
		carol.id).Scan(&genesis); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(w.ctx, `insert into app.log_entries (log_kind, log_id, seq, prev_hash, entry_hash, entry, author_account)
	                                values ('account', $1, 1, $2, $3, 'e', $1)`, carol.id, genesis, rnd(32)); err != nil {
		t.Fatal(err)
	}
	done = w.concurrently("delete from app.vault_members where vault_id = $1 and account_id = $2", v2, carol.id)
	if err := app.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c := w.cutoff(alice, carol); c != 2 {
		t.Fatalf("cut-off with an append in flight: %d, want 2", c)
	}
}

// concurrently runs a statement in its own transaction once another backend holds a lock it waits for: it returns
// after the statement's backend is seen waiting on a lock (the caller then releases it) and reports the outcome on
// the channel.
func (w *world) concurrently(sql string, args ...any) <-chan error {
	w.t.Helper()
	conn, err := w.db.Admin.Acquire(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	var pid int
	if err := conn.QueryRow(w.ctx, "select pg_backend_pid()").Scan(&pid); err != nil {
		w.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer conn.Release()
		done <- pgx.BeginFunc(context.Background(), conn, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), sql, args...)
			return err
		})
	}()
	for range 1_000_000 {
		select {
		case err := <-done: // finished without waiting (or failed): hand the outcome on
			out := make(chan error, 1)
			out <- err
			return out
		default:
		}
		var waiting bool
		if err := w.db.Admin.QueryRow(w.ctx, "select coalesce(wait_event_type = 'Lock', false) from pg_stat_activity where pid = $1",
			pid).Scan(&waiting); err != nil {
			w.t.Fatal(err)
		}
		if waiting {
			return done
		}
	}
	w.t.Fatal("the statement never waited for a lock")
	return nil
}
