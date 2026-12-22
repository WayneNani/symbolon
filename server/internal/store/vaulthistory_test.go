package store_test

import (
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// Vault history (spec/05 SH-2b, OI-80, migration 00012).

// vaultCut returns the recorded vault cut-off of an account (-1: none).
func (w *world) vaultCut(vault store.ID, of *member) int {
	w.t.Helper()
	return w.count("select coalesce(max(upto), -1) from app.former_vault_members where vault_id = $1 and account_id = $2",
		vault, of.id)
}

// TestVaultHistory: when bob's vault membership ends, the vault cut-off is his log length; every current member,
// also one that joins later, reads exactly that prefix; strangers and members of other vaults read nothing; the
// cut-off only grows; the larger of SH-2a's and SH-2b's cut-offs wins; a reader that leaves the vault loses it;
// nothing is recorded without remaining members; the rows go with the vault and with a deleted account (AD-5).
func TestVaultHistory(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol, dave, erin, frank := w.signUp("alice"), w.signUp("bob"), w.signUp("carol"), w.signUp("dave"),
		w.signUp("erin"), w.signUp("frank")
	vault := w.shareVault(alice, bob, "read")
	w.shareVault(alice, erin, "read")
	add := func(m *member, role string) {
		w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, $3)", vault, m.id, role)
	}
	remove := func(m *member) {
		w.exec("delete from app.vault_members where vault_id = $1 and account_id = $2", vault, m.id)
	}
	w.grow(bob, 2)
	remove(bob)
	if c := w.vaultCut(vault, bob); c != 3 {
		t.Fatalf("vault cut-off %d, want 3", c)
	}
	w.grow(bob, 1)

	// Carol joins after bob left: the prefix, through the log policy as well.
	add(carol, "read")
	w.wantPeer("later joiner", carol, bob.id, 3, true)
	if l, _, err := w.st.GetLog(w.ctx, carol.full, store.KindAccount, bob.id, 0, 256); err != nil || len(l) != 3 {
		t.Fatalf("the log policy for the later joiner: %d entries, %v", len(l), err)
	}
	if l, err := w.st.GetPeerLog(w.ctx, carol.full, bob.id, 3, 256); err != nil || len(l.Entries) != 0 || l.More {
		t.Fatalf("past the vault cut-off: %+v %v", l, err)
	}
	_, err := w.st.GetPeerLog(w.ctx, carol.with(store.VaultRead), bob.id, 0, 10)
	is(t, "without account.read", err, store.ErrNotFound)
	_, _, err = w.peer(dave, bob.id)
	is(t, "a stranger", err, store.ErrNotFound)
	_, _, err = w.peer(erin, bob.id)
	is(t, "a member of another vault", err, store.ErrNotFound)

	// Bob becomes a member again: the whole log; leaving again moves the cut-off forward.
	add(bob, "write")
	w.wantPeer("bob a member again", carol, bob.id, 4, false)
	w.grow(bob, 1)
	remove(bob)
	w.grow(bob, 1)
	if c := w.vaultCut(vault, bob); c != 5 {
		t.Fatalf("vault cut-off after the second end: %d", c)
	}
	w.wantPeer("cut-off moved", carol, bob.id, 5, true)

	// Carol and bob share an org; bob leaves it: SH-2a's cut-off (7) is larger than the vault's (5) and wins.
	org := w.org(alice, map[*member]string{bob: "member", carol: "member"})
	w.grow(bob, 1)
	w.exec("delete from app.org_members where org_id = $1 and account_id = $2", org, bob.id)
	w.grow(bob, 1)
	w.wantPeer("the larger cut-off", carol, bob.id, 7, true)

	// Frank joins and leaves: the vault's history goes with his membership.
	add(frank, "read")
	w.wantPeer("frank, a member", frank, bob.id, 5, true)
	remove(frank)
	_, _, err = w.peer(frank, bob.id)
	is(t, "frank left the vault", err, store.ErrNotFound)

	// The last member leaves: no reader remains, nothing is recorded.
	gina, hank := w.signUp("gina"), w.signUp("hank")
	solo := w.shareVault(gina, nil, "")
	w.exec("delete from app.vault_members where vault_id = $1 and account_id = $2", solo, gina.id)
	if c := w.vaultCut(solo, gina); c != -1 {
		t.Fatalf("cut-off without remaining members: %d", c)
	}
	// A vault deleted with its last member takes its cut-offs along.
	gone := w.shareVault(hank, gina, "read")
	w.exec("delete from app.vault_members where vault_id = $1 and account_id = $2", gone, gina.id)
	if c := w.vaultCut(gone, gina); c != 1 {
		t.Fatalf("gina's cut-off in hank's vault: %d", c)
	}
	is(t, "delete hank", w.st.DeleteAccount(w.ctx, hank.full, hank.authority), nil)
	if n := w.count("select count(*) from app.former_vault_members where vault_id = $1", gone); n != 0 {
		t.Fatalf("cut-offs of a deleted vault: %d", n)
	}

	// Bob deletes his account: his rows go and AD-5 alone decides (carol is a member of a vault bob was in).
	is(t, "delete bob", w.st.DeleteAccount(w.ctx, bob.full, bob.authority), nil)
	if n := w.count("select count(*) from app.former_vault_members where account_id = $1", bob.id); n != 0 {
		t.Fatalf("vault cut-offs of the deleted bob: %d", n)
	}
	w.wantPeer("deleted bob (AD-5)", carol, bob.id, 8, false)
	_, _, err = w.peer(erin, bob.id)
	is(t, "deleted bob, a member of another vault", err, store.ErrNotFound)
}

// TestVaultHistoryRace: an append to the account log that is in flight while the membership ends is counted (the
// recording waits for it); an append that starts while the removal holds the locks waits and lands beyond the
// cut-off. Alice and bob share an org throughout, so only the vault cut-off is recorded.
func TestVaultHistoryRace(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	vault := w.shareVault(alice, bob, "read")
	w.org(alice, map[*member]string{bob: "member"})
	appendSQL := `insert into app.log_entries (log_kind, log_id, seq, prev_hash, entry_hash, entry, author_account)
	              select 'account', $1, e.seq + 1, e.entry_hash, $2, 'e', $1 from app.log_entries e
	               where e.log_kind = 'account' and e.log_id = $1
	               order by e.seq desc limit 1`

	// The append holds bob's log lock; the removal waits for it and counts the entry.
	app, err := w.db.Admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Rollback(w.ctx) }()
	if _, err := app.Exec(w.ctx, appendSQL, bob.id, rnd(32)); err != nil {
		t.Fatal(err)
	}
	done := w.concurrently("delete from app.vault_members where vault_id = $1 and account_id = $2", vault, bob.id)
	if err := app.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c := w.vaultCut(vault, bob); c != 2 {
		t.Fatalf("vault cut-off with an append in flight: %d, want 2", c)
	}
	if c := w.cutoff(alice, bob); c != -1 {
		t.Fatalf("SH-2a cut-off while sharing the org: %d", c)
	}

	// The removal holds the locks; the append waits and is not counted.
	w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')", vault, bob.id)
	rm, err := w.db.Admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rm.Rollback(w.ctx) }()
	if _, err := rm.Exec(w.ctx, "delete from app.vault_members where vault_id = $1 and account_id = $2", vault, bob.id); err != nil {
		t.Fatal(err)
	}
	done = w.concurrently(appendSQL, bob.id, rnd(32))
	if err := rm.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if c := w.vaultCut(vault, bob); c != 2 {
		t.Fatalf("vault cut-off with an append waiting: %d, want 2", c)
	}
	w.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')", vault, carol.id)
	w.wantPeer("the later joiner after the race", carol, bob.id, 2, true)
}
