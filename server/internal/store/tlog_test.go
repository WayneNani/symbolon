package store_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
	"github.com/WayneNani/symbolon/server/migrations"
)

// leafHash is core/tlog's leaf hash of an account-log entry.
func leafHash(account store.ID, seq int64, entry []byte) tlog.Hash {
	var e tlog.Hash
	copy(e[:], entry)
	return tlog.NewLeaf(account, uint64(seq), e).Hash()
}

// treeOf checks the store's tree against core/tlog and returns its leaf hashes.
func (w *world) treeOf() []tlog.Hash {
	w.t.Helper()
	size, nodes, err := w.st.TreeHead(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	raw, err := w.st.TreeLeafHashes(w.ctx, 0, size)
	if err != nil {
		w.t.Fatal(err)
	}
	if size > 1 { // a range from an index on
		tail, err := w.st.TreeLeafHashes(w.ctx, 1, size)
		if err != nil || len(tail) != len(raw)-1 || string(tail[0]) != string(raw[1]) {
			w.t.Fatalf("leaf hashes from 1: %d %v", len(tail), err)
		}
	}
	hs := make([]tlog.Hash, len(raw))
	for i, r := range raw {
		copy(hs[i][:], r)
	}
	fr := make([]tlog.Hash, len(nodes))
	for i, n := range nodes {
		copy(fr[i][:], n)
	}
	f, err := tlog.NewFrontier(uint64(size), fr)
	if err != nil {
		w.t.Fatalf("frontier: %v", err)
	}
	if f.Root() != tlog.Root(hs) || int64(len(hs)) != size {
		w.t.Fatal("the database's frontier does not match its leaves")
	}
	return hs
}

// TestTransparencyTree: one leaf per account-log entry (TL-1, TL-11) with core/tlog's encoding, vault and org logs
// not logged, the compact range matching the leaves, leaves for sessions only (TL-13).
func TestTransparencyTree(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	ah := w.chain(alice, store.KindAccount, alice.id, genesisHash(w, alice), 1, 6)
	bh := w.chain(bob, store.KindAccount, bob.id, genesisHash(w, bob), 1, 2)
	v := rid()
	if err := w.st.CreateVault(w.ctx, alice.full, v); err != nil {
		t.Fatal(err)
	}
	w.chain(alice, store.KindVault, v, nil, 0, 2)
	hs := w.treeOf()
	if len(hs) != 1+6+1+2 {
		t.Fatalf("%d leaves", len(hs))
	}
	// Order of commit: alice's genesis, bob's genesis, then the chains.
	want := []tlog.Hash{leafHash(alice.id, 0, ah[0]), leafHash(bob.id, 0, bh[0])}
	for i := 1; i < len(ah); i++ {
		want = append(want, leafHash(alice.id, int64(i), ah[i]))
	}
	for i := 1; i < len(bh); i++ {
		want = append(want, leafHash(bob.id, int64(i), bh[i]))
	}
	for i := range want {
		if hs[i] != want[i] {
			t.Fatalf("leaf %d differs from core/tlog", i)
		}
	}
	leaves, err := w.st.TreeLeaves(w.ctx, bob.full, 2, 4)
	if err != nil || len(leaves) != 2 {
		t.Fatalf("leaves: %d %v", len(leaves), err)
	}
	l, err := tlog.DecodeLeaf(leaves[0])
	if err != nil || l.Hash() != want[2] {
		t.Fatalf("decoded leaf: %v", err)
	}
	none, err := w.st.TreeLeaves(w.ctx, store.Identity{}, 0, 4)
	if err != nil || len(none) != 0 {
		t.Fatal("leaves without a session")
	}
	noRead, err := w.st.TreeLeaves(w.ctx, alice.with("vault.read"), 0, 4)
	if err != nil || len(noRead) != 0 {
		t.Fatal("leaves without account.read")
	}
	// A machine session has no account in the database context: it is served no leaves (TL-13, OI-200).
	machine := store.Identity{Account: alice.id, Machine: rid(), Privileges: []string{store.MachineRead, "account.read"}}
	if m, err := w.st.TreeLeaves(w.ctx, machine, 0, 4); err != nil || len(m) != 0 {
		t.Fatalf("leaves for a machine session: %d %v", len(m), err)
	}
}

// TestTransparencyRecords: the newest record per co-signer (TL-14), never beyond the tree; one of another
// generation replaces it, also at a smaller size.
func TestTransparencyRecords(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	w.chain(alice, store.KindAccount, alice.id, genesisHash(w, alice), 1, 3)
	var last store.TreeRecord
	for _, tc := range []struct {
		origin     string
		size, time int64
		stored     bool
	}{
		{"o/1", 5, 1, false}, // beyond the tree
		{"o/1", 2, 10, true},
		{"o/1", 2, 10, false}, // the same again
		{"o/1", 2, 9, false},  // older time
		{"o/1", 1, 99, false}, // smaller size
		{"o/1", 2, 11, true},  // refresh
		{"o/1", 4, 1, true},   // larger size, any time
		{"o/2", 1, 1, true},   // new generation
	} {
		r := store.TreeRecord{Name: "a", Size: tc.size, Time: tc.time, Note: rnd(9)}
		ok, err := w.st.PutTreeRecord(w.ctx, tc.origin, r)
		if err != nil || ok != tc.stored {
			t.Fatalf("%+v: stored %v, %v", tc, ok, err)
		}
		if ok {
			last = r
		}
	}
	other := store.TreeRecord{Name: "b", Size: 3, Time: 1, Note: rnd(9)}
	if _, err := w.st.PutTreeRecord(w.ctx, "o/2", other); err != nil {
		t.Fatal(err)
	}
	rs, err := w.st.TreeRecords(w.ctx, "o/2")
	if err != nil || !reflect.DeepEqual(rs, []store.TreeRecord{last, other}) {
		t.Fatalf("records %+v %v", rs, err)
	}
	if rs, err := w.st.TreeRecords(w.ctx, "o/1"); err != nil || len(rs) != 0 {
		t.Fatalf("records of the old generation %+v %v", rs, err)
	}
	if n := w.count("select count(*) from app.audit_log where table_name = 'tlog_records'"); n != 5 {
		t.Fatalf("%d audit rows", n)
	}
}

// TestTreeResume (LK-3b): the operator's confirmation of the current tree is taken once and is valid for an hour.
func TestTreeResume(t *testing.T) {
	w := newWorld(t)
	w.signUp("alice")
	a, err := store.OpenAdmin(w.ctx, w.db.OwnerURL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close(w.ctx) }()
	size, frontier, err := a.TreeHead(w.ctx)
	if err != nil || size != 1 || len(frontier) != 1 {
		t.Fatalf("head %d %x: %v", size, frontier, err)
	}
	take := func(name string, want error) {
		t.Helper()
		n, root, err := w.st.TakeTreeResume(w.ctx)
		if !errors.Is(err, want) || err == nil && (n != size || string(root) != string(frontier[0])) {
			t.Fatalf("%s: %d %x %v", name, n, root, err)
		}
	}
	confirm := func(root []byte) {
		t.Helper()
		if err := a.ConfirmTree(w.ctx, size, root); err != nil {
			t.Fatal(err)
		}
	}
	take("none", store.ErrNotFound)
	confirm(rnd(32))
	confirm(frontier[0]) // replaces the first
	take("confirmed", nil)
	take("taken", store.ErrNotFound)
	confirm(frontier[0])
	if _, err := w.db.Admin.Exec(w.ctx, "update app.tlog_resume set created_at = now() - interval '61 minutes'"); err != nil {
		t.Fatal(err)
	}
	take("too old", store.ErrNotFound)
}

// TestTreeSignerLock: one holder at a time; the database releases the lock with the connection.
func TestTreeSignerLock(t *testing.T) {
	w := newWorld(t)
	l, err := w.st.LockTreeSigner(w.ctx)
	if err != nil || l == nil || l.Held(w.ctx) != nil {
		t.Fatalf("lock: %v", err)
	}
	if second, err := w.st.LockTreeSigner(w.ctx); err != nil || second != nil {
		t.Fatalf("second lock: %v %v", second, err)
	}
	l.Close(w.ctx)
	if l.Held(w.ctx) == nil {
		t.Fatal("held after the end")
	}
	if l, err = w.st.LockTreeSigner(w.ctx); err != nil || l == nil {
		t.Fatalf("lock again: %v", err)
	}
	l.Close(w.ctx)
	w.st.Close()
	if _, err := w.st.LockTreeSigner(w.ctx); err == nil {
		t.Fatal("lock without a database")
	}
}

// TestTransparencyBackfill: entries stored before migration 00022 are logged by it, in the order they were stored.
func TestTransparencyBackfill(t *testing.T) {
	ownerURL := testdb.Empty(t, true)
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 20); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var accounts []store.ID
	var entries [][]byte
	for i := range 3 {
		var id store.ID
		copy(id[:], rnd(16))
		h := rnd(32)
		if _, err := conn.Exec(ctx, `insert into app.accounts (id, handle) values ($1, $2)`, id, "user-"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, `insert into app.log_entries (log_kind, log_id, seq, entry_hash, entry, author_account, created_at)
		                             values ('account', $1, 0, $2, '\x01', $1, now() - make_interval(secs => $3))`,
			id, h, 10-i); err != nil {
			t.Fatal(err)
		}
		accounts, entries = append(accounts, id), append(entries, h)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	var size int64
	if err := conn.QueryRow(ctx, "select size from app.tlog_tree").Scan(&size); err != nil || size != 3 {
		t.Fatalf("size %d: %v", size, err)
	}
	rows, err := conn.Query(ctx, "select leaf_hash from app.tlog_leaves order by idx")
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		want := leafHash(accounts[i], 0, entries[i])
		if string(got[i]) != string(want[:]) {
			t.Fatalf("leaf %d", i)
		}
	}
}

// TestRule_TL15_MigrationDeletesAhead: migration 00031 deletes the co-signatures stored before TL-15 whose witness
// time lies more than 600 seconds after the time they were stored; one exactly 600 seconds ahead and older ones stay.
func TestRule_TL15_MigrationDeletesAhead(t *testing.T) {
	ownerURL := testdb.Empty(t, true)
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 30); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	const stored = 1_800_000_000
	kept := map[byte]bool{}
	for i, ahead := range []int64{-86400, 0, 600, 601, 86400 * 365} {
		kid := bytes.Repeat([]byte{byte(i + 1)}, 32)
		if _, err := conn.Exec(ctx, `insert into app.tlog_cosignatures (witness_kid, size, root, witness_time, cosig, updated_at)
		                             values ($1, 1, $2, $3, '\x01', to_timestamp($4))`, kid, rnd(32), stored+ahead, stored); err != nil {
			t.Fatal(err)
		}
		kept[byte(i+1)] = ahead <= 600
	}
	if _, err := p.UpTo(ctx, 31); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(ctx, "select witness_kid from app.tlog_cosignatures")
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal(err)
	}
	left := map[byte]bool{}
	for _, k := range got {
		left[k[0]] = true
	}
	for k, want := range kept {
		if left[k] != want {
			t.Fatalf("co-signature %d: kept %v, want %v", k, left[k], want)
		}
	}
}
