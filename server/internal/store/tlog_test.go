package store_test

import (
	"bytes"
	"context"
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
	// A co-signature beyond the tree is not stored.
	if ok, err := w.st.PutTreeCosignature(w.ctx, store.Cosignature{Kid: rnd(32), Size: 99, Root: rnd(32), Cosig: []byte{1}}, 1); err != nil || ok {
		t.Fatalf("stored %v: %v", ok, err)
	}
}

// TestTransparencyCosignatures: the newest co-signature per witness, never beyond the tree (TL-14).
func TestTransparencyCosignatures(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	w.chain(alice, store.KindAccount, alice.id, genesisHash(w, alice), 1, 3)
	kid := rnd(32)
	put := func(size, time int64) bool {
		t.Helper()
		ok, err := w.st.PutTreeCosignature(w.ctx, store.Cosignature{Kid: kid, Size: size, Root: rnd(32),
			Cosig: []byte{byte(size), byte(time)}}, time)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for _, tc := range []struct {
		size, time int64
		stored     bool
	}{
		{5, 1, false}, // beyond the tree
		{2, 10, true},
		{2, 10, false}, // the same again
		{2, 9, false},  // older time
		{1, 99, false}, // smaller size
		{2, 11, true},  // refresh
		{4, 1, true},   // larger size, any time
	} {
		if got := put(tc.size, tc.time); got != tc.stored {
			t.Fatalf("size %d time %d: stored %v", tc.size, tc.time, got)
		}
	}
	other := rnd(32)
	if _, err := w.st.PutTreeCosignature(w.ctx, store.Cosignature{Kid: other, Size: 3, Root: rnd(32), Cosig: []byte{9}}, 1); err != nil {
		t.Fatal(err)
	}
	cs, err := w.st.TreeCosignatures(w.ctx)
	if err != nil || len(cs) != 2 || cs[0].Size != 4 || cs[1].Size != 3 {
		t.Fatalf("co-signatures %+v %v", cs, err)
	}
	if n := w.count("select count(*) from app.audit_log where table_name = 'tlog_cosignatures'"); n != 4 {
		t.Fatalf("%d audit rows", n)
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
	if _, err := p.Up(ctx); err != nil {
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
