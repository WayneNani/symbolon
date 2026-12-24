package translog

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/tlog"
)

// TestTreeCache (TL-12): the tree cache reads the database's leaf hashes only for leaves it lacks, serves smaller
// sizes from what it holds, rebuilds once when its root does not match the database's head (a restored database)
// and fails when the leaves still do not produce it.
func TestTreeCache(t *testing.T) {
	ctx := context.Background()
	hashes := func(n int, salt byte) [][]byte {
		var out [][]byte
		for i := range n {
			h := tlog.LeafHash([]byte{salt, byte(i)})
			out = append(out, h[:])
		}
		return out
	}
	root := func(raw [][]byte, n int) tlog.Hash {
		hs := make([]tlog.Hash, n)
		for i := range hs {
			copy(hs[i][:], raw[i])
		}
		return tlog.Root(hs)
	}
	db := hashes(9, 1)
	var reads [][2]int64
	var fail error
	c := &treeCache{leaves: func(_ context.Context, from, upto int64) ([][]byte, error) {
		reads = append(reads, [2]int64{from, upto})
		return db[from:upto], fail
	}}
	proof := func(size, from, to uint64, r tlog.Hash) ([]tlog.Hash, error) {
		var p []tlog.Hash
		err := c.with(ctx, size, r, func(t *tlog.Tree) error {
			var perr error
			p, perr = t.ConsistencyProof(from, to)
			return perr
		})
		return p, err
	}
	p, err := proof(5, 2, 5, root(db, 5))
	if err != nil || len(reads) != 1 || reads[0] != [2]int64{0, 5} {
		t.Fatalf("first proof: %v, reads %v", err, reads)
	}
	if err := tlog.VerifyConsistency(2, 5, root(db, 2), root(db, 5), p); err != nil {
		t.Fatal(err)
	}
	for _, size := range []uint64{5, 3} { // the same and a smaller size (another request extended the cache)
		if _, err := proof(size, 1, size, root(db, int(size))); err != nil || len(reads) != 1 {
			t.Fatalf("size %d: %v, reads %v", size, err, reads)
		}
	}
	if _, err := proof(9, 5, 9, root(db, 9)); err != nil || len(reads) != 2 || reads[1] != [2]int64{5, 9} {
		t.Fatalf("grown tree: %v, reads %v", err, reads)
	}
	// A restored database with other leaves: rebuilt from the first leaf.
	db = hashes(9, 2)
	if _, err := proof(4, 1, 4, root(db, 4)); err != nil || len(reads) != 3 || reads[2] != [2]int64{0, 4} {
		t.Fatalf("restored database: %v, reads %v", err, reads)
	}
	// Leaves that do not produce the head, and failing reads.
	if _, err := proof(4, 1, 4, tlog.Hash{1}); !errors.Is(err, errTreeMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	fail = errors.New("boom")
	if _, err := proof(4, 1, 4, tlog.Hash{1}); !errors.Is(err, fail) {
		t.Fatalf("failing read on the rebuild: %v", err)
	}
	c = &treeCache{leaves: c.leaves}
	if _, err := proof(4, 1, 4, root(db, 4)); !errors.Is(err, fail) {
		t.Fatalf("failing read: %v", err)
	}
	// A read that returns fewer leaves than the head counts does not reach its size.
	c = &treeCache{leaves: func(_ context.Context, from, upto int64) ([][]byte, error) { return db[from : upto-1], nil }}
	if _, err := proof(4, 1, 4, root(db, 4)); !errors.Is(err, errTreeMismatch) {
		t.Fatalf("short read: %v", err)
	}
}

// TestTreeCacheProofsVerify (TL-12, spec/20 §5.1): the server's proofs and roots, built in its tree cache as the
// database grows leaf by leaf, pass the client's verification at every size up to 130 for every pair of sizes; and a
// root the cache serves for a co-signature is the client's root of that prefix.
func TestTreeCacheProofsVerify(t *testing.T) {
	ctx := context.Background()
	const leaves = 130
	var db [][]byte
	var hs []tlog.Hash
	for i := range leaves {
		h := tlog.LeafHash([]byte{byte(i), byte(i >> 8), 0x77})
		db, hs = append(db, h[:]), append(hs, h)
	}
	c := &treeCache{leaves: func(_ context.Context, from, upto int64) ([][]byte, error) { return db[from:upto], nil }}
	for size := uint64(1); size <= leaves; size++ {
		rootN := tlog.Root(hs[:size]) // the client's view of the head
		err := c.with(ctx, size, rootN, func(tr *tlog.Tree) error {
			for to := uint64(1); to <= size; to++ {
				rootTo := tlog.Root(hs[:to])
				if r, err := tr.Root(to); err != nil || r != rootTo {
					t.Fatalf("root at %d of %d: %v", to, size, err)
				}
				for from := uint64(1); from <= to; from++ {
					p, err := tr.ConsistencyProof(from, to)
					if err != nil {
						t.Fatal(err)
					}
					if err := tlog.VerifyConsistency(from, to, tlog.Root(hs[:from]), rootTo, p); err != nil {
						t.Fatalf("%d → %d at size %d: %v", from, to, size, err)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
