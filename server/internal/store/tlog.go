package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Transparency log of account logs (spec/20, migration 00022). The database appends one leaf per account-log entry
// in the entry's transaction and keeps the tree's compact range; the store reads them. Roots and proofs are
// computed by the API server with core/tlog.

// TreeHead returns the number of leaves and the compact range of the tree (the roots of its perfect subtrees,
// largest first). Public: it needs no session (TL-12).
func (s *Store) TreeHead(ctx context.Context) (size int64, frontier [][]byte, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select p_size, p_frontier from app.tlog_head()").Scan(&size, &frontier)
	})
	return size, frontier, err
}

// TreeLeafHashes returns the leaf hashes with from ≤ index < upto in order (public, for proofs and roots).
func (s *Store) TreeLeafHashes(ctx context.Context, from, upto int64) ([][]byte, error) {
	var out [][]byte
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select h from app.tlog_leaf_hashes($2) with ordinality as l(h, i) where i > $1 order by i",
			from, upto)
		var err error
		out, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
		return err
	})
	return out, err
}

// TreeLeaves returns the encoded leaves with start ≤ index < end in order (an account session, TL-13).
func (s *Store) TreeLeaves(ctx context.Context, id Identity, start, end int64) ([][]byte, error) {
	var out [][]byte
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select leaf from app.tlog_leaves where idx >= $1 and idx < $2 order by idx",
			start, end)
		var err error
		out, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
		return err
	})
	return out, err
}

// Cosignature is a stored witness co-signature with the size and root it signs (TL-14).
type Cosignature struct {
	Kid   []byte
	Size  int64
	Root  []byte
	Cosig []byte
}

// TreeCosignatures returns the stored co-signatures, the largest size first (public).
func (s *Store) TreeCosignatures(ctx context.Context) ([]Cosignature, error) {
	var out []Cosignature
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select p_kid, p_size, p_root, p_cosig from app.tlog_cosignatures()")
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Cosignature, error) {
			var c Cosignature
			err := r.Scan(&c.Kid, &c.Size, &c.Root, &c.Cosig)
			return c, err
		})
		return err
	})
	return out, err
}

// PutTreeCosignature stores a co-signature the API server checked if it is newer than the stored one of the
// witness (a larger size, or the same size and a later witness time) and the size does not exceed the tree. It
// reports whether it was stored (public).
func (s *Store) PutTreeCosignature(ctx context.Context, c Cosignature, witnessTime int64) (bool, error) {
	var stored bool
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.tlog_put_cosignature($1, $2, $3, $4, $5)", c.Kid, c.Size, c.Root,
			witnessTime, c.Cosig).Scan(&stored)
	})
	return stored, err
}
