package store

import (
	"context"
	"time"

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

// TreeRecord is the newest record of a co-signer (spec/20 TL-14): a signed note with its size and time.
type TreeRecord struct {
	Name string
	Size int64
	Time int64 // the co-signer's time (CO-2), in seconds since 1970
	Note []byte
}

// TreeRecords returns the stored records of an origin, ordered by co-signer (public).
func (s *Store) TreeRecords(ctx context.Context, origin string) ([]TreeRecord, error) {
	var out []TreeRecord
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select p_cosigner, p_size, p_time, p_note from app.tlog_records_of($1)", origin)
		var err error
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[TreeRecord])
		return err
	})
	return out, err
}

// PutTreeRecord stores a record the API server checked if it is newer than the stored one of the co-signer (a larger
// size, the same size and a later time, or another origin) and the size does not exceed the tree. It reports whether it
// was stored (public).
func (s *Store) PutTreeRecord(ctx context.Context, origin string, r TreeRecord) (bool, error) {
	var stored bool
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.tlog_put_record($1, $2, $3, $4, $5)", origin, r.Name, r.Size, r.Time,
			r.Note).Scan(&stored)
	})
	return stored, err
}

// TakeTreeResume takes the operator's confirmation for a missing consistency lock (LK-3b): the size and root of the tree
// the operator confirmed. ErrNotFound without one from the last hour.
func (s *Store) TakeTreeResume(ctx context.Context) (size int64, root []byte, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select p_size, p_root from app.tlog_take_resume()").Scan(&size, &root)
	})
	return size, root, err
}

// SignerLock is the advisory lock of the one process that signs checkpoints (LK-3), held by a connection of its own:
// the database drops it when the process or the connection ends.
type SignerLock struct{ conn *pgx.Conn }

// LockTreeSigner takes the lock, or returns nil without an error if another process holds it.
func (s *Store) LockTreeSigner(ctx context.Context) (*SignerLock, error) {
	c, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	var ok bool
	err = c.QueryRow(ctx, "select pg_try_advisory_lock(hashtextextended('tlog-signer', 0))").Scan(&ok)
	if ok {
		return &SignerLock{c.Hijack()}, nil
	}
	c.Release()
	return nil, err
}

// Held returns an error once the connection, and with it the lock, is gone.
func (l *SignerLock) Held(ctx context.Context) error { return l.conn.Ping(ctx) }

// Close releases the lock at once: the database notices the end of a connection only a little later.
func (l *SignerLock) Close(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _ = l.conn.Exec(ctx, "select pg_advisory_unlock_all()")
	_ = l.conn.Close(ctx)
}

// TreeHead is Store.TreeHead for the owner role.
func (a *Admin) TreeHead(ctx context.Context) (size int64, frontier [][]byte, err error) {
	err = a.conn.QueryRow(ctx, "select size, frontier from app.tlog_tree").Scan(&size, &frontier)
	return size, frontier, err
}

// ConfirmTree stores the operator's confirmation of a tree for TakeTreeResume (LK-3b); a new one replaces the last.
func (a *Admin) ConfirmTree(ctx context.Context, size int64, root []byte) error {
	_, err := a.conn.Exec(ctx, `insert into app.tlog_resume (size, root) values ($1, $2)
	                            on conflict (id) do update set size = excluded.size, root = excluded.root, created_at = now()`,
		size, root)
	return err
}
