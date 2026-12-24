// Package translog is the server's side of the transparency log (spec/20 §3): roots and proofs of the tree the
// database holds, the records of the co-signers (TL-14), and the one process that signs checkpoints with the log key
// behind the consistency lock (LK-3) and pushes them to witnesses that speak tlog-witness (WP-1, WP-2).
//
// Clients and witnesses trust nothing of it: they verify every root, proof and co-signature. The checks here protect the
// server's storage, and the log key from signing two trees.
package translog

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// ErrInput is a request the log refuses: sizes outside the tree, or a record that TL-14 does not allow.
var ErrInput = errors.New("translog: invalid input")

// Config configures a Log.
type Config struct {
	Store     *store.Store
	Origin    string             // the origin of every checkpoint (CP-1, tlog.Origin)
	Key       *crypto.NoteSigner // the log key (LK-1); nil: nothing is signed and no record is kept
	Witnesses []Witness          // the co-signers the operator allows (ParseWitnesses)
	Now       func() time.Time   // nil: time.Now
}

// Log answers the public API (TL-12, TL-14).
type Log struct {
	cfg        Config
	key        tlog.VerifierKey
	tree       treeCache
	checkpoint atomic.Pointer[tlog.Note] // the newest signed checkpoint, set by the Signer of this process
}

// New returns the log of cfg.
func New(cfg Config) *Log {
	l := &Log{cfg: cfg, tree: treeCache{leaves: cfg.Store.TreeLeafHashes}}
	if l.cfg.Now == nil {
		l.cfg.Now = time.Now
	}
	if cfg.Key != nil {
		l.key = tlog.NewVerifierKey(cfg.Key.Key())
	}
	return l
}

// Origin returns the origin of the log's checkpoints.
func (l *Log) Origin() string { return l.cfg.Origin }

// LogKey returns the verifier key of the log key for information (LK-4), empty without one.
func (l *Log) LogKey() string {
	if l.cfg.Key == nil {
		return ""
	}
	return l.key.String()
}

// Checkpoint returns the newest signed checkpoint as a note, nil if this process signs none (yet, or because the lock
// refuses).
func (l *Log) Checkpoint() []byte {
	n := l.checkpoint.Load()
	if n == nil {
		return nil
	}
	return n.Encode()
}

// HeadOf returns the head of a tree from its size and compact range as the database keeps them.
func HeadOf(origin string, size int64, frontier [][]byte) (tlog.Checkpoint, error) {
	hs := make([]tlog.Hash, len(frontier))
	for i, n := range frontier {
		copy(hs[i][:], n)
	}
	f, err := tlog.NewFrontier(uint64(size), hs) //nolint:gosec // G115: the database keeps size >= 0
	if err != nil {
		return tlog.Checkpoint{}, err
	}
	return tlog.Checkpoint{Origin: origin, Size: f.Size(), Root: f.Root()}, nil
}

// Head returns the current head, unsigned.
func (l *Log) Head(ctx context.Context) (tlog.Checkpoint, error) {
	size, frontier, err := l.cfg.Store.TreeHead(ctx)
	if err != nil {
		return tlog.Checkpoint{}, err
	}
	return HeadOf(l.cfg.Origin, size, frontier)
}

// at runs fn on the current tree and its head.
func (l *Log) at(ctx context.Context, fn func(t *tlog.Tree, head tlog.Checkpoint) error) error {
	head, err := l.Head(ctx)
	if err != nil {
		return err
	}
	return l.tree.with(ctx, head.Size, head.Root, func(t *tlog.Tree) error { return fn(t, head) })
}

// Proof returns the consistency proof for 0 < from ≤ to ≤ size (ErrInput otherwise: the empty tree needs none): O(log² n)
// hashes from the tree cache; the database is read only for leaves appended since the last call.
func (l *Log) Proof(ctx context.Context, from, to uint64) ([]tlog.Hash, error) {
	if from == 0 || from > to {
		return nil, ErrInput
	}
	var p []tlog.Hash
	err := l.at(ctx, func(t *tlog.Tree, head tlog.Checkpoint) (err error) {
		if to > head.Size {
			return ErrInput
		}
		p, err = t.ConsistencyProof(from, to)
		return err
	})
	return p, err
}

// holds reports whether c is the head of a prefix of the current tree.
func (l *Log) holds(ctx context.Context, c tlog.Checkpoint) (ok bool, err error) {
	err = l.at(ctx, func(t *tlog.Tree, head tlog.Checkpoint) error {
		ok = prefix(t, head, c)
		return nil
	})
	return ok, err
}

// prefix reports whether c is the head of a prefix of the tree with the given head. The cached tree t may be larger than
// the head: after a restore it still holds leaves that the database lost.
func prefix(t *tlog.Tree, head, c tlog.Checkpoint) bool {
	if c.Size > head.Size {
		return false
	}
	root, _ := t.Root(c.Size) // t holds at least head.Size leaves
	return root == c.Root
}

// Records returns the newest record of each co-signer the operator lists.
func (l *Log) Records(ctx context.Context) ([]store.TreeRecord, error) {
	rs, err := l.cfg.Store.TreeRecords(ctx, l.cfg.Origin)
	return slices.DeleteFunc(rs, func(r store.TreeRecord) bool {
		return !slices.ContainsFunc(l.cfg.Witnesses, func(w Witness) bool { return w.Name() == r.Name })
	}), err
}

// Add stores a co-signer's record (TL-14) and reports whether it was newer than the stored one. ErrInput unless the
// co-signer is listed, the note carries a valid line of the log key and one of every key of the co-signer (CO-1), its
// times hold (CO-2, TL-15) and its checkpoint is a prefix of the tree. Other lines are dropped.
func (l *Log) Add(ctx context.Context, name string, note []byte) (bool, error) {
	i := slices.IndexFunc(l.cfg.Witnesses, func(w Witness) bool { return w.Name() == name })
	if i < 0 || l.cfg.Key == nil {
		return false, ErrInput
	}
	w := l.cfg.Witnesses[i]
	n, err := tlog.ParseNote(note, l.cfg.Origin)
	if err != nil {
		return false, ErrInput
	}
	if signed, err := n.CheckLog(l.key); err != nil || !signed {
		return false, ErrInput
	}
	at, err := n.Cosigned(w.Cosigner, uint64(l.cfg.Now().Unix())) //nolint:gosec // G115: a clock after 1970
	if err != nil || n.Size == 0 {
		return false, ErrInput
	}
	ok, err := l.holds(ctx, n.Checkpoint)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, ErrInput
	}
	return l.cfg.Store.PutTreeRecord(ctx, l.cfg.Origin, store.TreeRecord{Name: name,
		Size: int64(n.Size), Time: int64(at), //nolint:gosec // G115: at most the tree's size, and the clock plus tlog.MaxAhead
		Note: n.Record(l.key, w.Cosigner).Encode()})
}
