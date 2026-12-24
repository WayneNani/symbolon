package translog

import (
	"context"
	"errors"
	"sync"

	"github.com/WayneNani/symbolon/core/tlog"
)

// leafSource returns the leaf hashes with from ≤ index < upto in order (store.Store.TreeLeafHashes).
type leafSource func(ctx context.Context, from, upto int64) ([][]byte, error)

// treeCache is this API process's copy of the tree with every perfect subtree's root (tlog.Tree). It is extended
// from the database's leaf hashes only when the tree grew, so that a public proof or root at any size costs
// O(log² n) hashes instead of reading and hashing every leaf per anonymous request (TL-12). It holds about 64 bytes
// per leaf. Nothing it serves is trusted by clients or witnesses: they verify every proof.
type treeCache struct {
	mu     sync.Mutex
	tree   tlog.Tree
	leaves leafSource
}

// errTreeMismatch: the database's leaves do not produce the root of its frontier.
var errTreeMismatch = errors.New("transparency: leaf hashes do not match the tree head")

// with brings the cache to the database's tree of size leaves with root and runs fn on it under the lock. A cache
// that does not produce that root (the database was restored from a backup and grew again) is rebuilt once.
func (c *treeCache) with(ctx context.Context, size uint64, root tlog.Hash, fn func(t *tlog.Tree) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.reach(ctx, size); err != nil {
		return err
	}
	if !c.matches(size, root) {
		c.tree = tlog.Tree{}
		if err := c.reach(ctx, size); err != nil {
			return err
		}
		if !c.matches(size, root) {
			return errTreeMismatch
		}
	}
	return fn(&c.tree)
}

// reach appends the leaf hashes the cache lacks up to size (another request may have extended it further).
func (c *treeCache) reach(ctx context.Context, size uint64) error {
	from := c.tree.Size()
	if from >= size {
		return nil
	}
	rows, err := c.leaves(ctx, int64(from), int64(size)) //nolint:gosec // G115: sizes of the database's tree
	if err != nil {
		return err
	}
	for _, r := range rows {
		var h tlog.Hash
		copy(h[:], r)
		c.tree.Append(h)
	}
	return nil
}

// matches reports whether the cache's root at size is root (false if it does not reach size).
func (c *treeCache) matches(size uint64, root tlog.Hash) bool {
	r, err := c.tree.Root(size)
	if err != nil {
		return false
	}
	return r == root
}
