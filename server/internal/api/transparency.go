package api

import (
	"context"
	"errors"
	"sync"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// transparencyServer implements TransparencyService (spec/20 TL-11…TL-14). The database appends the leaves with the
// account-log entries and keeps the tree's compact range; this layer computes roots and proofs with core/tlog,
// serves leaves only to account sessions, and keeps co-signatures of the witnesses the operator allows after
// checking them (TL-14, TL-15: they protect the server's storage, clients verify everything themselves).
type transparencyServer struct{ *server }

var errBadTree = connect.NewError(connect.CodeInvalidArgument, errors.New("invalid input"))

// head returns the size, root and compact range of the current tree.
func (s transparencyServer) head(ctx context.Context) (uint64, tlog.Hash, error) {
	size, nodes, err := s.st.TreeHead(ctx)
	if err != nil {
		return 0, tlog.Hash{}, err
	}
	hs := make([]tlog.Hash, len(nodes))
	for i, n := range nodes {
		copy(hs[i][:], n)
	}
	f, err := tlog.NewFrontier(uint64(size), hs) //nolint:gosec // G115: the database keeps size >= 0
	if err != nil {
		return 0, tlog.Hash{}, err
	}
	return f.Size(), f.Root(), nil
}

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

func (s transparencyServer) GetTreeHead(ctx context.Context, req *connect.Request[symbolonv1.GetTreeHeadRequest]) (*connect.Response[symbolonv1.GetTreeHeadResponse], error) {
	if req.Msg.GetOrigin() != s.origin {
		return nil, errBadTree
	}
	size, root, err := s.head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	cs, err := s.st.TreeCosignatures(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	out := &symbolonv1.GetTreeHeadResponse{Size: size, Root: root[:]}
	for _, c := range cs {
		if !s.allowed(c.Kid) {
			continue
		}
		out.Cosignatures = append(out.Cosignatures, &symbolonv1.Cosignature{Size: uint64(c.Size), Root: c.Root, //nolint:gosec // G115: size >= 1 in the database
			Cosig: c.Cosig})
	}
	return connect.NewResponse(out), nil
}

// allowed reports whether a witness kid is in the operator's list (SYMBOLON_WITNESSES).
func (s transparencyServer) allowed(kid []byte) bool {
	for _, k := range s.witnesses {
		if string(k[:]) == string(kid) {
			return true
		}
	}
	return false
}

// GetConsistencyProof serves the proof for 0 < from ≤ to ≤ size (TL-12) from the tree cache: O(log² n) hashes per
// request; the database is read only for leaves appended since the last request.
func (s transparencyServer) GetConsistencyProof(ctx context.Context, req *connect.Request[symbolonv1.GetConsistencyProofRequest]) (*connect.Response[symbolonv1.GetConsistencyProofResponse], error) {
	from, to := req.Msg.GetFrom(), req.Msg.GetTo()
	if from == 0 { // also refused by the request's validation; the empty tree needs no proof
		return nil, errBadTree
	}
	if from > to {
		return nil, errBadTree
	}
	size, root, err := s.head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if to > size {
		return nil, errBadTree
	}
	var p []tlog.Hash
	err = s.tree.with(ctx, size, root, func(t *tlog.Tree) error {
		var perr error
		p, perr = t.ConsistencyProof(from, to) // 0 < from <= to <= size (checked)
		return perr
	})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	out := &symbolonv1.GetConsistencyProofResponse{}
	for _, h := range p {
		out.Proof = append(out.Proof, h[:])
	}
	return connect.NewResponse(out), nil
}

func (s transparencyServer) AddCosignature(ctx context.Context, req *connect.Request[symbolonv1.AddCosignatureRequest]) (*connect.Response[symbolonv1.AddCosignatureResponse], error) {
	in := req.Msg.GetCosignature()
	c, err := tlog.DecodeCosig(in.GetCosig())
	if err != nil {
		return nil, errBadTree
	}
	var root tlog.Hash
	copy(root[:], in.GetRoot())
	kid, err := c.Verify(tlog.NewHead(s.origin, in.GetSize(), root))
	if err != nil {
		return nil, errBadTree
	}
	if !s.allowed(kid[:]) {
		return nil, errBadTree
	}
	// TL-15: a time more than tlog.MaxAhead after the server's clock is refused; this also bounds it below 2^63.
	if tlog.Ahead(c.Time, uint64(s.now().Unix())) { //nolint:gosec // G115: a clock after 1970
		return nil, errBadTree
	}
	size, head, err := s.head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if in.GetSize() > size {
		return nil, errBadTree
	}
	var at tlog.Hash
	err = s.tree.with(ctx, size, head, func(t *tlog.Tree) error {
		var rerr error
		at, rerr = t.Root(in.GetSize()) // <= size (checked)
		return rerr
	})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if at != root {
		return nil, errBadTree
	}
	stored, err := s.st.PutTreeCosignature(ctx, storeCosig(kid, in), int64(c.Time)) //nolint:gosec // G115: at most the server's clock plus tlog.MaxAhead (TL-15)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.AddCosignatureResponse{Stored: stored}), nil
}

func (s transparencyServer) GetTreeLeaves(ctx context.Context, req *connect.Request[symbolonv1.GetTreeLeavesRequest]) (*connect.Response[symbolonv1.GetTreeLeavesResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	start, end := req.Msg.GetStart(), req.Msg.GetEnd()
	if start > end {
		return nil, errBadTree
	}
	if end-start > tlog.LeavesPage {
		return nil, errBadTree
	}
	size, _, err := s.head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if end > size {
		return nil, errBadTree
	}
	leaves, err := s.st.TreeLeaves(ctx, id, int64(start), int64(end)) //nolint:gosec // G115: end <= size
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetTreeLeavesResponse{Leaves: leaves}), nil
}

// storeCosig is the stored form of a checked co-signature.
func storeCosig(kid crypto.Kid, in *symbolonv1.Cosignature) store.Cosignature {
	return store.Cosignature{Kid: kid[:], Size: int64(in.GetSize()), Root: in.GetRoot(), Cosig: in.GetCosig()} //nolint:gosec // G115: size <= the tree size
}
