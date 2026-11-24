package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// transparencyServer implements TransparencyService (spec/20 TL-11…TL-14). The database appends the leaves with the
// account-log entries and keeps the tree's compact range; this layer computes roots and proofs with core/tlog,
// serves leaves only to account sessions, and keeps co-signatures of the witnesses the operator allows after
// checking them (TL-14: they protect the server's storage, clients verify everything themselves).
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

// leafHashes returns the hashes of the first n leaves.
func (s transparencyServer) leafHashes(ctx context.Context, n uint64) ([]tlog.Hash, error) {
	rows, err := s.st.TreeLeafHashes(ctx, int64(n)) //nolint:gosec // G115: n is at most the tree size
	if err != nil {
		return nil, err
	}
	out := make([]tlog.Hash, len(rows))
	for i, r := range rows {
		copy(out[i][:], r)
	}
	return out, nil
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

func (s transparencyServer) GetConsistencyProof(ctx context.Context, req *connect.Request[symbolonv1.GetConsistencyProofRequest]) (*connect.Response[symbolonv1.GetConsistencyProofResponse], error) {
	from, to := req.Msg.GetFrom(), req.Msg.GetTo()
	size, _, err := s.head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if to > size {
		return nil, errBadTree
	}
	if from > to {
		return nil, errBadTree
	}
	hs, err := s.leafHashes(ctx, to)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	p, _ := tlog.ConsistencyProof(hs, from) // 0 < from <= to = len(hs) (validated)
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
	size, _, err := s.head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if in.GetSize() > size {
		return nil, errBadTree
	}
	hs, err := s.leafHashes(ctx, in.GetSize())
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if tlog.Root(hs) != root {
		return nil, errBadTree
	}
	stored, err := s.st.PutTreeCosignature(ctx, storeCosig(kid, in), int64(c.Time)) //nolint:gosec // G115: a witness's clock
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
