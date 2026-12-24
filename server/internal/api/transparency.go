package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

// transparencyServer implements TransparencyService (spec/20 TL-11…TL-14) over translog.Log, which computes roots
// and proofs and checks records; the leaves go only to account sessions (TL-13).
type transparencyServer struct{ *server }

var errBadTree = connect.NewError(connect.CodeInvalidArgument, errors.New("invalid input"))

// treeError maps an error of the log.
func treeError(ctx context.Context, err error) error {
	if errors.Is(err, translog.ErrInput) {
		return errBadTree
	}
	return toConnect(ctx, err)
}

func (s transparencyServer) GetTreeHead(ctx context.Context, req *connect.Request[symbolonv1.GetTreeHeadRequest]) (*connect.Response[symbolonv1.GetTreeHeadResponse], error) {
	if req.Msg.GetOrigin() != s.log.Origin() {
		return nil, errBadTree
	}
	head, err := s.log.Head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	records, err := s.log.Records(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	out := &symbolonv1.GetTreeHeadResponse{Size: head.Size, Root: head.Root[:], Checkpoint: s.log.Checkpoint(), LogKey: s.log.LogKey()}
	for _, r := range records {
		out.Records = append(out.Records, &symbolonv1.CosignerRecord{Name: r.Name, Note: r.Note})
	}
	return connect.NewResponse(out), nil
}

func (s transparencyServer) GetConsistencyProof(ctx context.Context, req *connect.Request[symbolonv1.GetConsistencyProofRequest]) (*connect.Response[symbolonv1.GetConsistencyProofResponse], error) {
	p, err := s.log.Proof(ctx, req.Msg.GetFrom(), req.Msg.GetTo())
	if err != nil {
		return nil, treeError(ctx, err)
	}
	out := &symbolonv1.GetConsistencyProofResponse{}
	for _, h := range p {
		out.Proof = append(out.Proof, h[:])
	}
	return connect.NewResponse(out), nil
}

func (s transparencyServer) AddCosignature(ctx context.Context, req *connect.Request[symbolonv1.AddCosignatureRequest]) (*connect.Response[symbolonv1.AddCosignatureResponse], error) {
	stored, err := s.log.Add(ctx, req.Msg.GetRecord().GetName(), req.Msg.GetRecord().GetNote())
	if err != nil {
		return nil, treeError(ctx, err)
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
	head, err := s.log.Head(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if end > head.Size {
		return nil, errBadTree
	}
	leaves, err := s.st.TreeLeaves(ctx, id, int64(start), int64(end)) //nolint:gosec // G115: end <= head.Size
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetTreeLeavesResponse{Leaves: leaves}), nil
}
