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
func treeError(err error) error {
	if errors.Is(err, translog.ErrInput) {
		return errBadTree
	}
	return err
}

func (s transparencyServer) GetTreeHead(ctx context.Context, req *symbolonv1.GetTreeHeadRequest) (*symbolonv1.GetTreeHeadResponse, error) {
	if req.GetOrigin() != s.log.Origin() {
		return nil, errBadTree
	}
	head, err := s.log.Head(ctx)
	if err != nil {
		return nil, err
	}
	records, err := s.log.Records(ctx)
	if err != nil {
		return nil, err
	}
	out := &symbolonv1.GetTreeHeadResponse{Size: head.Size, Root: head.Root[:], Checkpoint: s.log.Checkpoint(), LogKey: s.log.LogKey()}
	for _, r := range records {
		out.Records = append(out.Records, &symbolonv1.CosignerRecord{Name: r.Name, Note: r.Note})
	}
	return out, nil
}

func (s transparencyServer) GetConsistencyProof(ctx context.Context, req *symbolonv1.GetConsistencyProofRequest) (*symbolonv1.GetConsistencyProofResponse, error) {
	p, err := s.log.Proof(ctx, req.GetFrom(), req.GetTo())
	if err != nil {
		return nil, treeError(err)
	}
	out := &symbolonv1.GetConsistencyProofResponse{}
	for _, h := range p {
		out.Proof = append(out.Proof, h[:])
	}
	return out, nil
}

func (s transparencyServer) AddCosignature(ctx context.Context, req *symbolonv1.AddCosignatureRequest) (*symbolonv1.AddCosignatureResponse, error) {
	stored, err := s.log.Add(ctx, req.GetRecord().GetName(), req.GetRecord().GetNote())
	if err != nil {
		return nil, treeError(err)
	}
	return &symbolonv1.AddCosignatureResponse{Stored: stored}, nil
}

func (s transparencyServer) GetTreeLeaves(ctx context.Context, req *symbolonv1.GetTreeLeavesRequest) (*symbolonv1.GetTreeLeavesResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	start, end := req.GetStart(), req.GetEnd()
	if start > end {
		return nil, errBadTree
	}
	if end-start > tlog.LeavesPage {
		return nil, errBadTree
	}
	head, err := s.log.Head(ctx)
	if err != nil {
		return nil, err
	}
	if end > head.Size {
		return nil, errBadTree
	}
	leaves, err := s.st.TreeLeaves(ctx, id, int64(start), int64(end)) //nolint:gosec // G115: end <= head.Size
	if err != nil {
		return nil, err
	}
	return &symbolonv1.GetTreeLeavesResponse{Leaves: leaves}, nil
}
