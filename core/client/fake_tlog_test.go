package client_test

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
)

// fakeTransparency serves TransparencyService over memserver: the public calls without a session, the leaves with
// one.
type fakeTransparency struct{ f *fake }

var _ symbolonv1connect.TransparencyServiceHandler = fakeTransparency{}

func (x fakeTransparency) GetTreeHead(ctx context.Context, req *symbolonv1.GetTreeHeadRequest) (*symbolonv1.GetTreeHeadResponse, error) {
	h, err := x.f.mem.Session(logs.ID{}).GetTreeHead(ctx, req.GetOrigin())
	if err != nil {
		return nil, codeOf(err)
	}
	out := &symbolonv1.GetTreeHeadResponse{Size: h.Size, Root: h.Root[:], Checkpoint: h.Checkpoint, LogKey: h.LogKey}
	for _, r := range h.Records {
		out.Records = append(out.Records, &symbolonv1.CosignerRecord{Name: r.Name, Note: r.Note})
	}
	return out, nil
}

func (x fakeTransparency) GetConsistencyProof(ctx context.Context, req *symbolonv1.GetConsistencyProofRequest) (*symbolonv1.GetConsistencyProofResponse, error) {
	p, err := x.f.mem.Session(logs.ID{}).GetConsistencyProof(ctx, req.GetFrom(), req.GetTo())
	if err != nil {
		return nil, codeOf(err)
	}
	out := &symbolonv1.GetConsistencyProofResponse{}
	for _, h := range p {
		out.Proof = append(out.Proof, h[:])
	}
	return out, nil
}

func (x fakeTransparency) AddCosignature(ctx context.Context, req *symbolonv1.AddCosignatureRequest) (*symbolonv1.AddCosignatureResponse, error) {
	r := req.GetRecord()
	stored, err := x.f.mem.Session(logs.ID{}).AddRecord(ctx, tlog.Record{Name: r.GetName(), Note: r.GetNote()})
	if err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.AddCosignatureResponse{Stored: stored}, nil
}

func (x fakeTransparency) GetTreeLeaves(ctx context.Context, req *symbolonv1.GetTreeLeavesRequest) (*symbolonv1.GetTreeLeavesResponse, error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	l, err := x.f.mem.Session(s.account).GetTreeLeaves(ctx, req.GetStart(), req.GetEnd())
	if err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.GetTreeLeavesResponse{Leaves: l}, nil
}
