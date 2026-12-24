package client_test

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
)

// fakeTransparency serves TransparencyService over memserver: the public calls without a session, the leaves with
// one.
type fakeTransparency struct{ f *fake }

var _ symbolonv1connect.TransparencyServiceHandler = fakeTransparency{}

func (x fakeTransparency) GetTreeHead(ctx context.Context, req *connect.Request[symbolonv1.GetTreeHeadRequest]) (*connect.Response[symbolonv1.GetTreeHeadResponse], error) {
	h, err := x.f.mem.Session(logs.ID{}).GetTreeHead(ctx, req.Msg.GetOrigin())
	if err != nil {
		return nil, codeOf(err)
	}
	out := &symbolonv1.GetTreeHeadResponse{Size: h.Size, Root: h.Root[:], Checkpoint: h.Checkpoint, LogKey: h.LogKey}
	for _, r := range h.Records {
		out.Records = append(out.Records, &symbolonv1.CosignerRecord{Name: r.Name, Note: r.Note})
	}
	return connect.NewResponse(out), nil
}

func (x fakeTransparency) GetConsistencyProof(ctx context.Context, req *connect.Request[symbolonv1.GetConsistencyProofRequest]) (*connect.Response[symbolonv1.GetConsistencyProofResponse], error) {
	p, err := x.f.mem.Session(logs.ID{}).GetConsistencyProof(ctx, req.Msg.GetFrom(), req.Msg.GetTo())
	if err != nil {
		return nil, codeOf(err)
	}
	out := &symbolonv1.GetConsistencyProofResponse{}
	for _, h := range p {
		out.Proof = append(out.Proof, h[:])
	}
	return connect.NewResponse(out), nil
}

func (x fakeTransparency) AddCosignature(ctx context.Context, req *connect.Request[symbolonv1.AddCosignatureRequest]) (*connect.Response[symbolonv1.AddCosignatureResponse], error) {
	r := req.Msg.GetRecord()
	stored, err := x.f.mem.Session(logs.ID{}).AddRecord(ctx, tlog.Record{Name: r.GetName(), Note: r.GetNote()})
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.AddCosignatureResponse{Stored: stored}), nil
}

func (x fakeTransparency) GetTreeLeaves(ctx context.Context, req *connect.Request[symbolonv1.GetTreeLeavesRequest]) (*connect.Response[symbolonv1.GetTreeLeavesResponse], error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	l, err := x.f.mem.Session(s.account).GetTreeLeaves(ctx, req.Msg.GetStart(), req.Msg.GetEnd())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.GetTreeLeavesResponse{Leaves: l}), nil
}
