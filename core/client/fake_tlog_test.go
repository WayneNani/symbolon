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

func (x fakeTransparency) GetTreeHead(ctx context.Context, _ *connect.Request[symbolonv1.GetTreeHeadRequest]) (*connect.Response[symbolonv1.GetTreeHeadResponse], error) {
	h, _ := x.f.mem.Session(logs.ID{}).GetTreeHead(ctx)
	out := &symbolonv1.GetTreeHeadResponse{Size: h.Size, Root: h.Root[:]}
	for _, c := range h.Cosigs {
		out.Cosignatures = append(out.Cosignatures, &symbolonv1.Cosignature{Size: c.Size, Root: c.Root[:], Cosig: c.Cosig})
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
	c := req.Msg.GetCosignature()
	var root tlog.Hash
	copy(root[:], c.GetRoot())
	stored, err := x.f.mem.Session(logs.ID{}).AddCosignature(ctx, tlog.ServedCosig{Size: c.GetSize(), Root: root,
		Cosig: c.GetCosig()})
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
