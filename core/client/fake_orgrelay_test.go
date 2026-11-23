package client_test

import (
	"context"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
)

// fakeRelay serves OrgRelayService over memserver.
type fakeRelay struct{ f *fake }

var _ symbolonv1connect.OrgRelayServiceHandler = fakeRelay{}

func (r fakeRelay) PutOrgProposal(ctx context.Context, req *connect.Request[symbolonv1.PutOrgProposalRequest]) (*connect.Response[symbolonv1.PutOrgProposalResponse], error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	msg := req.Msg
	if err := m.PutOrgProposal(ctx, id(msg.GetOrgId()), id(msg.GetProposalId()), msg.GetPayload(),
		uint64(msg.GetExpiresAt().AsTime().Unix())); err != nil { //nolint:gosec // G115: test clock
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutOrgProposalResponse{}), nil
}

func (r fakeRelay) PutOrgApproval(ctx context.Context, req *connect.Request[symbolonv1.PutOrgApprovalRequest]) (*connect.Response[symbolonv1.PutOrgApprovalResponse], error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	msg := req.Msg
	if err := m.PutOrgApproval(ctx, id(msg.GetOrgId()), id(msg.GetProposalId()), msg.GetPayload()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutOrgApprovalResponse{}), nil
}

func (r fakeRelay) ListOrgProposals(ctx context.Context, req *connect.Request[symbolonv1.ListOrgProposalsRequest]) (*connect.Response[symbolonv1.ListOrgProposalsResponse], error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.ListOrgProposals(ctx, id(req.Msg.GetOrgId()))
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.ListOrgProposalsResponse{}
	for _, p := range list {
		op := &symbolonv1.OrgProposal{ProposalId: p.ID[:], Payload: p.Payload, ExpiresAt: timestamppb.New(time.Unix(0, 0))}
		for _, a := range p.Approvals {
			op.Approvals = append(op.Approvals, &symbolonv1.OrgApproval{AccountId: a.Account[:], Payload: a.Payload})
		}
		res.Proposals = append(res.Proposals, op)
	}
	return connect.NewResponse(res), nil
}

func (r fakeRelay) DeleteOrgProposal(ctx context.Context, req *connect.Request[symbolonv1.DeleteOrgProposalRequest]) (*connect.Response[symbolonv1.DeleteOrgProposalResponse], error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.DeleteOrgProposal(ctx, id(req.Msg.GetOrgId()), id(req.Msg.GetProposalId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.DeleteOrgProposalResponse{}), nil
}
