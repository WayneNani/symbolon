package api

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// orgRelayServer implements OrgRelayService (spec/13 §2 QR-2, migration 00014): opaque proposals and approvals of an
// org's owners and admins; the database enforces who may use the relay and the limits.
type orgRelayServer struct{ *server }

func (s orgRelayServer) PutOrgProposal(ctx context.Context, req *connect.Request[symbolonv1.PutOrgProposalRequest]) (*connect.Response[symbolonv1.PutOrgProposalResponse], error) {
	id, err := identity(ctx)
	m := req.Msg
	if err == nil {
		err = s.st.PutOrgProposal(ctx, id, id16(m.GetOrgId()), id16(m.GetProposalId()), m.GetPayload(),
			m.GetExpiresAt().AsTime())
	}
	if err != nil {
		return nil, toConnect(ctx, alreadyExists(err))
	}
	return connect.NewResponse(&symbolonv1.PutOrgProposalResponse{}), nil
}

func (s orgRelayServer) PutOrgApproval(ctx context.Context, req *connect.Request[symbolonv1.PutOrgApprovalRequest]) (*connect.Response[symbolonv1.PutOrgApprovalResponse], error) {
	id, err := identity(ctx)
	m := req.Msg
	if err == nil {
		err = s.st.PutOrgApproval(ctx, id, id16(m.GetOrgId()), id16(m.GetProposalId()), m.GetPayload())
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PutOrgApprovalResponse{}), nil
}

func (s orgRelayServer) ListOrgProposals(ctx context.Context, req *connect.Request[symbolonv1.ListOrgProposalsRequest]) (*connect.Response[symbolonv1.ListOrgProposalsResponse], error) {
	id, err := identity(ctx)
	var list []store.OrgProposal
	if err == nil {
		list, err = s.st.ListOrgProposals(ctx, id, id16(req.Msg.GetOrgId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListOrgProposalsResponse{}
	for _, p := range list {
		op := &symbolonv1.OrgProposal{ProposalId: p.ID[:], Payload: p.Payload, ExpiresAt: ts(p.Expires)}
		for _, a := range p.Approvals {
			op.Approvals = append(op.Approvals, &symbolonv1.OrgApproval{AccountId: a.Account[:], Payload: a.Payload})
		}
		res.Proposals = append(res.Proposals, op)
	}
	return connect.NewResponse(res), nil
}

func (s orgRelayServer) DeleteOrgProposal(ctx context.Context, req *connect.Request[symbolonv1.DeleteOrgProposalRequest]) (*connect.Response[symbolonv1.DeleteOrgProposalResponse], error) {
	id, err := identity(ctx)
	m := req.Msg
	if err == nil {
		err = s.st.DeleteOrgProposal(ctx, id, id16(m.GetOrgId()), id16(m.GetProposalId()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.DeleteOrgProposalResponse{}), nil
}
