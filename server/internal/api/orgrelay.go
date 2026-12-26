package api

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// orgRelayServer implements OrgRelayService (spec/13 §2 QR-2): opaque proposals and approvals of an
// org's owners and admins; the database enforces who may use the relay and the limits.
type orgRelayServer struct{ *server }

func (s orgRelayServer) PutOrgProposal(ctx context.Context, m *symbolonv1.PutOrgProposalRequest) (*symbolonv1.PutOrgProposalResponse, error) {
	id, err := identity(ctx)
	if err == nil {
		err = s.st.PutOrgProposal(ctx, id, id16(m.GetOrgId()), id16(m.GetProposalId()), m.GetPayload(),
			m.GetExpiresAt().AsTime())
	}
	return &symbolonv1.PutOrgProposalResponse{}, alreadyExists(err)
}

func (s orgRelayServer) PutOrgApproval(ctx context.Context, m *symbolonv1.PutOrgApprovalRequest) (*symbolonv1.PutOrgApprovalResponse, error) {
	id, err := identity(ctx)
	if err == nil {
		err = s.st.PutOrgApproval(ctx, id, id16(m.GetOrgId()), id16(m.GetProposalId()), m.GetPayload())
	}
	return &symbolonv1.PutOrgApprovalResponse{}, err
}

func (s orgRelayServer) ListOrgProposals(ctx context.Context, req *symbolonv1.ListOrgProposalsRequest) (*symbolonv1.ListOrgProposalsResponse, error) {
	id, err := identity(ctx)
	var list []store.OrgProposal
	if err == nil {
		list, err = s.st.ListOrgProposals(ctx, id, id16(req.GetOrgId()))
	}
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListOrgProposalsResponse{}
	for _, p := range list {
		op := &symbolonv1.OrgProposal{ProposalId: p.ID[:], Payload: p.Payload, ExpiresAt: ts(p.Expires)}
		for _, a := range p.Approvals {
			op.Approvals = append(op.Approvals, &symbolonv1.OrgApproval{AccountId: a.Account[:], Payload: a.Payload})
		}
		res.Proposals = append(res.Proposals, op)
	}
	return res, nil
}

func (s orgRelayServer) DeleteOrgProposal(ctx context.Context, m *symbolonv1.DeleteOrgProposalRequest) (*symbolonv1.DeleteOrgProposalResponse, error) {
	id, err := identity(ctx)
	if err == nil {
		err = s.st.DeleteOrgProposal(ctx, id, id16(m.GetOrgId()), id16(m.GetProposalId()))
	}
	return &symbolonv1.DeleteOrgProposalResponse{}, err
}
