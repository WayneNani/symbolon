package client_test

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
)

// fakeRelay serves OrgRelayService over memserver.
type fakeRelay struct{ f *fake }

var _ symbolonv1connect.OrgRelayServiceHandler = fakeRelay{}

func (r fakeRelay) PutOrgProposal(ctx context.Context, msg *symbolonv1.PutOrgProposalRequest) (*symbolonv1.PutOrgProposalResponse, error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.PutOrgProposal(ctx, id(msg.GetOrgId()), id(msg.GetProposalId()), msg.GetPayload(),
		uint64(msg.GetExpiresAt().AsTime().Unix())); err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.PutOrgProposalResponse{}, nil
}

func (r fakeRelay) PutOrgApproval(ctx context.Context, msg *symbolonv1.PutOrgApprovalRequest) (*symbolonv1.PutOrgApprovalResponse, error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.PutOrgApprovalResponse{}, codeOf(m.PutOrgApproval(ctx, id(msg.GetOrgId()), id(msg.GetProposalId()), msg.GetPayload()))
}

func (r fakeRelay) ListOrgProposals(ctx context.Context, req *symbolonv1.ListOrgProposalsRequest) (*symbolonv1.ListOrgProposalsResponse, error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, err := m.ListOrgProposals(ctx, id(req.GetOrgId()))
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
	return res, nil
}

func (r fakeRelay) DeleteOrgProposal(ctx context.Context, req *symbolonv1.DeleteOrgProposalRequest) (*symbolonv1.DeleteOrgProposalResponse, error) {
	m, err := r.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.DeleteOrgProposalResponse{}, codeOf(m.DeleteOrgProposal(ctx, id(req.GetOrgId()), id(req.GetProposalId())))
}
