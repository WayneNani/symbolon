package client

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// Proposal relay (spec/13 §2, OrgRelayService). Everything the relay returns is untrusted; the engine decodes and
// checks it against the validated org log (QR-4).

// maxRelayed bounds the proposals of one listing (the server keeps at most 32 live proposals per org).
const maxRelayed = 32

// PutOrgProposal implements sync.Transport.
func (s *Session) PutOrgProposal(ctx context.Context, org, proposal sync.ID, payload []byte, expires uint64) error {
	_, err := unary(ctx, s, s.svc.relay.PutOrgProposal, &symbolonv1.PutOrgProposalRequest{OrgId: org[:],
		ProposalId: proposal[:], Payload: payload, ExpiresAt: timestamppb.New(time.Unix(int64(min(expires, maxUnix)), 0))})
	return err
}

// maxUnix keeps an expiry within the range of a Unix time in seconds.
const maxUnix = 1 << 40

// PutOrgApproval implements sync.Transport.
func (s *Session) PutOrgApproval(ctx context.Context, org, proposal sync.ID, payload []byte) error {
	_, err := unary(ctx, s, s.svc.relay.PutOrgApproval, &symbolonv1.PutOrgApprovalRequest{OrgId: org[:],
		ProposalId: proposal[:], Payload: payload})
	return err
}

// ListOrgProposals implements sync.Transport.
func (s *Session) ListOrgProposals(ctx context.Context, org sync.ID) ([]sync.RelayedProposal, error) {
	r, err := unary(ctx, s, s.svc.relay.ListOrgProposals, &symbolonv1.ListOrgProposalsRequest{OrgId: org[:]})
	if err != nil {
		return nil, err
	}
	if len(r.GetProposals()) > maxRelayed {
		return nil, ErrProtocol
	}
	out := make([]sync.RelayedProposal, 0, len(r.GetProposals()))
	for _, p := range r.GetProposals() {
		id, err := toID(p.GetProposalId())
		if err != nil {
			return nil, err
		}
		rp := sync.RelayedProposal{ID: id, Payload: p.GetPayload()}
		for _, a := range p.GetApprovals() {
			acc, err := toID(a.GetAccountId())
			if err != nil {
				return nil, err
			}
			rp.Approvals = append(rp.Approvals, sync.RelayedApproval{Account: acc, Payload: a.GetPayload()})
		}
		out = append(out, rp)
	}
	return out, nil
}

// DeleteOrgProposal implements sync.Transport.
func (s *Session) DeleteOrgProposal(ctx context.Context, org, proposal sync.ID) error {
	_, err := unary(ctx, s, s.svc.relay.DeleteOrgProposal, &symbolonv1.DeleteOrgProposalRequest{OrgId: org[:],
		ProposalId: proposal[:]})
	return err
}

// PutOrgProposal implements sync.Transport: forbidden.
func (*MachineSession) PutOrgProposal(context.Context, sync.ID, sync.ID, []byte, uint64) error {
	return sync.ErrForbidden
}

// PutOrgApproval implements sync.Transport: forbidden.
func (*MachineSession) PutOrgApproval(context.Context, sync.ID, sync.ID, []byte) error {
	return sync.ErrForbidden
}

// ListOrgProposals implements sync.Transport: forbidden.
func (*MachineSession) ListOrgProposals(context.Context, sync.ID) ([]sync.RelayedProposal, error) {
	return nil, sync.ErrForbidden
}

// DeleteOrgProposal implements sync.Transport: forbidden.
func (*MachineSession) DeleteOrgProposal(context.Context, sync.ID, sync.ID) error {
	return sync.ErrForbidden
}
