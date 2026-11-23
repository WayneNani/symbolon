package client_test

import (
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestOrgRelay: the OrgRelayService calls of the transport against the honest fake (spec/13 QR-2), and malformed
// or refused answers.
func TestOrgRelay(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	org, p := logs.NewID(), logs.NewID()
	ok(t, a.s.CreateOrg(ctx, org))
	ok(t, a.s.PutOrgProposal(ctx, org, p, []byte{1}, 1<<62))
	is(t, "proposal twice", a.s.PutOrgProposal(ctx, org, p, []byte{1}, 1<<62), sync.ErrConflict)
	ok(t, a.s.PutOrgApproval(ctx, org, p, []byte{2}))
	list, err := a.s.ListOrgProposals(ctx, org)
	ok(t, err)
	if len(list) != 1 || list[0].ID != p || len(list[0].Approvals) != 1 || list[0].Approvals[0].Account != a.id ||
		list[0].Approvals[0].Payload[0] != 2 {
		t.Fatalf("listed %+v", list)
	}
	ok(t, a.s.DeleteOrgProposal(ctx, org, p))
	is(t, "deleted", a.s.DeleteOrgProposal(ctx, org, p), sync.ErrNotFound)
	is(t, "approval of a deleted proposal", a.s.PutOrgApproval(ctx, org, p, []byte{2}), sync.ErrNotFound)
	_, err = a.s.ListOrgProposals(ctx, logs.NewID())
	is(t, "unknown org", err, sync.ErrForbidden)

	long := make([]*symbolonv1.OrgProposal, 33)
	for i := range long {
		long[i] = &symbolonv1.OrgProposal{ProposalId: make([]byte, 16)}
	}
	for _, tc := range []struct {
		name string
		res  *symbolonv1.ListOrgProposalsResponse
	}{
		{"too many", &symbolonv1.ListOrgProposalsResponse{Proposals: long}},
		{"proposal id short", &symbolonv1.ListOrgProposalsResponse{Proposals: []*symbolonv1.OrgProposal{{ProposalId: []byte{1}}}}},
		{"approval account short", &symbolonv1.ListOrgProposalsResponse{Proposals: []*symbolonv1.OrgProposal{{
			ProposalId: make([]byte, 16), Approvals: []*symbolonv1.OrgApproval{{AccountId: []byte{1}}}}}}},
	} {
		f.hook("/symbolon.v1.OrgRelayService/ListOrgProposals", func(connect.AnyRequest) (connect.AnyResponse, error) {
			return connect.NewResponse(tc.res), nil
		})
		_, err := a.s.ListOrgProposals(ctx, org)
		is(t, tc.name, err, client.ErrProtocol)
	}
	f.hook("/symbolon.v1.OrgRelayService/ListOrgProposals", nil)
}
