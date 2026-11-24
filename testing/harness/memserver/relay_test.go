package memserver_test

import (
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestCloneRelay: a clone carries the org's relayed proposals and approvals, and neither copy sees the other's
// later proposals or approvals.
func TestCloneRelay(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1000 })
	a, org, p := logs.ID{1}, logs.ID{7}, logs.ID{8}
	sa := s.Session(a)
	is(t, "org", sa.CreateOrg(ctx, org), nil)
	is(t, "propose", sa.PutOrgProposal(ctx, org, p, []byte{1}, 2000), nil)
	is(t, "approve", sa.PutOrgApproval(ctx, org, p, []byte{2}), nil)

	c := s.CloneWithClock(func() uint64 { return 1500 })
	ca := c.Session(a)
	list, err := ca.ListOrgProposals(ctx, org)
	if err != nil || len(list) != 1 || list[0].ID != p || len(list[0].Approvals) != 1 || list[0].Approvals[0].Payload[0] != 2 {
		t.Fatalf("clone: %+v %v", list, err)
	}
	is(t, "approve again in the clone", ca.PutOrgApproval(ctx, org, p, []byte{3}), nil)
	is(t, "propose in the clone", ca.PutOrgProposal(ctx, org, logs.ID{9}, []byte{1}, 2000), nil)
	list, _ = sa.ListOrgProposals(ctx, org)
	if len(list) != 1 || list[0].Approvals[0].Payload[0] != 2 {
		t.Fatalf("original changed by the clone: %+v", list)
	}
}
