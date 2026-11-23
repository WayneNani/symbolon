package harness

import (
	"context"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Operations of the proposal relay (spec/13 §2). Tests that forge, replay or re-base relayed approvals wrap the
// transport and edit ListOrgProposals (testing/harness: TestRule_M1_Quorum).
const (
	OpPutOrgProposal    Op = "PutOrgProposal"
	OpPutOrgApproval    Op = "PutOrgApproval"
	OpListOrgProposals  Op = "ListOrgProposals"
	OpDeleteOrgProposal Op = "DeleteOrgProposal"
)

func (c *client) PutOrgProposal(ctx context.Context, org, proposal logs.ID, payload []byte, expires uint64) error {
	_, t := c.begin(OpPutOrgProposal, logs.KindOrg, org)
	return t.PutOrgProposal(ctx, org, proposal, payload, expires)
}

func (c *client) PutOrgApproval(ctx context.Context, org, proposal logs.ID, payload []byte) error {
	_, t := c.begin(OpPutOrgApproval, logs.KindOrg, org)
	return t.PutOrgApproval(ctx, org, proposal, payload)
}

func (c *client) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	_, t := c.begin(OpListOrgProposals, logs.KindOrg, org)
	return t.ListOrgProposals(ctx, org)
}

func (c *client) DeleteOrgProposal(ctx context.Context, org, proposal logs.ID) error {
	_, t := c.begin(OpDeleteOrgProposal, logs.KindOrg, org)
	return t.DeleteOrgProposal(ctx, org, proposal)
}
