package e2e_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// qerr returns the error of a quorum change (the outcome is checked where it matters).
func qerr(_ sync.QuorumOutcome, err error) error { return err }

// TestTeamQuorumEndToEnd over TLS and Postgres (spec/13 §2, §3): threshold 2, a policy change relayed through the
// server and approved by a second admin, a member that sees the policy, and the relay cleaned up.
func TestTeamQuorumEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice, bob, carol := w.newAccount("alice"), w.newAccount("bob"), w.newAccount("carol")
	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	org := ref.Org
	w.join(alice, bob, org)
	w.join(alice, carol, org)
	ok(t, qerr(alice.e.SetOrgRole(ctx, alice.d, org, bob.d.Log().Account(), logs.OrgAdmin)))
	ok(t, qerr(alice.e.SetThreshold(ctx, alice.d, org, 2)))

	p := logs.DefaultPolicy()
	p.Export = false
	q, err := alice.e.SetPolicy(ctx, alice.d, org, p)
	ok(t, err)
	if q.Appended || q.Approvals != 1 {
		t.Fatalf("pending %+v", q)
	}
	_, err = carol.e.Proposals(ctx, org)
	if err == nil {
		t.Fatal("a member lists the relay")
	}
	vs, err := bob.e.Proposals(ctx, org)
	ok(t, err)
	if len(vs) != 1 || vs[0].Status != sync.ProposalOpen || len(vs[0].Approvers) != 1 {
		t.Fatalf("views %+v", vs)
	}
	q, err = bob.e.Approve(ctx, bob.d, org, q.Proposal)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("not appended %+v", q)
	}
	o, err := carol.e.SyncOrg(ctx, org)
	ok(t, err)
	if o.Policy().Export || o.Threshold() != 2 {
		t.Fatalf("policy %+v", o.Policy())
	}
	if vs, err := alice.e.Proposals(ctx, org); err != nil || len(vs) != 0 {
		t.Fatalf("relay not cleaned up: %+v %v", vs, err)
	}
}
