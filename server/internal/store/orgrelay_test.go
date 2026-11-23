package store_test

import (
	"testing"
	"time"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestOrgRelay covers the proposal relay (spec/13 §2 QR-2, migration 00014): owners and admins only, the limits,
// replaced approvals, expiry and the clean-up when a member leaves.
func TestOrgRelay(t *testing.T) {
	w := newWorld(t)
	alice, bob, carol := w.signUp("alice"), w.signUp("bob"), w.signUp("carol")
	org := rid()
	is(t, "org", w.st.CreateOrg(w.ctx, alice.full, org), nil)
	for _, m := range []*member{bob, carol} {
		if _, err := w.db.Admin.Exec(w.ctx, "insert into app.org_members (org_id, account_id, role) values ($1, $2, 'member')",
			org, m.id); err != nil {
			t.Fatal(err)
		}
	}
	is(t, "bob admin", w.st.SetOrgMember(w.ctx, alice.full, org, bob.id, "admin"), nil)
	later := time.Now().Add(time.Hour)
	p := rid()
	is(t, "propose", w.st.PutOrgProposal(w.ctx, alice.full, org, p, []byte{1}, later), nil)
	is(t, "same id", w.st.PutOrgProposal(w.ctx, bob.full, org, p, []byte{1}, later), store.ErrConflict)
	is(t, "member proposes", w.st.PutOrgProposal(w.ctx, carol.full, org, rid(), []byte{1}, later), store.ErrForbidden)
	is(t, "read-only session proposes", w.st.PutOrgProposal(w.ctx, alice.with(store.VaultRead), org, rid(), []byte{1}, later),
		store.ErrForbidden)
	is(t, "empty payload", w.st.PutOrgProposal(w.ctx, alice.full, org, rid(), nil, later), store.ErrInvalid)

	is(t, "approve", w.st.PutOrgApproval(w.ctx, bob.full, org, p, []byte{2}), nil)
	is(t, "approve again (replaced)", w.st.PutOrgApproval(w.ctx, bob.full, org, p, []byte{3}), nil)
	is(t, "member approves", w.st.PutOrgApproval(w.ctx, carol.full, org, p, []byte{2}), store.ErrForbidden)
	is(t, "unknown proposal", w.st.PutOrgApproval(w.ctx, alice.full, org, rid(), []byte{2}), store.ErrNotFound)
	list, err := w.st.ListOrgProposals(w.ctx, alice.with(store.VaultRead), org)
	if err != nil || len(list) != 1 || list[0].ID != p || len(list[0].Approvals) != 1 ||
		list[0].Approvals[0].Account != bob.id || list[0].Approvals[0].Payload[0] != 3 {
		t.Fatalf("list %+v %v", list, err)
	}
	_, err = w.st.ListOrgProposals(w.ctx, carol.full, org)
	is(t, "member lists", err, store.ErrForbidden)
	_, err = w.st.ListOrgProposals(w.ctx, alice.with(store.VaultWrite), org)
	is(t, "list without vault.read", err, store.ErrForbidden)

	// Expiry: capped at 30 days; listed until one day after; purged when the next proposal is stored.
	far := rid()
	is(t, "far expiry", w.st.PutOrgProposal(w.ctx, alice.full, org, far, []byte{1}, time.Now().AddDate(1, 0, 0)), nil)
	if n := w.count("select count(*) from app.org_proposals where id = $1 and expires_at < now() + interval '31 days'", far); n != 1 {
		t.Fatal("expiry not capped")
	}
	old := rid()
	is(t, "expired", w.st.PutOrgProposal(w.ctx, alice.full, org, old, []byte{1}, time.Now().Add(-25*time.Hour)), nil)
	list, _ = w.st.ListOrgProposals(w.ctx, alice.full, org)
	if len(list) != 2 {
		t.Fatalf("an expired proposal is listed: %d", len(list))
	}
	is(t, "approve expired", w.st.PutOrgApproval(w.ctx, bob.full, org, old, []byte{2}), store.ErrNotFound)
	is(t, "propose (purges)", w.st.PutOrgProposal(w.ctx, alice.full, org, rid(), []byte{1}, later), nil)
	if n := w.count("select count(*) from app.org_proposals where id = $1", old); n != 0 {
		t.Fatal("expired proposal kept")
	}

	// At most 32 live proposals.
	for range 29 {
		is(t, "fill", w.st.PutOrgProposal(w.ctx, alice.full, org, rid(), []byte{1}, later), nil)
	}
	is(t, "33rd", w.st.PutOrgProposal(w.ctx, alice.full, org, rid(), []byte{1}, later), store.ErrRateLimited)

	// Delete.
	is(t, "member deletes", w.st.DeleteOrgProposal(w.ctx, carol.full, org, far), store.ErrForbidden)
	is(t, "delete", w.st.DeleteOrgProposal(w.ctx, bob.full, org, far), nil)
	is(t, "delete again", w.st.DeleteOrgProposal(w.ctx, bob.full, org, far), store.ErrNotFound)

	// Bob leaves the org: his approvals and proposals go.
	is(t, "bob proposes", w.st.PutOrgProposal(w.ctx, bob.full, org, rid(), []byte{1}, later), nil)
	is(t, "bob leaves", w.st.SetOrgMember(w.ctx, alice.full, org, bob.id, ""), nil)
	if n := w.count("select count(*) from app.org_approvals where account_id = $1", bob.id); n != 0 {
		t.Fatal("approvals of a former member kept")
	}
	if n := w.count("select count(*) from app.org_proposals where created_by = $1", bob.id); n != 0 {
		t.Fatal("proposals of a former member kept")
	}
}
