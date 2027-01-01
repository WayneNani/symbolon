package mobile

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// TestFamily (05 §8, 13 §4): the phone founds an org, admits a member, makes it admin, builds a group and approves what the
// other admin proposes. What each step checks is tested in internal/vaultapp.
func TestFamily(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	o, _ := w.stranger()
	bob := o.d.Log().Account()
	org, err := p.app.CreateOrg("Familie")
	must(t, err)
	if _, err := p.app.CreateOrg("Familie"); !errors.Is(err, vaultapp.CodeNameTaken) {
		t.Fatalf("the same name: %v", err)
	}
	token, err := p.app.InviteMember(org)
	must(t, err)
	if s, err := p.app.CopyInvitation(token); err != nil || s == 0 {
		t.Fatalf("copied for %d s: %v", s, err)
	}
	if _, err := p.app.CopyInvitation("anything else"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("copied something else: %v", err)
	}
	view := func() vaultapp.OrgAdminView {
		t.Helper()
		v, err := read[vaultapp.OrgAdminView](p.app.OrgDetails(org))
		must(t, err)
		return v
	}
	if v := view(); len(v.Invitations) != 1 || v.Invitations[0].State != "open" ||
		v.Org != (vaultapp.OrgSummary{ID: org, Name: "Familie", MyRole: "owner"}) || v.Policy.Threshold != 1 || v.Policy.Admins != 1 {
		t.Fatalf("org %+v", v)
	}
	inv, err := sync.ParseInvitation(token)
	must(t, err)
	must(t, o.eng.JoinOrg(w.ctx, inv))
	v := view()
	if i := v.Invitations; len(i) != 1 || i[0].State != "waiting" || deref(i[0].AccountID) != bob.String() || deref(i[0].Account) == "" {
		t.Fatalf("applicants %+v", i)
	}
	c, err := read[vaultapp.ContactView](p.app.MeetApplicant(org, bob.String()))
	must(t, err)
	if err := p.app.AdmitMember(org, bob.String(), "Bob", "1 2"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("another number: %v", err)
	}
	must(t, p.app.AdmitMember(org, bob.String(), "Bob", c.SafetyNumber))
	view()
	must(t, p.app.SetOrgGroup(org, "", "Eltern", bob.String()+" "+bob.String(), bob.String()))
	view()
	r, err := read[vaultapp.ApprovalResult](p.app.SetMemberRole(org, bob.String(), "admin"))
	if err != nil || r != (vaultapp.ApprovalResult{Appended: true, Approvals: 1, Threshold: 1}) {
		t.Fatalf("role %+v %v", r, err)
	}
	v = view()
	i := slices.IndexFunc(v.Members, func(m vaultapp.OrgMemberView) bool { return m.AccountID == bob.String() })
	if len(v.Members) != 2 || i < 0 || v.Members[i].Name != "Bob" || v.Members[i].Role != "admin" ||
		v.Members[i].Pin != sync.PinVerified || v.Members[i].SoftwareDevices != 1 {
		t.Fatalf("members %+v", v.Members)
	}
	if g := v.Groups[0]; len(v.Groups) != 1 || g.Name != "Eltern" || len(g.Members) != 1 || g.Managers[0] != bob.String() {
		t.Fatalf("groups %+v", v.Groups)
	}

	// With two signatures needed, a change of Bob's waits for the phone, and one of the phone's for Bob.
	id := inv.Org.Org
	_, err = o.eng.SyncOrg(w.ctx, id)
	must(t, err)
	_, err = o.eng.SetThreshold(w.ctx, o.d, id, 2)
	must(t, err)
	_, err = o.eng.SetThreshold(w.ctx, o.d, id, 1)
	must(t, err)
	v = view()
	if q := v.Proposals[0]; len(v.Proposals) != 1 || q.Change.Kind != "set-threshold" || *q.Change.OldThreshold != 2 ||
		*q.Change.Threshold != 1 || q.Threshold != 2 ||
		q.Approvers[0] != "Bob" || q.Status != "open" || q.ExpiresAt == nil || q.ApprovedByMe {
		t.Fatalf("proposals %+v", v.Proposals)
	}
	if r, err := read[vaultapp.ApprovalResult](p.app.ApproveProposal(org, v.Proposals[0].ID)); err != nil || !r.Appended {
		t.Fatalf("approval %+v %v", r, err)
	}
	if _, err := p.app.RemoveMember(org, "zz"); !errors.Is(err, vaultapp.CodeNotFound) {
		t.Fatalf("removed nobody: %v", err)
	}
	if err := p.app.WithdrawProposal(org, "zz", false); err == nil {
		t.Fatal("withdrew nothing")
	}
	if err := p.app.ReleaseOrg(org); err == nil {
		t.Fatal("released a log that is not stuck")
	}
	if r, err := read[vaultapp.ApprovalResult](p.app.RemoveMember(org, bob.String())); err != nil || !r.Appended {
		t.Fatalf("removal %+v %v", r, err)
	}
	if v := view(); len(v.Members) != 1 || len(v.Invitations) != 0 {
		t.Fatalf("after the removal: %+v", v)
	}
}

// TestJoinFamily: the phone redeems an invitation and waits for its admission.
func TestJoinFamily(t *testing.T) {
	w := newWorld(t)
	o, _ := w.stranger()
	ref, err := o.eng.CreateOrg(w.ctx, o.d)
	must(t, err)
	inv, err := o.eng.Invite(w.ctx, ref.Org)
	must(t, err)
	p := w.phone()
	p.pair()
	if _, err := p.app.JoinOrg("symbolon", "Verein"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("no invitation: %v", err)
	}
	j, err := read[vaultapp.OrgJoined](p.app.JoinOrg(inv.String(), "Verein"))
	must(t, err)
	if j.OrgID != ref.Org.String() || j.Name != "Verein" || j.Owner.AccountID != o.d.Log().Account().String() || j.Owner.SafetyNumber == "" {
		t.Fatalf("joined %+v", j)
	}
	l, err := read[[]vaultapp.OrgSummary](p.app.Orgs())
	must(t, err)
	if len(l) != 1 || l[0] != (vaultapp.OrgSummary{ID: j.OrgID, Name: "Verein", MyRole: "waiting"}) {
		t.Fatalf("orgs %+v", l)
	}
	p.app.Lock()
	for name, call := range map[string]func() error{
		"orgs":    func() error { _, err := p.app.Orgs(); return err },
		"org":     func() error { _, err := p.app.OrgDetails(j.OrgID); return err },
		"meet":    func() error { _, err := p.app.MeetApplicant(j.OrgID, "zz"); return err },
		"approve": func() error { _, err := p.app.ApproveProposal(j.OrgID, "zz"); return err },
	} {
		if err := call(); !errors.Is(err, vaultapp.CodeLocked) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
