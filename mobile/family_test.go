package mobile

import (
	"errors"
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
	view := func() *OrgView {
		t.Helper()
		v, err := p.app.OrgDetails(org)
		must(t, err)
		return v
	}
	if v := view(); v.Invited != 1 || v.Applicants.Len() != 0 || v.Name != "Familie" || v.ID != org || v.Role != "owner" || v.Threshold != 1 || v.Admins != 1 {
		t.Fatalf("org %+v", v)
	}
	inv, err := sync.ParseInvitation(token)
	must(t, err)
	must(t, o.eng.JoinOrg(w.ctx, inv))
	v := view()
	if v.Applicants.Len() != 1 || v.Applicants.Get(0).ID != bob.String() || v.Applicants.Get(0).Name == "" || v.Invited != 0 {
		t.Fatalf("applicants %+v", v.Applicants)
	}
	c, err := p.app.MeetApplicant(org, bob.String())
	must(t, err)
	if err := p.app.AdmitMember(org, bob.String(), "Bob", "1 2"); !errors.Is(err, vaultapp.CodeInvalid) {
		t.Fatalf("another number: %v", err)
	}
	must(t, p.app.AdmitMember(org, bob.String(), "Bob", c.SafetyNumber))
	view()
	must(t, p.app.SetOrgGroup(org, "", "Eltern", bob.String()+" "+bob.String(), bob.String()))
	view()
	r, err := p.app.SetMemberRole(org, bob.String(), "admin")
	if err != nil || *r != (Approval{Done: true, Approvals: 1, Needed: 1}) {
		t.Fatalf("role %+v %v", r, err)
	}
	v = view()
	var member *OrgMember
	for i := range v.Members.Len() {
		if m := v.Members.Get(i); m.Pin != "me" {
			member = m
		}
	}
	if v.Members.Len() != 2 || *member != (OrgMember{ID: bob.String(), Name: "Bob", Role: "admin", Pin: sync.PinVerified, Devices: 1}) {
		t.Fatalf("members %+v", v.Members)
	}
	if g := v.Groups.Get(0); v.Groups.Len() != 1 || g.Name != "Eltern" || g.Members.Len() != 1 || g.Managers.Get(0) != bob.String() {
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
	if q := v.Proposals.Get(0); v.Proposals.Len() != 1 || q.Kind != "set-threshold" || q.OldThreshold != 2 || q.Threshold != 1 || q.Needed != 2 ||
		q.Approvers.Get(0) != "Bob" || q.Status != "open" || q.ExpiresAt == "" || q.ApprovedByMe {
		t.Fatalf("proposals %+v", v.Proposals)
	}
	if r, err := p.app.ApproveProposal(org, v.Proposals.Get(0).ID); err != nil || !r.Done {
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
	if r, err := p.app.RemoveMember(org, bob.String()); err != nil || !r.Done {
		t.Fatalf("removal %+v %v", r, err)
	}
	if v := view(); v.Members.Len() != 1 || v.Applicants.Len() != 0 {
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
	j, err := p.app.JoinOrg(inv.String(), "Verein")
	must(t, err)
	if j.OrgID != ref.Org.String() || j.Name != "Verein" || j.Owner.ID != o.d.Log().Account().String() || j.Owner.SafetyNumber == "" {
		t.Fatalf("joined %+v", j)
	}
	l, err := p.app.Orgs()
	must(t, err)
	if l.Len() != 1 || *l.Get(0) != (Org{ID: j.OrgID, Name: "Verein", Role: "waiting"}) || l.Get(1) != nil {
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

// TestProposal: every kind of change arrives with what the phone shows before it signs (03 QU-4).
func TestProposal(t *testing.T) {
	s := func(v string) *string { return &v }
	n := func(v uint64) *uint64 { return &v }
	q := proposal(vaultapp.ProposalView{ID: "p", Status: "open", Threshold: 2, Forged: 1, ApprovedByMe: true, Change: &vaultapp.ProposalChange{
		Kind: "add-member", Member: s("Tom"), AccountID: s("a"), Key: s("5f"), KeyState: s("differs"), OldRole: s("member"), Role: s("admin")}})
	if q.Kind != "add-member" || q.Member != "Tom" || q.AccountID != "a" || q.Key != "5f" || q.KeyState != "differs" || q.OldRole != "member" ||
		q.Role != "admin" || q.Needed != 2 || q.Forged != 1 || !q.ApprovedByMe || q.Settings.Len() != 0 {
		t.Fatalf("add-member %+v", q)
	}
	q = proposal(vaultapp.ProposalView{Change: &vaultapp.ProposalChange{Kind: "set-policy", Settings: []vaultapp.PolicySettingView{
		{Key: "export", Old: s("true"), New: s("true")}, {Key: "idp.issuer", New: s("https://i"), Changed: true}}}})
	if q.Settings.Len() != 1 || *q.Settings.Get(0) != (PolicyChange{Key: "idp.issuer", New: "https://i"}) || q.Settings.Get(1) != nil {
		t.Fatalf("set-policy %+v", q.Settings)
	}
	q = proposal(vaultapp.ProposalView{Change: &vaultapp.ProposalChange{Kind: "resolve-fork", Seq: n(12), Hash: s("c0"), Type: s("x")}})
	if q.Seq != 12 || q.Hash != "c0" || q.Type != "x" {
		t.Fatalf("resolve-fork %+v", q)
	}
	if q := proposal(vaultapp.ProposalView{Status: "invalid"}); q.Kind != "" || q.Settings.Len() != 0 {
		t.Fatalf("unreadable %+v", q)
	}
}
