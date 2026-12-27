package vaultapp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

func (x *desk) orgView(org string) OrgAdminView {
	x.w.t.Helper()
	v, err := x.b.GetOrgAdmin(org)
	must(x.w.t, err)
	return v
}

// leftIn returns the ids of the accounts that left an org, sorted.
func leftIn(v OrgAdminView) []string {
	out := []string{}
	for _, m := range v.Left {
		out = append(out, m.AccountID)
	}
	slices.Sort(out)
	return out
}

// ids returns the ids of the accounts with these handles, sorted.
func (n *memNet) ids(handles ...string) []string {
	out := []string{}
	for _, h := range handles {
		out = append(out, n.handles[h].String())
	}
	slices.Sort(out)
	return out
}

func rolesIn(v OrgAdminView) map[string]string {
	out := map[string]string{}
	for _, m := range v.Members {
		out[m.Name] = m.Role
	}
	return out
}

// TestFoundFamily (05 §8): found an org, invite, compare and admit an applicant, change the role and remove the member.
func TestFoundFamily(t *testing.T) {
	w := newWorld(t)
	old, err := w.phone.eng.CreateOrg(w.ctx, w.phone.d)
	must(t, err)
	w.phone.recordOrg("old/name", old.Org) // taken and not allowed
	x := w.desk()
	x.pair()
	bob := w.account("bob", "bob-phone")
	for _, name := range []string{"", "a/b", "a@b", " x", "old/name"} {
		_, err := x.b.CreateOrg(name)
		wantCode(t, err, CodeNameTaken)
	}
	w.net.appendFailAt = w.net.appends + 1
	_, err = x.b.CreateOrg("Familie Muster")
	wantCode(t, err, CodeUnknown)
	org, err := x.b.CreateOrg("Familie Muster")
	must(t, err)
	_, err = x.b.CreateOrg("Familie Muster")
	wantCode(t, err, CodeNameTaken)

	w.net.inviteErr = errInjected
	_, err = x.b.InviteMember(org)
	wantCode(t, err, CodeUnknown)
	w.net.inviteErr = nil
	token, err := x.b.InviteMember(org)
	must(t, err)
	copied, err := x.b.CopyInvitation(token)
	must(t, err)
	if x.clip.text != token || copied.ClearsAfterSeconds == 0 {
		t.Fatalf("copied %q, %+v", x.clip.text, copied)
	}
	_, err = x.b.CopyInvitation("anything else")
	wantCode(t, err, CodeInvalid)
	inv, err := sync.ParseInvitation(token)
	must(t, err)
	must(t, bob.eng.JoinOrg(w.ctx, inv))
	v := x.orgView(org)
	id := bob.acct().String()
	if len(v.Invitations) != 1 || v.Invitations[0].State != "waiting" || *v.Invitations[0].AccountID != id || v.Org.Name != "Familie Muster" {
		t.Fatalf("invitations %+v", v.Invitations)
	}

	// Nobody is admitted without the number that the applicant reads out.
	w.net.inviteErr = errInjected
	_, err = x.b.MeetApplicant(org, id)
	wantCode(t, err, CodeUnknown)
	w.net.inviteErr, w.net.noLogs = nil, []logs.ID{bob.acct()}
	_, err = x.b.MeetApplicant(org, id)
	wantCode(t, err, CodeUnknown)
	w.net.noLogs = nil
	c, err := x.b.MeetApplicant(org, id)
	must(t, err)
	if c.AccountID != id || c.Pin != sync.PinTOFU {
		t.Fatalf("applicant %+v", c)
	}
	wantCode(t, x.b.AdmitMember(org, id, "Bob", ""), CodeInvalid)
	wantCode(t, x.b.AdmitMember(org, id, "Bob", strings.Repeat("1", 60)), CodeInvalid)
	wantCode(t, x.b.AdmitMember(org, id, handle, c.SafetyNumber), CodeNameTaken)
	wantCode(t, x.b.AdmitMember(org, w.phone.acct().String(), handle, c.SafetyNumber), CodeNotFound)
	if len(x.orgView(org).Members) != 1 {
		t.Fatal("a refused applicant is a member")
	}
	must(t, x.b.AdmitMember(org, id, "Bob", c.SafetyNumber))
	if got := rolesIn(x.orgView(org)); got["Bob"] != "member" {
		t.Fatalf("members %v", got)
	}
	_, err = x.b.MeetApplicant(org, id)
	wantCode(t, err, CodeNotFound) // admitted: waits no more

	_, err = x.b.SetMemberRole(org, id, "king")
	wantCode(t, err, CodeInvalid)
	_, err = x.b.SetMemberRole(org, w.phone.acct().String(), "member")
	wantCode(t, err, CodeNotFound) // not the own role
	r, err := x.b.SetMemberRole(org, id, "admin")
	must(t, err)
	if got := rolesIn(x.orgView(org)); !r.Appended || got["Bob"] != "admin" {
		t.Fatalf("role %+v %v", r, got)
	}
	r, err = x.b.SetOrgThreshold(org, 2)
	must(t, err)
	if v := x.orgView(org); !r.Appended || v.Policy.Threshold != 2 {
		t.Fatalf("threshold %+v %+v", r, v.Policy)
	}
	for _, n := range []int{-1, 0, 3} {
		_, err = x.b.SetOrgThreshold(org, n)
		wantCode(t, err, CodeTooFewAdmins)
	}
	_, err = x.b.RemoveMember(org, id) // both have to approve a change, so neither can go
	wantCode(t, err, CodeTooFewAdmins)
	_, err = x.b.SetMemberRole(org, id, "member")
	wantCode(t, err, CodeTooFewAdmins)
	_, err = x.b.OffboardMember(org, id)
	wantCode(t, err, CodeTooFewAdmins)
	r, err = x.b.SetOrgThreshold(org, 1) // Bob has to approve
	must(t, err)
	if r != (ApprovalResult{Approvals: 1, Threshold: 2}) || len(x.orgView(org).Proposals) != 1 {
		t.Fatalf("threshold %+v", r)
	}
}

// TestAdmitVerifiedContact: a contact that was compared before needs no number again and keeps its name.
func TestAdmitVerifiedContact(t *testing.T) {
	tm := newTeam(t)
	org, err := tm.x.b.CreateOrg("Familie")
	must(t, err)
	token, err := tm.x.b.InviteMember(org)
	must(t, err)
	inv, err := sync.ParseInvitation(token)
	must(t, err)
	must(t, tm.bob.eng.JoinOrg(tm.w.ctx, inv))
	must(t, tm.x.b.AdmitMember(org, tm.bob.acct().String(), "Robert", ""))
	if got := rolesIn(tm.x.orgView(org)); got["Bob"] != "member" {
		t.Fatalf("members %v", got)
	}
	r, err := tm.x.b.RemoveMember(org, tm.bob.acct().String())
	must(t, err)
	if got := tm.x.orgView(org); !r.Appended || len(got.Members) != 1 {
		t.Fatalf("removed %+v %+v", r, got.Members)
	}
	_, err = tm.x.b.RemoveMember(org, tm.bob.acct().String())
	wantCode(t, err, CodeNotFound)
}

// TestJoinFamily (05 §8): a redeemed invitation shows whose org it is and waits for the admission.
func TestJoinFamily(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	x.pair()
	bob := w.account("bob", "bob-phone")
	ref, err := bob.eng.CreateOrg(w.ctx, bob.d)
	must(t, err)
	invite := func() string {
		inv, err := bob.eng.Invite(w.ctx, ref.Org)
		must(t, err)
		return inv.String()
	}
	_, err = x.b.JoinOrg("no invitation", "Bobs Familie")
	wantCode(t, err, CodeInvalid)
	_, err = x.b.JoinOrg(invite(), "a/b")
	wantCode(t, err, CodeNameTaken)
	j, err := x.b.JoinOrg(" "+invite()+"\n", "Bobs Familie")
	must(t, err)
	if j.OrgID != ref.Org.String() || j.Name != "Bobs Familie" || j.Owner == nil || j.Owner.AccountID != bob.acct().String() {
		t.Fatalf("joined %+v", j)
	}
	role := func() string {
		t.Helper()
		orgs, err := x.b.ListOrgs()
		must(t, err)
		if len(orgs) != 1 || orgs[0].ID != j.OrgID {
			t.Fatalf("orgs %+v", orgs)
		}
		return orgs[0].MyRole
	}
	if role() != roleWaiting {
		t.Fatal(role())
	}
	for _, org := range []string{j.OrgID, logs.NewID().String(), "zz"} {
		_, err = x.b.GetOrgAdmin(org)
		wantCode(t, err, CodeNotFound)
	}
	admit := func() {
		_, err := bob.eng.SyncOrg(w.ctx, ref.Org)
		must(t, err)
		must(t, bob.eng.AddMember(w.ctx, bob.d, ref.Org, w.phone.acct()))
	}
	admit()
	if role() != "member" {
		t.Fatal(role())
	}
	// A member sees who belongs to it, but nothing that only admins handle.
	v := x.orgView(j.OrgID)
	if len(v.Members) != 2 || len(v.Invitations)+len(v.Proposals)+len(v.Waiting) != 0 || v.Org.MyRole != "member" {
		t.Fatalf("view of a member %+v", v)
	}
	_, err = x.b.InviteMember(j.OrgID)
	wantCode(t, err, CodeNotFound)

	// Removed and invited again: the name stays, and the org is used again after the admission only.
	_, err = bob.eng.RemoveMember(w.ctx, bob.d, ref.Org, w.phone.acct())
	must(t, err)
	j, err = x.b.JoinOrg(invite(), "Anders")
	must(t, err)
	if j.Name != "Bobs Familie" || role() != roleWaiting {
		t.Fatalf("joined again %+v", j)
	}
	admit()
	if role() != "member" {
		t.Fatal(role())
	}

	// Each of two orgs keeps its own name and its one record.
	two, err := bob.eng.CreateOrg(w.ctx, bob.d)
	must(t, err)
	inv, err := bob.eng.Invite(w.ctx, two.Org)
	must(t, err)
	_, err = x.b.JoinOrg(inv.String(), "Bobs Verein")
	must(t, err)
	for org, name := range map[logs.ID]string{ref.Org: "Bobs Familie", two.Org: "Bobs Verein"} {
		inv, err := bob.eng.Invite(w.ctx, org)
		must(t, err)
		if j, err := x.b.JoinOrg(inv.String(), "Anders"); err != nil || j.Name != name || j.OrgID != org.String() {
			t.Fatalf("%s: joined again %+v %v", name, j, err)
		}
	}
	if n := len(x.app.s.records(devicelayer.TagOrg)); n != 2 {
		t.Fatalf("%d records of two orgs", n)
	}
}

// TestJoinFailures: whichever call fails, joining with the same code again completes it, and nothing that worked is an error.
func TestJoinFailures(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	x.pair()
	bob := w.account("bob", "bob-phone")
	ref, err := bob.eng.CreateOrg(w.ctx, bob.d)
	must(t, err)
	inv, err := bob.eng.Invite(w.ctx, ref.Org)
	must(t, err)
	for i := 1; ; i++ {
		w.net.failAt = w.net.calls + i
		j, err := x.b.JoinOrg(inv.String(), "Familie")
		w.net.failAt = 0
		orgs, lerr := x.b.ListOrgs()
		must(t, lerr)
		if err == nil {
			if j.Owner == nil || j.Owner.AccountID != bob.acct().String() || len(orgs) != 1 {
				t.Fatalf("call %d: joined %+v, orgs %+v", i, j, orgs)
			}
			break
		}
		if len(orgs) != 0 || j != (OrgJoined{}) {
			t.Fatalf("call %d: %v, but the org is there: %+v %+v", i, err, j, orgs)
		}
	}
}

// TestRejoin: somebody who was removed long ago and joins again is an applicant, also when an admin compared the number without
// giving a name.
func TestRejoin(t *testing.T) {
	tm := newTeam(t)
	w, x, org := tm.w, tm.x, tm.org.String()
	gina := w.account("gina", "gina-phone")
	join := func() string {
		t.Helper()
		token, err := x.b.InviteMember(org)
		must(t, err)
		inv, err := sync.ParseInvitation(token)
		must(t, err)
		must(t, gina.eng.JoinOrg(w.ctx, inv))
		return gina.acct().String()
	}
	id := join()
	c, err := x.b.MeetApplicant(org, id)
	must(t, err)
	must(t, x.b.VerifyContact(id, c.SafetyNumber))
	wantCode(t, x.b.AdmitMember(org, id, "", ""), CodeNameTaken)
	w.net.noHeads = w.phone.personal() // nobody is admitted without the contact
	wantCode(t, x.b.AdmitMember(org, id, "Tante Gina", ""), CodeUnknown)
	if len(tm.view().Members) != 3 {
		t.Fatalf("members %+v", tm.view().Members)
	}
	w.net.noHeads, w.net.appendFailAt = logs.ID{}, w.net.appends+1
	wantCode(t, x.b.AdmitMember(org, id, "Tante Gina", ""), CodeUnknown)
	w.net.orgRoleErr = sync.ErrConflict // admitted, but the server lists the invitation still
	must(t, x.b.AdmitMember(org, id, "Tante Gina", ""))
	if v := tm.view(); rolesIn(v)["Tante Gina"] != "member" ||
		slices.ContainsFunc(v.Invitations, func(i InvitationView) bool { return i.AccountID != nil && *i.AccountID == id }) {
		t.Fatalf("members %+v, invitations %+v", v.Members, v.Invitations)
	}
	w.net.orgRoleErr = nil
	_, err = x.b.SyncNow()
	must(t, err)
	_, err = x.b.RemoveMember(org, id)
	must(t, err)
	w.clock.advance(8 * 24 * time.Hour)
	if x.app.LockState() == Locked {
		must(t, x.b.Unlock())
	}
	join()
	if v := tm.view().Invitations; !slices.ContainsFunc(v, func(i InvitationView) bool { return i.AccountID != nil && *i.AccountID == id && i.State == "waiting" }) {
		t.Fatalf("invitations %+v", v)
	}
	must(t, x.b.AdmitMember(org, id, "", ""))
	if rolesIn(tm.view())["Tante Gina"] != "member" {
		t.Fatalf("members %+v", tm.view().Members)
	}
}

// TestOrgGroups (05 OL-3): groups are created and changed by owners, admins and their managers.
func TestOrgGroups(t *testing.T) {
	tm := newTeam(t)
	x, org := tm.x, tm.org.String()
	bob, me := tm.bob.acct().String(), tm.w.phone.acct().String()
	tm.w.phone.record(devicelayer.TagGroup, "old/name", devicelayer.LabelOrg, org) // taken and not allowed
	_, err := x.b.SyncNow()
	must(t, err)
	for _, name := range []string{"a/b", "old/name"} {
		wantCode(t, x.b.SetOrgGroup(org, "", name, []string{bob}, nil), CodeNameTaken)
	}
	wantCode(t, x.b.SetOrgGroup(org, "", "Eltern", []string{bob}, nil), CodeChanged) // the user saw nothing of the org yet
	tm.view()
	must(t, x.b.SetOrgGroup(org, "", "Eltern", []string{me, bob}, []string{bob}))
	wantCode(t, x.b.SetOrgGroup(org, "", "Eltern", []string{bob}, nil), CodeNameTaken)
	wantCode(t, x.b.SetOrgGroup(org, logs.NewID().String(), "Eltern", []string{bob}, nil), CodeNotFound)
	gs := tm.view().Groups
	if len(gs) != 1 || gs[0].Name != "Eltern" || len(gs[0].Members) != 2 || !slices.Equal(gs[0].Managers, []string{bob}) {
		t.Fatalf("groups %+v", gs)
	}
	must(t, x.b.SetOrgGroup(org, gs[0].GroupID, "ignored", []string{bob}, []string{bob}))
	if gs := tm.view().Groups; len(gs) != 1 || gs[0].Name != "Eltern" || !slices.Equal(gs[0].Members, []string{bob}) {
		t.Fatalf("groups %+v", gs)
	}
	// Names count per org.
	two, err := x.b.CreateOrg("Verein")
	must(t, err)
	x.orgView(two)
	must(t, x.b.SetOrgGroup(two, "", "Eltern", []string{me}, nil))
	x.orgView(two)
	must(t, x.b.SetOrgGroup(two, "", "Vorstand", []string{me}, nil))
	tm.view()
	must(t, x.b.SetOrgGroup(org, "", "Vorstand", []string{me}, nil))
	// A group of somebody else has no name here until the user gives it one.
	other := logs.NewID()
	_, err = tm.bob.eng.SyncOrg(tm.w.ctx, tm.org)
	must(t, err)
	must(t, tm.bob.eng.SetGroup(tm.w.ctx, tm.bob.d, tm.org, other, []logs.ID{tm.bob.acct()}, nil))
	named := func() bool {
		return slices.ContainsFunc(tm.view().Groups, func(g OrgGroupView) bool { return g.Name == "Kinder" })
	}
	if named() || !slices.ContainsFunc(tm.view().Groups, func(g OrgGroupView) bool { return g.Name == shortID(other) }) {
		t.Fatalf("groups %+v", tm.view().Groups)
	}
	must(t, x.b.SetOrgGroup(org, other.String(), "Kinder", []string{me}, nil))
	if !named() {
		t.Fatalf("groups %+v", tm.view().Groups)
	}
	// The own account is a plain member of the other org: the engine refuses.
	orgs, err := x.b.ListOrgs()
	must(t, err)
	i := slices.IndexFunc(orgs, func(o OrgSummary) bool { return o.MyRole == "member" })
	x.orgView(orgs[i].ID)
	wantCode(t, x.b.SetOrgGroup(orgs[i].ID, "", "Eltern", []string{me}, nil), CodeInvalid)
}

// TestOrgPolicyChange (13 PO-2, QR-3): only the policy that was shown is signed, on the state it was compared with.
func TestOrgPolicyChange(t *testing.T) {
	tm := newTeam(t)
	x, org := tm.x, tm.org.String()
	_, err := x.b.ProposeOrgPolicy(org)
	wantCode(t, err, CodeNotFound) // nothing shown
	for _, bad := range []map[string]string{{"nokey": "1"}, {"min_client": "x"}, {"export": "perhaps"}, {"share_link_max_days": "99"}, {"min_client": "9"}, {"idp": "x"}} {
		_, err := x.b.PreviewOrgPolicy(org, bad)
		wantCode(t, err, CodeInvalid)
	}
	change, err := x.b.PreviewOrgPolicy(org, map[string]string{"share_links": "forbid"})
	must(t, err)
	if setting(t, change, "share_links") != "allow -> forbid" || setting(t, change, "export") != "true" {
		t.Fatalf("change %+v", change)
	}
	r, err := x.b.ProposeOrgPolicy(org)
	must(t, err)
	if v := tm.view(); r.Appended || len(v.Proposals) != 1 || setting(t, v.Proposals[0].Change.Settings, "share_links") != "allow -> forbid" {
		t.Fatalf("proposal %+v %+v", r, v.Proposals)
	}
	_, err = x.b.ProposeOrgPolicy(org)
	wantCode(t, err, CodeNotFound) // shown once, signed once

	// Another admin was faster: nothing is signed over that change.
	preview := func() {
		t.Helper()
		_, err := x.b.PreviewOrgPolicy(org, map[string]string{"export": "false"})
		must(t, err)
	}
	preview()
	_, err = x.b.PreviewOrgPolicy(org, map[string]string{"export": "perhaps"})
	wantCode(t, err, CodeInvalid)
	_, err = x.b.ProposeOrgPolicy(org)
	wantCode(t, err, CodeNotFound) // the user saw an error last, not the change before it
	preview()
	_, err = tm.bob.eng.SyncOrg(tm.w.ctx, tm.org)
	must(t, err)
	must(t, tm.bob.eng.SetGroup(tm.w.ctx, tm.bob.d, tm.org, logs.NewID(), []logs.ID{tm.bob.acct()}, nil))
	_, err = x.b.ProposeOrgPolicy(org)
	wantCode(t, err, CodeChanged)
	if slices.ContainsFunc(tm.view().Proposals, func(p ProposalView) bool { return p.Status == "open" }) {
		t.Fatalf("proposals %+v", tm.view().Proposals) // the group made the first one stale as well
	}
}

// TestOrgPolicyFailures: whichever call fails, a change that is reported is in the log.
func TestOrgPolicyFailures(t *testing.T) {
	w, x := paired(t)
	org, err := x.b.CreateOrg("Familie")
	must(t, err)
	for i, reached := 1, true; reached; i++ {
		views := strconv.Itoa(i)
		_, err := x.b.PreviewOrgPolicy(org, map[string]string{"share_link_max_views": views})
		must(t, err)
		w.net.failAt = w.net.calls + i
		r, err := x.b.ProposeOrgPolicy(org)
		reached = w.net.calls >= w.net.failAt
		w.net.failAt = 0
		if got := setting(t, x.orgView(org).Policy.Settings, "share_link_max_views"); err == nil && (!r.Appended || got != views) {
			t.Fatalf("call %d: %+v, but %s views", i, r, got)
		}
	}
}

// leaving returns a team in which carol, a member, holds the org's vault, one that bob alone administers and one outside the
// org.
func leaving(t *testing.T) (tm *team, carol string) {
	tm = newTeam(t)
	w, ph := tm.w, tm.w.phone
	id := w.net.handles["carol"]
	ph.put(tm.vault, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "WLAN"})
	must(t, ph.eng.Grant(w.ctx, ph.d, tm.vault, []sync.Share{{Account: id, Role: logs.RoleWrite}}))
	_, err := tm.bob.eng.SyncOrg(w.ctx, tm.org)
	must(t, err)
	kept, err := tm.bob.eng.CreateVault(w.ctx, tm.bob.d, logs.VaultShared, &tm.org)
	must(t, err)
	tm.bob.put(kept, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Bobs Ecke", Tags: []string{devicelayer.TagVaultName}})
	must(t, tm.bob.eng.Grant(w.ctx, tm.bob.d, kept, []sync.Share{{Account: ph.acct(), Role: logs.RoleRead}, {Account: id, Role: logs.RoleRead}}))
	private, err := ph.eng.CreateVault(w.ctx, ph.d, logs.VaultShared, nil)
	must(t, err)
	ph.put(private, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Privat", Tags: []string{devicelayer.TagVaultName}})
	must(t, ph.eng.Grant(w.ctx, ph.d, private, []sync.Share{{Account: id, Role: logs.RoleRead}}))
	_, err = tm.x.b.SyncNow()
	must(t, err)
	return tm, id.String()
}

func (x *desk) vaultNamed(name string) string {
	x.w.t.Helper()
	i := slices.IndexFunc(x.app.s.vaults, func(v *vaultInfo) bool { return v.name == name })
	if i < 0 {
		x.w.t.Fatalf("no vault %s", name)
	}
	return x.app.s.vaults[i].id.String()
}

func (x *desk) holds(vault, account string) bool {
	return slices.ContainsFunc(x.access(vault).Members, func(m VaultMember) bool { return m.AccountID == account })
}

// TestOffboardMember (13 OB-1, OB-2): the preview names the vaults, the offboarding removes the member everywhere it can and
// lists what the member could read; running it again continues.
func TestOffboardMember(t *testing.T) {
	tm, carol := leaving(t)
	x, org, me := tm.x, tm.org.String(), tm.w.phone.acct().String()
	p, err := x.b.PreviewOffboard(org, carol)
	must(t, err)
	if len(p.Vaults) != 2 || p.Unknown || len(p.Changes) != 0 {
		t.Fatalf("preview %+v", p)
	}
	for _, v := range p.Vaults {
		admins := []string{handle}
		if v.Name == "Bobs Ecke" {
			admins = []string{"Bob"}
		}
		if v.Kept != (v.Name == "Bobs Ecke") || !slices.Equal(v.Admins, admins) {
			t.Fatalf("preview %+v", p)
		}
	}
	p, err = x.b.PreviewOffboard(org, tm.w.net.handles["dave"].String()) // out of the org already
	must(t, err)
	if len(p.Vaults) != 1 || p.Vaults[0].Name != "Ops" {
		t.Fatalf("preview %+v", p)
	}
	for _, id := range []string{me, "zz"} {
		_, err = x.b.PreviewOffboard(org, id)
		wantCode(t, err, CodeNotFound)
		_, err = x.b.OffboardMember(org, id)
		wantCode(t, err, CodeNotFound)
	}

	// Without the current vaults nothing is shown and nobody is removed.
	tm.w.net.listErr = errInjected
	_, err = x.b.PreviewOffboard(org, carol)
	wantCode(t, err, CodeUnknown)
	_, err = x.b.OffboardMember(org, carol)
	wantCode(t, err, CodeUnknown)
	tm.w.net.listErr = nil
	if len(tm.view().Members) != 3 || !x.holds(tm.vault.String(), carol) {
		t.Fatal("removed without the current vaults")
	}

	// Another admin was faster at the server, and the personal vault takes no record: the removal is done, and the items are
	// named.
	tm.w.net.orgRoleErr, tm.w.net.noHeads = sync.ErrConflict, tm.w.phone.personal()
	r, err := x.b.OffboardMember(org, carol)
	tm.w.net.orgRoleErr, tm.w.net.noHeads = nil, logs.ID{}
	must(t, err)
	if r.Approval == nil || !r.Approval.Appended || len(r.Vaults) != 2 || len(r.Items) != 1 || r.Items[0].Title != "WLAN" || r.Items[0].Vault != "Ops" {
		t.Fatalf("result %+v", r)
	}
	if x.holds(tm.vault.String(), carol) || len(tm.view().Members) != 2 {
		t.Fatal("carol is still there")
	}
	if i := slices.IndexFunc(r.Vaults, func(v OffboardVault) bool { return v.Name == "Ops" }); i < 0 || r.Vaults[i].Error == nil {
		t.Fatalf("result %+v", r)
	}
	r, err = x.b.OffboardMember(org, carol)
	must(t, err)
	if !x.holds(x.vaultNamed("Privat"), carol) {
		t.Fatal("a vault outside the org was taken, too")
	}
	// Bob still has to act for carol, and the items stay listed; dave holds a vault. The other org has nothing to do with it.
	if l := leftIn(tm.view()); !slices.Equal(l, tm.w.net.ids("carol", "dave")) {
		t.Fatalf("left %v", l)
	}
	orgs, err := x.b.ListOrgs()
	must(t, err)
	for _, o := range orgs {
		if l := leftIn(x.orgView(o.ID)); o.Name == "Bobs Org" && len(l) != 0 {
			t.Fatalf("left %v", l)
		}
	}
	if r.Approval != nil || len(r.Vaults) != 1 || !r.Vaults[0].Kept || r.Vaults[0].Error != nil || len(r.Items) != 1 {
		t.Fatalf("again %+v", r)
	}
}

// TestOffboardAdmin: removing an admin waits for the approval of another one; the vaults are done at once.
func TestOffboardAdmin(t *testing.T) {
	tm, carol := leaving(t)
	x, org, bob := tm.x, tm.org.String(), tm.bob.acct().String()
	tm.view()
	_, err := x.b.SetMemberRole(org, carol, "admin")
	must(t, err)
	_, err = tm.bob.eng.Proposals(tm.w.ctx, tm.org)
	must(t, err)
	pid, _ := parseID(tm.view().Proposals[0].ID)
	_, err = tm.bob.eng.Approve(tm.w.ctx, tm.bob.d, tm.org, pid)
	must(t, err)
	tm.w.net.relayErr = errInjected // a proposal may wait already: no second one
	_, err = x.b.RemoveMember(org, bob)
	wantCode(t, err, CodeUnknown)
	tm.w.net.relayErr = nil
	tm.view()
	_, err = x.b.SetMemberRole(org, bob, "member") // waits as well, and is no removal
	must(t, err)
	if len(tm.view().Proposals) != 1 {
		t.Fatalf("proposals %+v", tm.view().Proposals)
	}
	tm.w.net.relayTamper = func(list []sync.RelayedProposal) []sync.RelayedProposal {
		return append([]sync.RelayedProposal{{ID: logs.NewID(), Payload: []byte("no proposal")}}, list...)
	}
	r, err := x.b.OffboardMember(org, bob)
	tm.w.net.relayTamper = nil
	must(t, err)
	if r.Approval == nil || r.Approval.Appended || x.holds(tm.vault.String(), bob) || rolesIn(tm.view())["Bob"] != "admin" {
		t.Fatalf("result %+v", r)
	}
	// Again, and out of the org alone: the proposal waits already.
	r, err = x.b.OffboardMember(org, bob)
	must(t, err)
	if len(tm.view().Proposals) != 2 || r.Approval == nil || *r.Approval != (ApprovalResult{Approvals: 1, Threshold: 2}) {
		t.Fatalf("proposals %+v, result %+v", tm.view().Proposals, r)
	}
	_, err = x.b.RemoveMember(org, tm.w.net.handles["carol"].String()) // somebody else, an admin too
	must(t, err)
	if len(tm.view().Proposals) != 3 {
		t.Fatalf("proposals %+v", tm.view().Proposals)
	}
}

// TestRemoveWithoutRelay: a removal that needs no approval does not ask for proposals.
func TestRemoveWithoutRelay(t *testing.T) {
	tm := newTeam(t)
	x := tm.x
	remove := func(org, account string) {
		t.Helper()
		tm.w.net.relayErr = errInjected
		r, err := x.b.RemoveMember(org, account)
		tm.w.net.relayErr = nil
		if must(t, err); !r.Appended {
			t.Fatalf("removal %+v", r)
		}
	}
	bob := tm.bob.acct().String()
	remove(tm.org.String(), tm.w.net.handles["carol"].String()) // a member
	org := tm.familyWithBob()                                   // an admin, with a threshold of 1
	remove(org, bob)
	tm.admitBob(org) // a member, with a threshold of 1
	remove(org, bob)
}

// TestPreviewOffboardUnknown: the preview says so if the server did not answer for one of the vaults, whichever it is.
func TestPreviewOffboardUnknown(t *testing.T) {
	tm := newTeam(t)
	w, x, org, bob := tm.w, tm.x, tm.org.String(), tm.bob.acct().String()
	two, err := x.b.CreateVault("Zwei", "shared", org)
	must(t, err)
	must(t, x.b.ShareVault(two, bob, "read", ""))
	id, _ := parseID(two)
	for _, silent := range [][]logs.ID{nil, {tm.vault}, {id}, {tm.vault, id}} {
		w.net.onGossip = func() error { w.net.noLogs = silent; return nil } // after the vaults were synced
		p, err := x.b.PreviewOffboard(org, bob)
		w.net.onGossip, w.net.noLogs = nil, nil
		must(t, err)
		if p.Unknown != (len(silent) > 0) || len(p.Vaults) != 2 {
			t.Errorf("no answer for %v: preview %+v", silent, p)
		}
	}
}

// TestOffboardCurrent: another own device shared the vault since the last sync, and the offboarding takes it, too.
func TestOffboardCurrent(t *testing.T) {
	tm := newTeam(t)
	w, x, org := tm.w, tm.x, tm.org.String()
	carol := w.net.handles["carol"]
	share := func() {
		t.Helper()
		must(t, w.phone.eng.Grant(w.ctx, w.phone.d, tm.vault, []sync.Share{{Account: carol, Role: logs.RoleRead}}))
	}
	share()
	p, err := x.b.PreviewOffboard(org, carol.String())
	must(t, err)
	if len(p.Vaults) != 1 {
		t.Fatalf("preview %+v", p)
	}
	_, err = x.b.UnshareVault(tm.vault.String(), []string{carol.String()})
	must(t, err)
	_, err = w.phone.eng.SyncVault(w.ctx, tm.vault)
	must(t, err)
	share()
	w.net.hideLog = tm.vault // a vault that cannot be read is no success
	p, err = x.b.PreviewOffboard(org, carol.String())
	must(t, err)
	r, err := x.b.OffboardMember(org, carol.String())
	w.net.hideLog = logs.ID{}
	must(t, err)
	if len(p.Vaults) != 1 || p.Vaults[0].Error == nil || len(r.Vaults) != 1 || r.Vaults[0].Error == nil {
		t.Fatalf("preview %+v, result %+v", p, r)
	}
	r, err = x.b.OffboardMember(org, carol.String())
	must(t, err)
	if len(r.Vaults) != 1 || r.Vaults[0].Error != nil || x.holds(tm.vault.String(), carol.String()) {
		t.Fatalf("result %+v", r)
	}
	if l := leftIn(tm.view()); !slices.Equal(l, w.net.ids("carol", "dave")) { // carol by the record alone
		t.Fatalf("left %v", l)
	}
}

// TestOffboardLastAdmin: nobody is named who could take the vault from the only admin it has. Changes that wait are shown for
// the vaults that the offboarding takes.
func TestOffboardLastAdmin(t *testing.T) {
	tm, _ := leaving(t)
	kept, _ := parseID(tm.x.vaultNamed("Bobs Ecke"))
	_, err := tm.bob.eng.LoadVaultKeys(tm.w.ctx, tm.bob.d, tm.vault)
	must(t, err)
	tm.w.net.onGossip = func() error { // after the vaults were synced
		tm.w.net.onGossip = nil
		for _, v := range []logs.ID{tm.vault, kept} {
			tm.bob.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "von Bob"})
		}
		out, err := tm.bob.d.Rotate(logs.ReasonScheduled, tm.bob.eng.VaultLog(tm.bob.personal()))
		must(t, err)
		return tm.bob.eng.Publish(tm.w.ctx, out)
	}
	p, err := tm.x.b.PreviewOffboard(tm.org.String(), tm.bob.acct().String())
	must(t, err)
	i := slices.IndexFunc(p.Vaults, func(v OffboardVault) bool { return v.Name == "Bobs Ecke" })
	if i < 0 || !p.Vaults[i].Kept || len(p.Vaults[i].Admins) != 0 {
		t.Fatalf("preview %+v", p)
	}
	if p.Unknown || len(p.Changes) != 1 || p.Changes[0].Account != "Bob" {
		t.Fatalf("changes %+v", p)
	}
	// The next preview cannot sync the vault, because it waits for Bob's anchor: the removal still accepts the change.
	p, err = tm.x.b.PreviewOffboard(tm.org.String(), tm.bob.acct().String())
	must(t, err)
	if p.Unknown || len(p.Changes) != 1 || !slices.ContainsFunc(p.Vaults, func(v OffboardVault) bool { return v.Error != nil }) {
		t.Fatalf("while it waits %+v", p)
	}
}

// TestOrgChangedMeanwhile (03 QU-4a): a role, a group or the threshold that somebody else changed since the view is not
// replaced unseen.
func TestOrgChangedMeanwhile(t *testing.T) {
	tm := newTeam(t)
	x, org, bob := tm.x, tm.org.String(), tm.bob.acct()
	tm.view()
	must(t, x.b.SetOrgGroup(org, "", "Eltern", []string{bob.String()}, nil))
	g := tm.view().Groups[0].GroupID
	_, err := tm.bob.eng.SyncOrg(tm.w.ctx, tm.org)
	must(t, err)
	gid, _ := parseID(g)
	must(t, tm.bob.eng.SetGroup(tm.w.ctx, tm.bob.d, tm.org, gid, []logs.ID{}, nil))
	changes := map[string]func() error{
		"group":     func() error { return x.b.SetOrgGroup(org, g, "", []string{bob.String()}, nil) },
		"role":      func() error { _, err := x.b.SetMemberRole(org, bob.String(), "member"); return err },
		"threshold": func() error { _, err := x.b.SetOrgThreshold(org, 1); return err },
	}
	for name, change := range changes {
		if err := change(); !errors.Is(err, CodeChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if gs := tm.view().Groups; len(gs[0].Members) != 0 {
		t.Fatalf("groups %+v", gs)
	}
	must(t, changes["group"]())
}

// TestOffboardFailures: whichever call fails, it is reported, and offboarding again completes it.
func TestOffboardFailures(t *testing.T) {
	tm, carol := leaving(t)
	w, x, org := tm.w, tm.x, tm.org.String()
	for i := 1; ; i++ {
		w.net.failAt = w.net.calls + i
		r, err := x.b.OffboardMember(org, carol)
		reached := w.net.calls >= w.net.failAt
		w.net.failAt = 0
		_, serr := x.b.SyncNow()
		must(t, serr)
		failed := err != nil || slices.ContainsFunc(r.Vaults, func(v OffboardVault) bool { return v.Error != nil })
		if !failed && x.holds(tm.vault.String(), carol) {
			t.Fatalf("call %d: reported as done, but it is not: %+v", i, r)
		}
		if !reached {
			break
		}
	}
	r, err := x.b.OffboardMember(org, carol)
	must(t, err)
	if len(r.Items) == 0 || r.Items[0].Title != "WLAN" || x.holds(tm.vault.String(), carol) || rolesIn(tm.view())["Bob"] == "" {
		t.Fatalf("result %+v", r)
	}
}

func (tm *team) admitBob(org string) {
	t := tm.w.t
	t.Helper()
	token, err := tm.x.b.InviteMember(org)
	must(t, err)
	inv, err := sync.ParseInvitation(token)
	must(t, err)
	must(t, tm.bob.eng.JoinOrg(tm.w.ctx, inv))
	must(t, tm.x.b.AdmitMember(org, tm.bob.acct().String(), "", ""))
}

// familyWithBob founds an org with bob as an admin and a threshold of 1.
func (tm *team) familyWithBob() string {
	t, x := tm.w.t, tm.x
	t.Helper()
	org, err := x.b.CreateOrg("Familie")
	must(t, err)
	tm.admitBob(org)
	x.orgView(org)
	_, err = x.b.SetMemberRole(org, tm.bob.acct().String(), "admin")
	must(t, err)
	return org
}

// TestGrantVaultAdmins (13 PO-7): with admin_access the owners and admins get the vaults of the org.
func TestGrantVaultAdmins(t *testing.T) {
	tm := newTeam(t)
	x, org := tm.x, tm.familyWithBob()
	house, err := x.b.CreateVault("Unser Haus", "shared", org)
	must(t, err)
	garden, err := x.b.CreateVault("Garten", "shared", org)
	must(t, err)
	got, err := x.b.GrantVaultAdmins(org)
	must(t, err)
	if len(got) != 0 {
		t.Fatalf("granted without the policy %+v", got)
	}
	_, err = x.b.PreviewOrgPolicy(org, map[string]string{"admin_access": "true"})
	must(t, err)
	r, err := x.b.ProposeOrgPolicy(org)
	must(t, err)
	if !r.Appended {
		t.Fatalf("policy %+v", r)
	}
	// A vault that fails is reported and does not stop the others.
	id, _ := parseID(house)
	tm.w.net.noLogs = []logs.ID{id}
	_, err = x.b.GrantVaultAdmins(org)
	tm.w.net.noLogs = nil
	wantCode(t, err, CodeUnknown)
	_, err = x.b.SyncNow()
	must(t, err)
	tm.w.net.vaultRoleErr, tm.w.net.roleErrFrom = sync.ErrConflict, tm.w.net.appends // the entry is in the log
	got, err = x.b.GrantVaultAdmins(org)
	tm.w.net.vaultRoleErr = nil
	if must(t, err); !slices.Equal(got, []VaultGrant{{Vault: "Unser Haus", Account: "Bob"}}) || !x.holds(garden, tm.bob.acct().String()) {
		t.Fatalf("granted %+v", got)
	}
	_, err = x.b.UnshareVault(garden, []string{tm.bob.acct().String()})
	must(t, err)
	got, err = x.b.GrantVaultAdmins(org)
	if must(t, err); !slices.Equal(got, []VaultGrant{{Vault: "Garten", Account: "Bob"}}) {
		t.Fatalf("granted %+v", got)
	}
}

// TestCompareDirectory (24 DS-1): the members are compared with a list or a SCIM group; nothing is changed.
func TestCompareDirectory(t *testing.T) {
	tm := newTeam(t)
	org := tm.org.String()
	erin := ""
	for _, i := range tm.view().Invitations {
		if i.State == "waiting" && i.AccountID != nil {
			erin = *i.AccountID // the last of the two that wait is erin
		}
	}
	got, err := tm.x.b.CompareDirectory(org, DirectorySource{Names: handle + "\nbob\nerin\nzoe\n"})
	must(t, err)
	kinds := map[string]string{}
	for _, d := range got {
		kinds[d.Name] = d.Kind
		if (d.AccountID == "") != (d.Kind == devicelayer.SuggestNoAccount) {
			t.Fatalf("suggestion %+v", d)
		}
	}
	if len(got) != 3 || kinds["erin"] != devicelayer.SuggestAdmit || kinds["zoe"] != devicelayer.SuggestNoAccount || kinds["erin"] == "" || erin == "" {
		t.Fatalf("suggestions %+v", got)
	}
	if !slices.ContainsFunc(got, func(d DirectorySuggestion) bool { return d.Kind == devicelayer.SuggestOffboard && len(d.Name) == 8 }) {
		t.Fatalf("suggestions %+v", got)
	}
	_, err = tm.x.b.CompareDirectory(org, DirectorySource{URL: "http://idp.example.org", Group: "team"})
	wantCode(t, err, CodeInvalid)
	_, err = tm.x.b.CompareDirectory(logs.NewID().String(), DirectorySource{Names: "bob"})
	wantCode(t, err, CodeNotFound)
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	_, err = tm.x.b.CompareDirectory(org, DirectorySource{URL: srv.URL, Group: "team", Token: "t"})
	wantCode(t, err, CodeUnavailable) // its certificate is not trusted
	tm.w.net.resolveErr = errInjected
	_, err = tm.x.b.CompareDirectory(org, DirectorySource{Names: "bob"})
	wantCode(t, err, CodeUnknown)
	tm.w.net.resolveErr, tm.w.net.inviteErr = nil, errInjected
	_, err = tm.x.b.CompareDirectory(org, DirectorySource{Names: "bob"})
	wantCode(t, err, CodeUnknown)
}

// TestOrgIdPPolicy (24 IP-12, IP-15): the app sets and removes the IdP of an org with the server's mirror, and frees the binding
// of a member.
func TestOrgIdPPolicy(t *testing.T) {
	tm := newIdPTeam(t)
	x := tm.x
	mirror := func() sync.IdPView {
		t.Helper()
		v, err := tm.x.app.s.conn.(sync.IdPTransport).GetOrgIdP(tm.w.ctx, tm.two)
		must(t, err)
		return v
	}
	set := func(value string) {
		t.Helper()
		_, err := x.b.PreviewOrgPolicy(tm.two.String(), map[string]string{"idp": value})
		must(t, err)
		r, err := x.b.ProposeOrgPolicy(tm.two.String())
		must(t, err)
		if !r.Appended {
			t.Fatalf("policy %+v", r)
		}
	}
	wantCode(t, x.b.ResetIdPAccount(tm.org.String(), tm.w.phone.acct().String()), CodeNotFound) // not the own one
	set(tm.p.Issuer() + ",symbolon,1h")
	if org, _ := tm.w.srv.IdPVaultOrg(tm.plain); org != tm.two {
		t.Fatal("the org's vault is not linked")
	}
	if v := mirror(); v.Policy == nil || v.Policy.Issuer != tm.p.Issuer() || v.Policy.MaxAge != 3600 {
		t.Fatalf("mirror %+v", v)
	}
	_, err := x.b.GetOrgAdmin(tm.two.String()) // nothing goes on without a login from now on
	wantCode(t, err, CodeIdPLogin)
	_, err = x.b.IdPLogin(tm.two.String())
	must(t, err)
	set("none")
	if v := mirror(); v.Policy != nil {
		t.Fatalf("mirror %+v", v)
	}
}

// TestResetIdPAccount (24 IP-12).
func TestResetIdPAccount(t *testing.T) {
	tm := newIdPTeam(t)
	x, org := tm.x, tm.org.String()
	bob := tm.w.account("bob", "bob-phone")
	token, err := x.b.InviteMember(org)
	must(t, err)
	inv, err := sync.ParseInvitation(token)
	must(t, err)
	must(t, bob.eng.JoinOrg(tm.w.ctx, inv))
	id := bob.acct().String()
	c, err := x.b.MeetApplicant(org, id)
	must(t, err)
	must(t, x.b.AdmitMember(org, id, "Bob", c.SafetyNumber))
	must(t, x.b.ResetIdPAccount(org, id))
	token, err = x.b.InviteMember(tm.two.String())
	must(t, err)
	inv, err = sync.ParseInvitation(token)
	must(t, err)
	must(t, bob.eng.JoinOrg(tm.w.ctx, inv))
	must(t, x.b.AdmitMember(tm.two.String(), id, "", ""))
	wantCode(t, x.b.ResetIdPAccount(tm.two.String(), id), CodeInvalid) // no IdP
	tm.w.net.resetErr = errInjected
	wantCode(t, x.b.ResetIdPAccount(org, id), CodeUnknown)

	// A server without IdP logins has no mirror: the policy counts without it.
	x.app.s.conn = struct{ Conn }{x.app.s.conn}
	wantCode(t, x.b.ResetIdPAccount(org, id), CodeInvalid)
	wantCode(t, x.b.ResetIdPAccount(tm.two.String(), id), CodeInvalid)
	_, err = x.b.PreviewOrgPolicy(tm.two.String(), map[string]string{"export": "false"})
	must(t, err)
	if r, err := x.b.ProposeOrgPolicy(tm.two.String()); err != nil || !r.Appended {
		t.Fatalf("policy %+v %v", r, err)
	}
}

// TestApprovedPolicyMirror (24 IP-15): the server's mirror follows a policy once it is approved, and no other change.
func TestApprovedPolicyMirror(t *testing.T) {
	tm := newTeam(t)
	x, org := tm.x, tm.org.String()
	calls := func(want ...string) {
		t.Helper()
		if !slices.Equal(tm.w.net.idpCalls, want) {
			t.Fatalf("calls %v, not %v", tm.w.net.idpCalls, want)
		}
	}
	tm.view()
	_, err := x.b.SetOrgThreshold(org, 1)
	must(t, err)
	_, err = x.b.PreviewOrgPolicy(org, map[string]string{"export": "false"})
	must(t, err)
	_, err = x.b.ProposeOrgPolicy(org)
	must(t, err)
	own := tm.view().Proposals
	if len(own) != 2 {
		t.Fatalf("proposals %+v", own)
	}
	for _, p := range own { // the own proposals still wait for bob
		if r, err := x.b.ApproveProposal(org, p.ID); err != nil || r != (ApprovalResult{Approvals: 1, Threshold: 2}) {
			t.Fatalf("approval %+v %v", r, err)
		}
	}
	calls()
	q, err := tm.bob.eng.SetOrgRole(tm.w.ctx, tm.bob.d, tm.org, tm.w.net.handles["carol"], logs.OrgAdmin)
	must(t, err)
	tm.view()
	r, err := x.b.ApproveProposal(org, q.Proposal.String())
	if must(t, err); !r.Appended {
		t.Fatalf("approval %+v", r)
	}
	calls()
	pid := tm.propose()
	tm.view()
	r, err = x.b.ApproveProposal(org, pid.String())
	if must(t, err); !r.Appended {
		t.Fatalf("approval %+v", r)
	}
	calls("clear")
}

// TestFamilyRefused (UC-2): only an owner or admin changes an org, an unconfirmed device nothing, a locked app nothing either.
// It is refused before anything else is checked, such as the names.
func TestFamilyRefused(t *testing.T) {
	tm := newTeam(t)
	x, org, bob := tm.x, tm.org.String(), tm.bob.acct().String()
	inv, err := tm.bob.eng.Invite(tm.w.ctx, tm.org)
	must(t, err)
	group := func() error { return x.b.SetOrgGroup(org, "", "a/b", []string{bob}, nil) }
	calls := map[string]func() error{
		"invite":   func() error { _, err := x.b.InviteMember(org); return err },
		"meet":     func() error { _, err := x.b.MeetApplicant(org, bob); return err },
		"admit":    func() error { return x.b.AdmitMember(org, bob, "a/b", "") },
		"role":     func() error { _, err := x.b.SetMemberRole(org, bob, "member"); return err },
		"remove":   func() error { _, err := x.b.RemoveMember(org, bob); return err },
		"preview":  func() error { _, err := x.b.PreviewOffboard(org, bob); return err },
		"offboard": func() error { _, err := x.b.OffboardMember(org, bob); return err },
		"policy":   func() error { _, err := x.b.PreviewOrgPolicy(org, nil); return err },
		"propose":  func() error { _, err := x.b.ProposeOrgPolicy(org); return err },
		"quorum":   func() error { _, err := x.b.SetOrgThreshold(org, 1); return err },
		"grant":    func() error { _, err := x.b.GrantVaultAdmins(org); return err },
		"idp":      func() error { return x.b.ResetIdPAccount(org, bob) },
	}
	refused := func(state string, want Code) {
		t.Helper()
		for name, call := range calls {
			if err := call(); err == nil || codeOf(err) != want {
				t.Errorf("%s, %s: %v", name, state, err)
			}
		}
	}
	orgs, err := x.b.ListOrgs()
	must(t, err)
	org = orgs[slices.IndexFunc(orgs, func(o OrgSummary) bool { return o.MyRole == "member" })].ID
	refused("a plain member", CodeNotFound) // bob, its owner, is a member, too
	calls["group"] = group                  // its managers may be plain members
	org = logs.NewID().String()
	refused("an unknown org", CodeNotFound)
	org = tm.org.String()
	calls["create"] = func() error { _, err := x.b.CreateOrg("Neu"); return err }
	calls["join"] = func() error { _, err := x.b.JoinOrg(inv.String(), "Neu"); return err }
	unconfirm(t, x)
	refused("an unconfirmed device", CodeInvalid)
	if err := x.app.s.setGroup(tm.w.ctx, org, "", "a/b", nil, nil); !errors.Is(err, logs.ErrUnconfirmed) { // also without its binding
		t.Errorf("group on an unconfirmed device: %v", err)
	}
	x.app.Lock()
	refused("a locked app", CodeLocked)
}
