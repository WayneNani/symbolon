package vaultapp

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// team is an org created by the phone with bob as a second admin and threshold 2 (13 §1), an org vault shared with
// both, the org and contact records in the personal vault, and the app paired after that (the handover carries the
// org pin).
type team struct {
	w     *world
	x     *desk
	bob   *other
	org   logs.ID
	vault logs.ID
}

// record writes a directory record of the CLI into the personal vault of the phone.
func (o *other) record(tag, title, label, value string) {
	o.put(o.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: title, Tags: []string{tag},
		Fields: []items.Field{{Kind: items.KindText, Label: label, Value: value}}})
}

func newTeam(t *testing.T) *team {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	org := ref.Org
	join := func(owner *other, org logs.ID, x *other) {
		inv, err := owner.eng.Invite(ctx, org)
		must(t, err)
		must(t, x.eng.JoinOrg(ctx, inv))
		_, err = owner.eng.SyncOrg(ctx, org)
		must(t, err)
		must(t, owner.eng.AddMember(ctx, owner.d, org, x.acct()))
	}
	bob, carol, dave, erin := w.account("bob", "bob-phone"), w.account("carol", "c"), w.account("dave", "d"),
		w.account("erin", "e")
	join(ph, org, bob)
	join(ph, org, carol)
	join(ph, org, dave)
	_, err = ph.eng.SetOrgRole(ctx, ph.d, org, bob.acct(), logs.OrgAdmin)
	must(t, err)
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, &org)
	must(t, err)
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Ops", Tags: []string{vaultNameTag}})
	must(t, ph.eng.Grant(ctx, ph.d, v, []sync.Share{{Account: bob.acct(), Role: logs.RoleWrite},
		{Account: dave.acct(), Role: logs.RoleRead}}))
	_, err = ph.eng.RemoveMember(ctx, ph.d, org, dave.acct()) // dave keeps the vault (OL-5)
	must(t, err)
	inv, err := ph.eng.Invite(ctx, org) // erin redeemed an invitation and waits
	must(t, err)
	must(t, erin.eng.JoinOrg(ctx, inv))
	_, err = ph.eng.Invite(ctx, org) // an open invitation
	must(t, err)
	_, err = ph.eng.SetThreshold(ctx, ph.d, org, 2)
	must(t, err)
	sn, err := ph.eng.SafetyNumber(bob.acct())
	must(t, err)
	must(t, ph.eng.VerifyContact(ctx, bob.acct(), sn))

	// Bob's org, in which the account is a member only, with an org vault shared with it.
	ref2, err := bob.eng.CreateOrg(ctx, bob.d)
	must(t, err)
	join(bob, ref2.Org, ph)
	v2, err := bob.eng.CreateVault(ctx, bob.d, logs.VaultShared, &ref2.Org)
	must(t, err)
	must(t, bob.eng.Grant(ctx, bob.d, v2, []sync.Share{{Account: ph.acct(), Role: logs.RoleRead}}))

	ph.record(orgTag, "Team", orgLabel, org.String())
	ph.record(orgTag, "Team again", orgLabel, org.String()) // a second record of the org lists it once
	ph.record(orgTag, "Bobs Org", orgLabel, ref2.Org.String())
	ph.record(orgTag, "broken", orgLabel, "zz")  // not hex
	ph.record(orgTag, "short", orgLabel, "abcd") // not an id
	ph.record(orgTag, "unpinned", orgLabel, logs.NewID().String())
	ph.record(contactTag, "Bob", accountLabel, bob.acct().String())
	x := w.desk()
	x.pair()
	return &team{w: w, x: x, bob: bob, org: org, vault: v}
}

// propose makes bob propose a policy that forbids share links; it returns the proposal id.
func (tm *team) propose() logs.ID {
	tm.w.t.Helper()
	p := logs.DefaultPolicy()
	p.ShareLinks = logs.ShareLinksForbid
	q, err := tm.bob.eng.SetPolicy(tm.w.ctx, tm.bob.d, tm.org, p)
	must(tm.w.t, err)
	if q.Appended {
		tm.w.t.Fatal("a policy change at threshold 2 must be a proposal")
	}
	return q.Proposal
}

func (tm *team) view() OrgAdminView {
	tm.w.t.Helper()
	v, err := tm.x.b.GetOrgAdmin(tm.org.String())
	must(tm.w.t, err)
	return v
}

// TestAdminView (13 AV-1…AV-5, AV-7): the org list and the admin view come from validated logs; approving appends
// once the quorum is complete.
func TestAdminView(t *testing.T) {
	tm := newTeam(t)
	orgs, err := tm.x.b.ListOrgs()
	must(t, err)
	if len(orgs) != 1 || orgs[0].Name != "Team" || orgs[0].MyRole != "owner" || orgs[0].ID != tm.org.String() {
		t.Fatalf("orgs %+v", orgs)
	}
	pid := tm.propose()
	v := tm.view()
	if v.Policy.Threshold != 2 || v.Policy.Admins != 2 || !v.Policy.Supported || v.Policy.Settings.ShareLinks != "allow" {
		t.Fatalf("policy %+v", v.Policy)
	}
	if len(v.Members) != 3 {
		t.Fatalf("members %+v", v.Members)
	}
	for _, m := range v.Members {
		switch m.Name {
		case handle:
			if m.Pin != "me" || m.Role != "owner" || m.SoftwareDevices != 2 || m.RecoveryCodes == 0 {
				t.Fatalf("own member %+v", m)
			}
		case "Bob":
			if m.Pin != "verified" || m.Role != "admin" || m.SoftwareDevices != 1 {
				t.Fatalf("bob %+v", m)
			}
		default:
			if m.Pin != "tofu" || m.Role != "member" || len(m.Name) != 8 {
				t.Fatalf("member %+v", m)
			}
		}
	}
	states := map[string]int{}
	for _, inv := range v.Invitations {
		states[inv.State]++
	}
	if len(v.Invitations) != 5 || states["admitted"] != 2 || states["waiting"] != 2 || states["open"] != 1 {
		t.Fatalf("invitations %+v", v.Invitations)
	}
	if len(v.Proposals) != 1 {
		t.Fatalf("proposals %+v", v.Proposals)
	}
	p := v.Proposals[0]
	if p.ID != pid.String() || p.Status != "open" || p.Change.Kind != "set-policy" ||
		p.Change.Settings.ShareLinks != "forbid" || !slices.Equal(p.Approvers, []string{"Bob"}) || p.ApprovedByMe ||
		p.ExpiresAt == nil || p.Threshold != 2 {
		t.Fatalf("proposal %+v", p)
	}
	if len(v.Access) != 1 || v.Access[0].VaultName != "Ops" || len(v.Access[0].Principals) != 3 {
		t.Fatalf("access %+v", v.Access)
	}
	former := 0
	for _, pr := range v.Access[0].Principals {
		if !pr.OrgMember {
			former++
		}
	}
	if former != 1 {
		t.Fatalf("former members with access %+v", v.Access[0].Principals)
	}
	// An own proposal shows as approved by the account.
	q, err := tm.w.phone.eng.SetThreshold(tm.w.ctx, tm.w.phone.d, tm.org, 1)
	must(t, err)
	if v := tm.view(); len(v.Proposals) != 2 || !slices.ContainsFunc(v.Proposals, func(p ProposalView) bool {
		return p.ID == q.Proposal.String() && p.ApprovedByMe
	}) {
		t.Fatalf("own proposal %+v", v.Proposals)
	}
	must(t, tm.x.b.WithdrawProposal(tm.org.String(), q.Proposal.String(), false))
	r, err := tm.x.b.ApproveProposal(tm.org.String(), pid.String())
	must(t, err)
	if !r.Appended || r.Approvals != 2 || r.Threshold != 2 {
		t.Fatalf("approval %+v", r)
	}
	if v := tm.view(); v.Policy.Settings.ShareLinks != "forbid" || len(v.Proposals) != 0 {
		t.Fatalf("after the approval %+v", v)
	}
	// A member whose account log does not validate counts no authorities.
	tm.w.net.hideLog = tm.bob.acct()
	if v := tm.view(); !slices.ContainsFunc(v.Members, func(m OrgMemberView) bool {
		return m.Name == "Bob" && m.SoftwareDevices == 0
	}) {
		t.Fatalf("after the approval %+v", v)
	}
}

// TestAdminApproveShown (QU-4): only a proposal the admin view showed is approved, and only while the relay serves
// exactly what it showed; a server that swaps the change under the same id gets no signature.
func TestAdminApproveShown(t *testing.T) {
	tm := newTeam(t)
	pid := tm.propose()
	_, err := tm.x.b.ApproveProposal(tm.org.String(), pid.String())
	wantCode(t, err, CodeNotFound) // not shown yet
	tm.view()
	tm.w.net.relayTamper = func(list []sync.RelayedProposal) []sync.RelayedProposal {
		for i := range list {
			p, err := logs.DecodeProposal(list[i].Payload)
			must(t, err)
			pol := logs.DefaultPolicy()
			pol.Export = false
			body, err := cbor.Marshal(pol.Body())
			must(t, err)
			p.Body = body
			list[i].Payload = p.Encode()
		}
		return list
	}
	_, err = tm.x.b.ApproveProposal(tm.org.String(), pid.String())
	wantCode(t, err, CodeIntegrity)
	tm.w.net.relayTamper = nil
	ps, err := tm.bob.eng.Proposals(tm.w.ctx, tm.org)
	must(t, err)
	if len(ps) != 1 || len(ps[0].Approvers) != 1 {
		t.Fatalf("the swapped proposal got an approval: %+v", ps)
	}
	// Unknown ids and orgs.
	for _, c := range [][2]string{{tm.org.String(), "zz"}, {"zz", pid.String()}, {logs.NewID().String(), pid.String()}} {
		_, err := tm.x.b.ApproveProposal(c[0], c[1])
		wantCode(t, err, CodeNotFound)
		wantCode(t, tm.x.b.WithdrawProposal(c[0], c[1], false), CodeNotFound)
	}
	_, err = tm.x.b.GetOrgAdmin("zz")
	wantCode(t, err, CodeNotFound)
}

// TestAdminWithdraw (QR-7): withdrawing deletes the proposal; with cancel the org log gets an anchor, so that the
// proposal is stale.
func TestAdminWithdraw(t *testing.T) {
	tm := newTeam(t)
	pid := tm.propose()
	tm.view()
	must(t, tm.x.b.WithdrawProposal(tm.org.String(), pid.String(), true))
	if v := tm.view(); len(v.Proposals) != 0 {
		t.Fatalf("proposals after withdrawing %+v", v.Proposals)
	}
	o, err := tm.bob.eng.SyncOrg(tm.w.ctx, tm.org)
	must(t, err)
	last, _ := o.Entry(o.Len() - 1)
	if last.Type != logs.TypeAnchor {
		t.Fatalf("last org entry %s", last.Type)
	}
	pid = tm.propose()
	must(t, tm.x.b.WithdrawProposal(tm.org.String(), pid.String(), false))
	if v := tm.view(); len(v.Proposals) != 0 {
		t.Fatalf("proposals after withdrawing %+v", v.Proposals)
	}
}

// TestAdminFailures: a locked app, an unconfirmed device and failing server calls end in fixed codes; the guard is
// reset after a failed approval.
func TestAdminFailures(t *testing.T) {
	tm := newTeam(t)
	pid := tm.propose()
	x := tm.x
	tm.w.net.hideLog = tm.org // the org log does not sync: the org is left out
	_, err := x.b.GetOrgAdmin(tm.org.String())
	wantCode(t, err, CodeNotFound)
	tm.w.net.hideLog = logs.ID{}
	tm.w.net.inviteErr = sync.ErrForbidden
	_, err = x.b.GetOrgAdmin(tm.org.String())
	wantCode(t, err, CodeInvalid)
	tm.w.net.inviteErr, tm.w.net.relayErr = nil, errInjected
	_, err = x.b.GetOrgAdmin(tm.org.String())
	wantCode(t, err, CodeUnknown)
	tm.w.net.relayErr = nil
	tm.view()
	tm.w.net.relayErr = errInjected // the relay listing of the approval fails
	_, err = x.b.ApproveProposal(tm.org.String(), pid.String())
	wantCode(t, err, CodeUnknown)
	tm.w.net.relayErr = nil
	if _, err := x.b.ApproveProposal(tm.org.String(), pid.String()); err != nil {
		t.Fatalf("the guard kept the expectation of a failed approval: %v", err)
	}
	if orgs, err := x.b.ListOrgs(); err != nil || len(orgs) != 1 {
		t.Fatalf("orgs %v %v", orgs, err)
	}
	if err := x.b.Lock(); err != nil {
		t.Fatal(err)
	}
	_, err = x.b.ListOrgs()
	wantCode(t, err, CodeLocked)
	_, err = x.b.GetOrgAdmin(tm.org.String())
	wantCode(t, err, CodeLocked)
	_, err = x.b.ApproveProposal(tm.org.String(), pid.String())
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.WithdrawProposal(tm.org.String(), pid.String(), false), CodeLocked)
}

// TestAdminUnconfirmed (UC-2): an unconfirmed device neither approves nor withdraws.
func TestAdminUnconfirmed(t *testing.T) {
	tm := newTeam(t)
	pid := tm.propose()
	tm.view()
	unconfirm(t, tm.x)
	_, err := tm.x.b.ApproveProposal(tm.org.String(), pid.String())
	wantCode(t, err, CodeInvalid)
	wantCode(t, tm.x.b.WithdrawProposal(tm.org.String(), pid.String(), true), CodeInvalid)
}

// TestAdminDecode: every kind of change decodes to its view; a body that does not decode shows as "other".
func TestAdminDecode(t *testing.T) {
	tm := newTeam(t)
	s := tm.x.app.s
	bob := tm.bob.acct()
	enc := func(v any) []byte {
		b, err := cbor.Marshal(v)
		must(t, err)
		return b
	}
	cases := []struct {
		typ  string
		body []byte
		want string
	}{
		{logs.TypeSetRole, enc(logs.OrgSetRoleBody{Member: bob, Role: logs.OrgMember}), "set-role"},
		{logs.TypeRemoveMember, enc(logs.RemoveMemberBody{Member: bob}), "remove-member"},
		{logs.TypeAddMember, enc(logs.AddMemberBody{Member: logs.AccountRef{Account: bob}, Role: logs.OrgAdmin}), "add-member"},
		{logs.TypeSetThreshold, enc(logs.SetThresholdBody{Threshold: 3}), "set-threshold"},
		{logs.TypeSetPolicy, enc(logs.DefaultPolicy().Body()), "set-policy"},
		{logs.TypeSetRole, []byte{0xff}, "other"},
		{logs.TypeRemoveMember, []byte{0xff}, "other"},
		{logs.TypeAddMember, []byte{0xff}, "other"},
		{logs.TypeSetThreshold, []byte{0xff}, "other"},
		{logs.TypeSetPolicy, []byte{0xff}, "other"},
		{"set-ca", nil, "other"},
	}
	for _, c := range cases {
		got := s.change(&logs.Proposal{Type: c.typ, Body: c.body})
		if got.Kind != c.want {
			t.Fatalf("%s: %+v", c.typ, got)
		}
	}
	if got := s.change(&logs.Proposal{Type: logs.TypeSetRole, Body: enc(logs.OrgSetRoleBody{Member: logs.NewID(),
		Role: logs.OrgAdmin})}); len(*got.Member) != 8 {
		t.Fatalf("an unknown account is shown by its short id: %+v", got)
	}
	v := s.proposalView(sync.ProposalView{ID: logs.NewID(), Status: sync.ProposalInvalid, Err: errors.New("x")})
	if v.Change != nil || v.ExpiresAt != nil {
		t.Fatalf("undecodable proposal %+v", v)
	}
}

// unconfirm replaces the app's device by the same device restored as unconfirmed (UC-2), as after a recovery.
func unconfirm(t *testing.T, x *desk) {
	t.Helper()
	x.app.mu.Lock()
	defer x.app.mu.Unlock()
	s := x.app.s
	sv := s.d.Saved()
	sv.Status = account.StatusUnconfirmed
	d, err := account.Restore(s.d.Log(), sv, x.app.options(x.store.secrets[s.rec.StoreID], s.rec.Name))
	must(t, err)
	s.d = d
	for _, v := range s.vaults { // the vaults are read-only now, as after the next sync
		v.writable = s.canWrite(v.id)
	}
}

// TestCountAuthorities (AV-1): active authorities by kind and storage; removed ones do not count.
func TestCountAuthorities(t *testing.T) {
	auth := func(kind logs.AuthorityKind, storage string, removed bool) *logs.Authority {
		a := &logs.Authority{Removed: removed}
		a.Kind, a.Storage = kind, storage
		return a
	}
	var v OrgMemberView
	countAuthorities([]*logs.Authority{auth(logs.AuthorityDevice, logs.StorageHardware, false),
		auth(logs.AuthorityDevice, logs.StorageSoftware, false), auth(logs.AuthorityDevice, logs.StorageSoftware, true),
		auth(logs.AuthorityPasskey, "", false), auth(logs.AuthorityRecovery, "", false)}, &v)
	if v.HardwareDevices != 1 || v.SoftwareDevices != 1 || v.Passkeys != 1 || v.RecoveryCodes != 1 {
		t.Fatalf("%+v", v)
	}
}

// TestAdminUnsupportedPolicy (PO-4): a policy with a key this client does not know is shown as unsupported.
func TestAdminUnsupportedPolicy(t *testing.T) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	ov, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, &ref.Org)
	must(t, err)
	ph.put(ov, logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "Org-Login", URLs: []string{"https://example.org"}})
	appendUnknown := func() {
		o, err := ph.eng.SyncOrg(ctx, ref.Org)
		must(t, err)
		last, _ := o.Entry(o.Len() - 1)
		h := last.Hash()
		l := ph.d.Log()
		s := logs.Signer{Account: l.Account(), Ref: l.Head()}
		raw, err := cbor.Marshal(true)
		must(t, err)
		e, err := logs.NewEntry(logs.Draft{Log: o.ID(), Seq: o.Len(), Prev: &h, Type: logs.TypeSetPolicy,
			Body:    logs.SetPolicyBody{Policy: map[string]logs.RawCBOR{"require_idp": raw}, Optional: []string{}},
			Signers: []logs.Signer{s}, Proposal: &logs.ProposalRef{ID: logs.NewID(), Expiry: 1 << 40}})
		must(t, err)
		e = logs.SignQuorum(e, ph.d.Identity(), s)
		must(t, w.srv.Session(ph.acct()).AppendLog(ctx, o.ID(), sync.Append{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash(),
			Bytes: e.Encode()}))
	}
	ph.record(orgTag, "Org", orgLabel, ref.Org.String())
	x := w.desk()
	x.pair()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
	must(t, err)
	var shared string
	for _, it := range list {
		if it.Title == "Org-Login" {
			shared = it.ID
		}
	}
	appendUnknown()
	v, err := x.b.GetOrgAdmin(ref.Org.String())
	must(t, err)
	if v.Policy.Supported || !slices.Equal(v.Policy.UnknownKeys, []string{"require_idp"}) {
		t.Fatalf("policy %+v", v.Policy)
	}
	// The breach check leaves out the items of a vault whose policy is not usable (fail closed).
	f := &fakeRange{}
	enableBreach(t, x, f)
	if r, err := x.b.GetSecurityReport(); err != nil || r.BreachCheck.Status != "checked" || len(f.asked) != 0 {
		t.Fatalf("breach check %+v %v, asked %v", r.BreachCheck, err, f.asked)
	}
	// The org log just synced carries the policy: share links from its vault are refused (fail closed, PO-4).
	_, err = x.b.CreateShareLink(shared, ShareLinkDraft{URLs: true, ExpiresHours: 1, MaxViews: 1})
	wantCode(t, err, CodeInvalid)
}
