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
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// team is an org created by the phone with bob as a second admin and threshold 2 (13 §1), an org vault shared with
// both, the org and contact records in the personal vault, and the app paired after that (the handover carries the
// org pin).
type team struct {
	w          *world
	x          *desk
	bob, carol *other
	org        logs.ID
	vault      logs.ID
}

// record writes a directory record of the CLI into the personal vault of the phone.
func (o *other) record(tag, title, label, value string) {
	o.put(o.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: title, Tags: []string{tag},
		Fields: []items.Field{{Kind: items.KindText, Label: label, Value: value}}})
}

// recordOrg records a pinned org in the personal vault (07 §2).
func (o *other) recordOrg(title string, org logs.ID) {
	pin, _ := o.eng.OrgPin(org)
	o.put(o.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: title, Tags: []string{devicelayer.TagOrg},
		Fields: []items.Field{{Kind: items.KindText, Label: devicelayer.LabelOrg, Value: org.String()},
			{Kind: items.KindText, Label: devicelayer.LabelGenesis, Value: pin.Org.Genesis.String()}}})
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
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Ops", Tags: []string{devicelayer.TagVaultName}})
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

	ph.recordOrg("Team", org)
	ph.recordOrg("Team again", org) // a second record of the org lists it once
	ph.recordOrg("Bobs Org", ref2.Org)
	ph.record(devicelayer.TagOrg, "broken", devicelayer.LabelOrg, "zz")  // not hex
	ph.record(devicelayer.TagOrg, "short", devicelayer.LabelOrg, "abcd") // not an id
	ph.record(devicelayer.TagOrg, "unpinned", devicelayer.LabelOrg, logs.NewID().String())
	ph.record(devicelayer.TagContact, "Bob", devicelayer.LabelAccount, bob.acct().String())
	x := w.desk()
	x.pair()
	return &team{w: w, x: x, bob: bob, carol: carol, org: org, vault: v}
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
	i := slices.IndexFunc(orgs, func(o OrgSummary) bool { return o.Name == "Team" })
	if len(orgs) != 2 || orgs[i].MyRole != "owner" || orgs[i].ID != tm.org.String() || orgs[1-i].MyRole != "member" {
		t.Fatalf("orgs %+v", orgs)
	}
	pid := tm.propose()
	v := tm.view()
	if v.Policy.Threshold != 2 || v.Policy.Admins != 2 || !v.Policy.Supported || setting(t, v.Policy.Settings, "share_links") != "allow" {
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
	if len(v.Invitations) != 2 || states["waiting"] != 1 || states["open"] != 1 {
		t.Fatalf("invitations %+v", v.Invitations)
	}
	if len(v.Proposals) != 1 {
		t.Fatalf("proposals %+v", v.Proposals)
	}
	p := v.Proposals[0]
	if p.ID != pid.String() || p.Status != "open" || p.Change.Kind != "set-policy" ||
		setting(t, p.Change.Settings, "share_links") != "allow -> forbid" || !slices.Equal(p.Approvers, []string{"Bob"}) || p.ApprovedByMe ||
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
	if l := leftIn(v); !slices.Equal(l, tm.w.net.ids("dave")) {
		t.Fatalf("left %v", l)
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
	if v := tm.view(); setting(t, v.Policy.Settings, "share_links") != "forbid" || len(v.Proposals) != 0 {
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
	for range 2 {
		_, err = tm.x.b.ApproveProposal(tm.org.String(), pid.String())
		wantCode(t, err, CodeIntegrity)
		tm.view() // the page loads again while the question about the first content is open
	}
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
	if orgs, err := x.b.ListOrgs(); err != nil || len(orgs) != 2 {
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

// setting returns the value of the only setting with a key: the new one, with the old one before it if it changes.
func setting(t *testing.T, settings []PolicySettingView, key string) string {
	t.Helper()
	text := func(v *string) string {
		if v == nil {
			return "null"
		}
		return *v
	}
	i := slices.IndexFunc(settings, func(s PolicySettingView) bool { return s.Key == key })
	if i < 0 {
		t.Fatalf("no setting %s in %+v", key, settings)
	}
	s := settings[i]
	if !s.Changed {
		return text(s.New)
	}
	return text(s.Old) + " -> " + text(s.New)
}

// TestAdminDecode (03 QU-4, 13 QR-5): every kind of change decodes to its view with the values before it; a change
// that does not decode in full is "other" and does not count as shown.
func TestAdminDecode(t *testing.T) {
	tm := newTeam(t)
	s := tm.x.app.s
	bob := tm.bob.acct()
	o, err := tm.bob.eng.SyncOrg(tm.w.ctx, tm.org)
	must(t, err)
	change := func(typ string, body any) *ProposalChange {
		t.Helper()
		b, err := cbor.Marshal(body)
		must(t, err)
		return s.change(o, &logs.Proposal{Type: typ, Body: b, Base: o.Head()})
	}
	pin, _ := s.eng.Pin(bob)
	stranger := logs.AccountRef{Account: logs.NewID()}
	add := func(m logs.AccountRef) *ProposalChange {
		return change(logs.TypeAddMember, logs.AddMemberBody{Member: m, Role: logs.OrgAdmin})
	}
	if c := change(logs.TypeSetRole, logs.OrgSetRoleBody{Member: bob, Role: logs.OrgMember}); c.Kind != "set-role" ||
		*c.Member != "Bob" || *c.AccountID != bob.String() || *c.OldRole != "admin" || *c.Role != "member" || c.Key != nil {
		t.Fatalf("set-role %+v", c)
	}
	if c := change(logs.TypeRemoveMember, logs.RemoveMemberBody{Member: bob}); c.Kind != "remove-member" ||
		*c.Member != "Bob" || *c.OldRole != "admin" {
		t.Fatalf("remove-member %+v", c)
	}
	if c := add(pin.Account); c.Kind != "add-member" || *c.Role != "admin" || *c.Key != pin.Account.Genesis.String() ||
		*c.KeyState != "pinned" {
		t.Fatalf("add-member %+v", c)
	}
	if c := add(logs.AccountRef{Account: bob}); *c.KeyState != "differs" {
		t.Fatalf("add-member with another key %+v", c)
	}
	if c := add(stranger); *c.KeyState != "unpinned" || *c.Member != stranger.Account.String()[:8]+" (nicht verglichen)" || *c.AccountID != stranger.Account.String() {
		t.Fatalf("add-member of a stranger %+v", c)
	}
	if c := change(logs.TypeSetThreshold, logs.SetThresholdBody{Threshold: 3}); c.Kind != "set-threshold" ||
		*c.OldThreshold != 2 || *c.Threshold != 3 {
		t.Fatalf("set-threshold %+v", c)
	}
	if c := change(logs.TypeResolveFork, logs.ResolveForkBody{Abandoned: logs.LogRef{Seq: 4}}); c.Kind != "resolve-fork" ||
		*c.Seq != 4 || *c.Hash != (logs.Hash{}).String() {
		t.Fatalf("resolve-fork %+v", c)
	}

	// A policy change lists every setting, also icons, the IdP requirement and keys this version does not know.
	pol := logs.DefaultPolicy()
	pol.Icons, pol.IdP = logs.IconsForbid, &logs.IdPPolicy{Issuer: "https://idp.example/", ClientID: "c", MaxAge: 7200}
	body := pol.Body()
	body.Policy["x_new"] = logs.RawCBOR{0x07}
	c := change(logs.TypeSetPolicy, body)
	for key, want := range map[string]string{"icons": "allow -> forbid", "idp.issuer": "null -> https://idp.example/",
		"idp.client_id": "null -> c", "idp.max_age": "null -> 7200", "idp.group": `null -> ""`, "x_new": "null -> 7",
		"export": "true"} {
		if got := setting(t, c.Settings, key); c.Kind != "set-policy" || got != want {
			t.Errorf("%s: %s, want %s", key, got, want)
		}
	}
	if n := len(logs.PolicyKeys()) + 1; len(c.Settings) != n {
		t.Fatalf("%d settings, want %d", len(c.Settings), n)
	}

	for _, typ := range []string{logs.TypeSetRole, logs.TypeRemoveMember, logs.TypeAddMember, logs.TypeSetThreshold,
		logs.TypeSetPolicy, logs.TypeResolveFork, "set-ca"} {
		if c := change(typ, "garbage"); c.Kind != "other" || *c.Type != typ || (ProposalView{Change: c}).shown() {
			t.Fatalf("%s: %+v", typ, c)
		}
	}
	if c := change("x\u202e", nil); *c.Type != `"x\u202e"` {
		t.Fatalf("type %q", *c.Type)
	}
	v := s.proposalView(o, sync.ProposalView{ID: logs.NewID(), Status: sync.ProposalInvalid, Err: errors.New("x")})
	if v.Change != nil || v.ExpiresAt != nil || v.shown() {
		t.Fatalf("undecodable proposal %+v", v)
	}
}

// TestAdminApproveUndecoded (03 QU-4): a proposal whose change the view could not show is not approved.
func TestAdminApproveUndecoded(t *testing.T) {
	tm := newTeam(t)
	pid := tm.propose()
	tm.w.net.relayTamper = func(list []sync.RelayedProposal) []sync.RelayedProposal {
		for i := range list {
			p, err := logs.DecodeProposal(list[i].Payload)
			must(t, err)
			p.Type = "set-ca"
			list[i].Payload = p.Encode()
		}
		return list
	}
	if v := tm.view(); len(v.Proposals) != 1 || v.Proposals[0].Change.Kind != "other" {
		t.Fatalf("proposals %+v", v.Proposals)
	}
	_, err := tm.x.b.ApproveProposal(tm.org.String(), pid.String())
	wantCode(t, err, CodeNotFound)
}

// unconfirm replaces the app's device by the same device restored as unconfirmed (UC-2), as after a recovery.
func unconfirm(t *testing.T, x *desk) {
	t.Helper()
	x.app.mu.Lock()
	defer x.app.mu.Unlock()
	s := x.app.s
	sv := s.d.Saved()
	sv.Status = account.StatusUnconfirmed
	d, err := account.Restore(s.d.Log(), sv, x.app.options(x.store.secrets[s.rec.StoreID], s.rec.Name, logs.StorageSoftware))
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
		auth(logs.AuthorityPasskey, "", false), auth(logs.AuthorityRecovery, "", false),
		auth(logs.AuthorityEmergency, "", false), auth(logs.AuthorityEmergency, "", true), auth("future", "", false)}, &v)
	want := OrgMemberView{HardwareDevices: 1, SoftwareDevices: 1, Passkeys: 1, RecoveryCodes: 1, EmergencyAccess: 1}
	if v != want {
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
	ph.recordOrg("Org", ref.Org)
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
