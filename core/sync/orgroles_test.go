package sync_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// mirrorRole returns the server-side role of x in the org (memserver).
func (f *fam) mirrorRole(t *testing.T, x *dev) string {
	t.Helper()
	orgs, err := f.w.srv.Session(acct(x)).ListOrgs(f.w.ctx)
	ok(t, err)
	for _, o := range orgs {
		if o.ID == f.org.Org {
			return o.Role
		}
	}
	return ""
}

// TestOrgRoles (OI-43, OL-6, OL-3, SH-1): admins through set-role in the quorum format, group managers, and the
// mirror roles that follow each change.
func TestOrgRoles(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	bob, carol := f.join(t, "bob"), f.join(t, "carol")
	if r := f.mirrorRole(t, bob); r != "member" {
		t.Fatalf("admitted bob: %q", r)
	}
	// A member cannot append: the server refuses, and the own copy refuses before anything is sent.
	want(t, qerr(bob.e.SetOrgRole(w.ctx, bob.d, org, acct(carol), logs.OrgAdmin)), logs.ErrUnauthorised)

	ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, org, acct(bob), logs.OrgAdmin)))
	if r := f.mirrorRole(t, bob); r != "admin" {
		t.Fatalf("admin bob: %q", r)
	}
	o, err := a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	last, _ := o.Entry(o.Len() - 1)
	if last.Proposal == nil || last.Proposal.Expiry != w.clock+sync.ProposalTTL {
		t.Fatalf("set-role not in the quorum format: %+v", last.Proposal)
	}
	// The admin bob invites and admits dave.
	dave := w.create("dave")
	_, err = bob.e.SyncOrg(w.ctx, org)
	ok(t, err)
	inv, err := bob.e.Invite(w.ctx, org)
	ok(t, err)
	ok(t, dave.e.JoinOrg(w.ctx, inv))
	ok(t, bob.e.AddMember(w.ctx, bob.d, org, acct(dave)))

	// Groups: carol manages g; she changes its members, not its managers.
	g := logs.NewID()
	ok(t, a.e.SetGroup(w.ctx, a.d, org, g, []logs.ID{acct(carol), acct(dave)}, []logs.ID{acct(carol)}))
	if r := f.mirrorRole(t, carol); r != sync.MirrorManager {
		t.Fatalf("manager carol: %q", r)
	}
	ok(t, carol.e.SetGroup(w.ctx, carol.d, org, g, []logs.ID{acct(carol)}, []logs.ID{acct(carol)}))
	want(t, carol.e.SetGroup(w.ctx, carol.d, org, g, []logs.ID{acct(carol)}, []logs.ID{acct(carol), acct(dave)}),
		logs.ErrUnauthorised)
	// An admin promotes dave to manager and demotes carol (both mirror roles follow).
	ok(t, a.e.SetGroup(w.ctx, a.d, org, g, []logs.ID{acct(carol)}, []logs.ID{acct(dave)}))
	if f.mirrorRole(t, carol) != "member" || f.mirrorRole(t, dave) != sync.MirrorManager {
		t.Fatalf("mirror roles %q %q", f.mirrorRole(t, carol), f.mirrorRole(t, dave))
	}
	// An admin is a manager by role: no mirror change when it manages a group.
	ok(t, a.e.SetGroup(w.ctx, a.d, org, logs.NewID(), []logs.ID{acct(bob)}, []logs.ID{acct(bob)}))
	if r := f.mirrorRole(t, bob); r != "admin" {
		t.Fatalf("admin manager bob: %q", r)
	}

	// Removing an admin needs the quorum format; dave becomes an owner.
	ok(t, qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(bob))))
	if r := f.mirrorRole(t, bob); r != "" {
		t.Fatalf("removed bob: %q", r)
	}
	ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, org, acct(dave), logs.OrgOwner)))
	if r := f.mirrorRole(t, dave); r != "owner" {
		t.Fatalf("owner dave: %q", r)
	}
	ok(t, qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(carol))))
	ok(t, qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(dave)))) // an owner: quorum format
	o, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	if len(o.Members()) != 1 {
		t.Fatalf("members %d", len(o.Members()))
	}
}

// TestNoMachinesInShared (05 MA-6, OI-42): a vault that an active machine reads is not granted to accounts.
func TestNoMachinesInShared(t *testing.T) {
	f, bob, _, v := shareSetup(t)
	w, a := f.w, f.a
	m := grantMachine(t, a, v)
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(bob), Role: logs.RoleRead}}), sync.ErrMachines)
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{m})
	ok(t, err)
	a.grant(t, v, logs.RoleRead, bob)
	bob.mustRead(t, v, 1)
}

// grantMachine appends a machine grant (role read) to a vault of a and returns the machine id.
func grantMachine(t *testing.T, a *dev, v logs.ID) logs.ID {
	t.Helper()
	mk := crypto.GenerateAuthorityKeys()
	m := logs.NewID()
	tk, err := a.e.Keys().TK(items.ID(v), 0)
	ok(t, err)
	vl := a.e.VaultLog(v)
	last, _ := vl.Entry(vl.Len() - 1)
	env, err := crypto.SCSeal(a.d.Identity(), mk.Bundle(), logs.TKContextBytes(v, 0, m), mustCBOR(t, logs.TKPayload{TKs: [][]byte{tk}}))
	ok(t, err)
	g := vaultEntry(t, v, last, a, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Machine: &m},
		Bundle: logs.KeyOf(mk.Bundle()), Role: logs.RoleRead, Envelope: logs.HashOf(env)})
	ok(t, a.e.AppendVault(a.w.ctx, v, []*logs.Entry{g}))
	return m
}

// TestOrgOpStageFails: an org change whose follow-ups cannot be persisted uploads nothing.
func TestOrgOpStageFails(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	bob := f.join(t, "bob")
	e, err := a.open(func(c *sync.Config) { c.Store = &onceStore{Store: a.store} })
	ok(t, err)
	want(t, qerr(e.SetOrgRole(w.ctx, a.d, f.org.Org, acct(bob), logs.OrgAdmin)), errBoom)
	if n := len(w.srv.Log(logs.LogID{Kind: logs.KindOrg, ID: f.org.Org})); n != 2 {
		t.Fatalf("org log has %d entries", n)
	}
	// The org log that fails to sync after the upload fails the operation.
	reads := 0
	a.withFaults(func(op string, id logs.ID) error {
		if op == "GetLog" && id == f.org.Org {
			reads++
			if reads == 2 {
				return errBoom
			}
		}
		return nil
	})
	want(t, qerr(a.e.SetOrgRole(w.ctx, a.d, f.org.Org, acct(bob), logs.OrgAdmin)), errBoom)
	if n := len(w.srv.Log(logs.LogID{Kind: logs.KindOrg, ID: f.org.Org})); n != 3 {
		t.Fatalf("org log has %d entries", n)
	}
}
