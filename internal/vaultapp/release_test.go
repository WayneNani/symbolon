package vaultapp

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// stuckOrg builds OI-272 for the app's account: it owns an org in which bob became owner, set his own role to member
// and rotated; the log waits for bob's anchor, which he may no longer append (AN-4).
func stuckOrg(t *testing.T) (*world, *desk, *other, logs.ID) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	org := ref.Org
	bob := w.account("bob", "bob-phone")
	inv, err := ph.eng.Invite(ctx, org)
	must(t, err)
	must(t, bob.eng.JoinOrg(ctx, inv))
	_, err = ph.eng.SyncOrg(ctx, org)
	must(t, err)
	must(t, ph.eng.AddMember(ctx, ph.d, org, bob.acct()))
	_, err = ph.eng.SetOrgRole(ctx, ph.d, org, bob.acct(), logs.OrgOwner)
	must(t, err)
	ph.recordOrg("Team", org)
	ph.record(devicelayer.TagContact, "Bob", devicelayer.LabelAccount, bob.acct().String())
	x := w.desk()
	x.pair()
	_, err = bob.eng.SyncOrg(ctx, org)
	must(t, err)
	_, err = bob.eng.SetOrgRole(ctx, bob.d, org, bob.acct(), logs.OrgMember)
	must(t, err)
	bob.rotates(t)
	return w, x, bob, org
}

// rotates replaces the identity of the account and anchors nothing.
func (o *other) rotates(t *testing.T) {
	t.Helper()
	_, err := o.eng.SyncVault(o.w.ctx, o.personal())
	must(t, err)
	out, err := o.d.Rotate(logs.ReasonScheduled, o.eng.VaultLog(o.personal()))
	must(t, err)
	must(t, o.eng.Publish(o.w.ctx, out))
}

// TestReleaseOrg (03 AN-4, OI-272): the admin view lists a stuck org with the entries it waits for; the release
// accepts them on the position shown, and the log is usable again.
func TestReleaseOrg(t *testing.T) {
	_, x, _, org := stuckOrg(t)
	orgs, err := x.b.ListOrgs()
	must(t, err)
	if len(orgs) != 1 || orgs[0].MyRole != string(logs.OrgOwner) {
		t.Fatalf("orgs %+v", orgs)
	}
	_, err = x.b.ReleaseOrg(org.String())
	wantCode(t, err, CodeNotFound) // nothing shown yet
	v, err := x.b.GetOrgAdmin(org.String())
	must(t, err)
	if len(v.Waiting) != 1 || v.Waiting[0].Type != logs.TypeSetRole || !strings.HasPrefix(v.Waiting[0].Account, "Bob (nicht verglichen, ") ||
		len(v.Proposals) != 0 || len(v.Invitations) != 0 {
		t.Fatalf("view %+v", v)
	}
	r, err := x.b.ReleaseOrg(org.String())
	must(t, err)
	if len(r.Released) != 1 || r.Released[0] != v.Waiting[0].Account || r.StillWaiting {
		t.Fatalf("release %+v", r)
	}
	v, err = x.b.GetOrgAdmin(org.String())
	must(t, err)
	if len(v.Waiting) != 0 {
		t.Fatalf("still waiting %+v", v.Waiting)
	}
	_, err = x.b.ReleaseOrg(org.String())
	wantCode(t, err, CodeNotFound)
	_, err = x.b.ReleaseOrg("zz")
	wantCode(t, err, CodeNotFound)
}

// TestReleaseOrgRefused: a log that changed after the view is refused (show it again); an unconfirmed device
// releases nothing; a release the server refuses fails.
func TestReleaseOrgRefused(t *testing.T) {
	w, x, _, org := stuckOrg(t)
	_, err := x.b.GetOrgAdmin(org.String())
	must(t, err)
	x.app.mu.Lock()
	x.app.s.released[org] = sync.Release{Head: logs.LogRef{Seq: 1}}
	x.app.mu.Unlock()
	_, err = x.b.ReleaseOrg(org.String())
	wantCode(t, err, CodeInvalid)
	_, err = x.b.GetOrgAdmin(org.String())
	must(t, err)
	w.net.calls, w.net.failAt = 0, 1
	_, err = x.b.ReleaseOrg(org.String())
	wantCode(t, err, CodeUnknown)
	w.net.failAt = 0
	unconfirm(t, x)
	_, err = x.b.ReleaseOrg(org.String())
	wantCode(t, err, CodeInvalid)
	// A fetch that fails, call by call, leaves the org out of the list until the release can be replayed.
	for at := 1; ; at++ {
		w.net.calls, w.net.failAt = 0, at
		orgs, err := x.b.ListOrgs()
		must(t, err)
		if len(orgs) == 1 {
			break
		}
	}
	w.net.failAt = 0
	// An org log the server does not serve is left out of the list.
	w.net.hideLog = org
	orgs, err := x.b.ListOrgs()
	must(t, err)
	if len(orgs) != 0 {
		t.Fatalf("orgs %+v", orgs)
	}
}
