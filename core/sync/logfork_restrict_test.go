package sync_test

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestVaultLogForkBreakGlass (03 FR-7, FR-8, 15 BG-2): on branch A alice vetoes carol's break-glass setup; on the
// restored server bob rotates at the same position. Alice's fork view names the ended setup and every entry of A;
// her resolution carries the veto over (end-breakglass before the rotate), so the setup is not active on the kept
// branch.
func TestVaultLogForkBreakGlass(t *testing.T) {
	o := newOffice(t)
	w, a, b, c := o.w, o.a, o.bob, o.carol
	a.grant(t, o.vault, logs.RoleAdmin, b)
	ok(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, 600, 900))
	b.mustRead(t, o.vault, 1)
	for _, x := range []*dev{a, b, c} {
		x.route()
	}
	a.mustRead(t, o.vault, 1)
	snap := w.srv.Clone()
	ok(t, a.e.EndBreakGlass(w.ctx, a.d, o.vault, acct(c)))
	w.restore(snap, a, b, c)
	b.mustRead(t, o.vault, 1)
	ok(t, b.e.RotateVault(w.ctx, b.d, o.vault))
	_, err := a.read(o.vault)
	wantStopped(t, err)
	id := vaultID(o.vault)
	fk, err := a.e.LogForkOf(w.ctx, id)
	ok(t, err)
	if !slices.Equal(fk.Ended, []logs.ID{acct(c)}) || !slices.Equal(fk.Carry.Ended, []logs.ID{acct(c)}) ||
		len(fk.Abandoned) != 1 || fk.Abandoned[0] != fk.Own || len(fk.Reduced) != 0 {
		t.Fatalf("fork %+v", fk)
	}
	q, err := a.e.ResolveLogFork(w.ctx, a.d, id, yesFork)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("outcome %+v", q)
	}
	b.mustRead(t, o.vault, 1)
	if _, ok := b.e.VaultLog(o.vault).BreakGlass(acct(c)); ok {
		t.Fatal("the vetoed setup is active on the kept branch")
	}
	a.mustRead(t, o.vault, 1)
}

// teamFork: alice (owner) and bob (admin) of an org with carol, and a group of bob and carol managed by carol. The
// server keeps a backup; on branch A alice runs build (with bob and the group); then the backup is restored and bob anchors at the same
// position. Alice's org log stops.
func teamFork(t *testing.T, build func(f *fam, b *dev, g logs.ID)) (f *fam, b, c *dev, g logs.ID) {
	t.Helper()
	f = newFam(t)
	a, ctx, org := f.a, f.w.ctx, f.org.Org
	b, c = f.join(t, "bob"), f.join(t, "carol")
	_, err := a.e.SetOrgRole(ctx, a.d, org, acct(b), logs.OrgAdmin)
	ok(t, err)
	g = logs.NewID()
	ok(t, a.e.SetGroup(ctx, a.d, org, g, []logs.ID{acct(b), acct(c)}, []logs.ID{acct(c)}))
	for _, x := range []*dev{a, b, c} {
		x.route()
	}
	_, err = b.e.SyncOrg(ctx, org)
	ok(t, err)
	snap := f.w.srv.Clone()
	build(f, b, g)
	f.w.restore(snap, a, b, c)
	ok(t, b.e.AnchorOrg(ctx, b.d, org))
	_, err = a.e.SyncOrg(ctx, org)
	wantStopped(t, err)
	return f, b, c, g
}

// TestOrgLogForkCarryTeam (03 FR-7, FR-8, 13 PO-2, OL-3): on branch A alice removes carol from the group and
// forbids share links. Alice's fork view lists A's two entries and both restrictions; her resolution at threshold 1
// carries them over (set-group, set-policy), carol's mirror role follows, and bob sees them on the kept branch.
func TestOrgLogForkCarryTeam(t *testing.T) {
	f, b, c, g := teamFork(t, func(f *fam, b *dev, g logs.ID) {
		ok(t, f.a.e.SetGroup(f.w.ctx, f.a.d, f.org.Org, g, []logs.ID{acct(b)}, nil))
		p := logs.DefaultPolicy()
		p.ShareLinks = logs.ShareLinksForbid
		_, err := f.a.e.SetPolicy(f.w.ctx, f.a.d, f.org.Org, p)
		ok(t, err)
	})
	a, ctx, org := f.a, f.w.ctx, f.org.Org
	id := orgID(org)
	fk, err := a.e.LogForkOf(ctx, id)
	ok(t, err)
	if len(fk.Abandoned) != 2 || fk.Threshold != 0 || !slices.Equal(fk.Policy, []string{logs.PolicyShareLinks}) ||
		len(fk.Groups) != 1 || !slices.Equal(fk.Groups[0].Managers, []logs.ID{acct(c)}) ||
		fk.Carry.Policy == nil || len(fk.Carry.Groups) != 1 {
		t.Fatalf("fork %+v", fk)
	}
	q, err := a.e.ResolveLogFork(ctx, a.d, id, yesFork)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("outcome %+v", q)
	}
	o, err := b.e.SyncOrg(ctx, org)
	ok(t, err)
	grp, _ := o.Group(g)
	if o.Policy().ShareLinks != logs.ShareLinksForbid || !slices.Equal(grp.Members, []logs.ID{acct(b)}) ||
		len(grp.Managers) != 0 {
		t.Fatalf("kept branch: policy %+v group %+v", o.Policy(), grp)
	}
	if r := f.mirrorRole(t, c); r != "member" {
		t.Fatalf("carol's mirror role %q", r)
	}
	_, err = a.e.SyncOrg(ctx, org)
	ok(t, err)
	if sw := a.e.State().Switches; len(sw) != 1 || *sw[0].Log != id {
		t.Fatalf("switches %+v", sw)
	}
}

// TestOrgLogForkThreshold (03 FR-7, FR-8 (ii), (iv), 13 QR-1): on branch A alice raises the threshold to 2. Her
// resolution needs two admins although the kept branch is at 1: it becomes a relay proposal; bob's approval
// appends it, and alice's device accepts only after bob carried the threshold over.
func TestOrgLogForkThreshold(t *testing.T) {
	f, b, _, _ := teamFork(t, func(f *fam, _ *dev, _ logs.ID) {
		_, err := f.a.e.SetThreshold(f.w.ctx, f.a.d, f.org.Org, 2)
		ok(t, err)
	})
	a, ctx, org := f.a, f.w.ctx, f.org.Org
	id := orgID(org)
	a.withFaults(failOn("PutOrgProposal"))
	want(t, qerr(a.e.ResolveLogFork(ctx, a.d, id, yesFork)), errBoom) // the relay refuses the proposal
	a.reopen()
	q, err := a.e.ResolveLogFork(ctx, a.d, id, func(fk sync.LogFork) bool {
		return fk.Threshold == 2 && fk.Carry.Threshold == 2
	})
	ok(t, err)
	if q.Appended || q.Threshold != 2 || q.Approvals != 1 {
		t.Fatalf("outcome %+v", q)
	}
	q, err = b.e.Approve(ctx, b.d, org, q.Proposal)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("approval %+v", q)
	}
	want(t, a.e.AcceptLogResolution(ctx, id, yesFork), logs.ErrFork) // the threshold is not carried over yet
	_, err = b.e.SetThreshold(ctx, b.d, org, 2)
	ok(t, err)
	ok(t, a.e.AcceptLogResolution(ctx, id, yesFork))
	o, err := a.e.SyncOrg(ctx, org)
	ok(t, err)
	if o.Threshold() != 2 {
		t.Fatalf("threshold %d", o.Threshold())
	}
}
