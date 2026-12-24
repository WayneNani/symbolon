package sync_test

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// selfDemoted builds OI-272: alice makes bob an owner, bob sets his own role to member and rotates. The org log
// waits for bob's anchor, which he may no longer append (SR-4), for every member.
func selfDemoted(t *testing.T) (*fam, *dev) {
	t.Helper()
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	bob := f.join(t, "bob")
	ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, org, acct(bob), logs.OrgOwner)))
	_, err := bob.e.SyncOrg(w.ctx, org)
	ok(t, err)
	ok(t, qerr(bob.e.SetOrgRole(w.ctx, bob.d, org, acct(bob), logs.OrgMember)))
	rotate(t, bob)
	return f, bob
}

// TestReleaseSelfDemoted (OI-272, 03 AN-4, 05 RV-2b): the stuck log and its release by the owner.
func TestReleaseSelfDemoted(t *testing.T) {
	f, bob := selfDemoted(t)
	w, a, org := f.w, f.a, f.org.Org
	// The stuck state: nobody can use the log, and bob cannot anchor it.
	_, err := a.e.SyncOrg(w.ctx, org)
	want(t, err, logs.ErrAnchorPending)
	bob.reopen() // bob's cached copy accepted his set-role before he rotated
	_, err = bob.e.SyncOrg(w.ctx, org)
	want(t, err, logs.ErrAnchorPending)
	want(t, bob.e.AnchorOrg(w.ctx, bob.d, org), logs.ErrUnauthorised)
	want(t, qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(bob))), logs.ErrAnchorPending)

	// Both see what a release would accept: bob's set-role.
	r, err := a.e.Releasable(w.ctx, org)
	ok(t, err)
	if len(r.Objects) != 1 || r.Objects[0].Type != logs.TypeSetRole || r.Objects[0].Account != acct(bob) {
		t.Fatalf("releasable %+v", r.Objects)
	}
	if !slices.Equal(r.Accounts(), []logs.ID{acct(bob)}) {
		t.Fatalf("accounts %v", r.Accounts())
	}
	// The replayed log is usable up to the waiting set-role: bob is still an owner there.
	if role, _ := r.Log.RoleAt(acct(bob), r.Log.Head()); role != logs.OrgOwner || r.Log.Head().Seq >= r.Head.Seq {
		t.Fatalf("replayed log: bob %s, head %v", role, r.Log.Head())
	}
	// bob, a member, cannot release himself: refused before anything is sent.
	rb, err := bob.e.Releasable(w.ctx, org)
	ok(t, err)
	_, err = bob.e.ReleaseOrg(w.ctx, bob.d, org, rb)
	want(t, err, logs.ErrUnauthorised)

	// Only on the position shown.
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, sync.Release{Head: logs.LogRef{Seq: r.Head.Seq}, Objects: r.Objects})
	want(t, err, sync.ErrConflict)
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, sync.Release{Head: r.Head}) // the server withheld bob's rotation then
	want(t, err, sync.ErrConflict)
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, sync.Release{})
	want(t, err, sync.ErrConflict)
	ids, err := a.e.ReleaseOrg(w.ctx, a.d, org, r)
	ok(t, err)
	if !slices.Equal(ids, []logs.ID{acct(bob)}) {
		t.Fatalf("released %v", ids)
	}
	// The log is usable for everyone again; bob stays a member and alice can change it.
	o, err := bob.e.SyncOrg(w.ctx, org)
	ok(t, err)
	if role, _ := o.RoleAt(acct(bob), o.Head()); role != logs.OrgMember {
		t.Fatalf("bob's role %s", role)
	}
	ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, org, acct(bob), logs.OrgAdmin)))
	// Nothing left to release.
	r, err = a.e.Releasable(w.ctx, org)
	ok(t, err)
	if len(r.Objects) != 0 {
		t.Fatalf("releasable %+v", r.Objects)
	}
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, r)
	want(t, err, sync.ErrInvalid)
}

// TestReleaseFailures: ReleaseOrg and Releasable fail closed on a missing identity, a missing pin, a failed fetch, a
// served genesis other than the pin, an empty served log without a mark, and a failed upload.
func TestReleaseFailures(t *testing.T) {
	f, _ := selfDemoted(t)
	w, a, org := f.w, f.a, f.org.Org
	r, err := a.e.Releasable(w.ctx, org)
	ok(t, err)
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)
	_, err = a.e.ReleaseOrg(w.ctx, noID, org, r)
	want(t, err, sync.ErrNoKey)
	stranger := w.create("carol")
	_, err = stranger.e.Releasable(w.ctx, org)
	want(t, err, logs.ErrUnauthorised) // not pinned (PN-4)
	want(t, stranger.e.AnchorOrg(w.ctx, stranger.d, org), logs.ErrUnauthorised)
	a.withFaults(failOn("GetLog", org))
	_, err = a.e.Releasable(w.ctx, org)
	want(t, err, errBoom)
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, r)
	want(t, err, errBoom)
	a.reopen()
	// Another genesis than the pin.
	other, err := a.e.CreateOrg(w.ctx, a.d)
	ok(t, err)
	raw, err := a.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindOrg, ID: other.Org}, 0)
	ok(t, err)
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == org {
			return raw
		}
		return out
	}})
	_, err = a.e.Releasable(w.ctx, org)
	want(t, err, crypto.ErrKeyChanged)
	a.reopen()
	// The upload fails: nothing is released, a later run releases.
	a.withFaults(failOn("AppendLog", org))
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, r)
	want(t, err, errBoom)
	a.reopen()
	_, err = a.e.ReleaseOrg(w.ctx, a.d, org, r)
	ok(t, err)
}

// TestReleaseNoPosition: a holder without a mark for the org log to which the server serves nothing gets
// errNoOrgLog (a rollback), not an empty release.
func TestReleaseNoPosition(t *testing.T) {
	f, _, codes := recoveryFam(t)
	w, a := f.w, f.a
	r := recoverByHistory(t, a, codes[0])
	ok(t, r.e.PinOrg(w.ctx, f.org))
	r.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return nil
		}
		return out
	}})
	_, err := r.e.Releasable(w.ctx, f.org.Org)
	want(t, err, sync.ErrRollback)
}
