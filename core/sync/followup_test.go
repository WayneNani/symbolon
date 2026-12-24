package sync_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestDecodeStateOutbox: the follow-ups of a state decode strictly (07 §2 outbox).
func TestDecodeStateOutbox(t *testing.T) {
	good := sampleState(t)
	vlog := logs.LogID{Kind: logs.KindVault, ID: logs.ID{1}}
	olog := logs.LogID{Kind: logs.KindOrg, ID: logs.ID{2}}
	valid := []sync.Followup{
		{Log: vlog, Kind: sync.FollowEnvelope, Target: logs.ID{3}, Payload: []byte{1}},
		{Log: vlog, Kind: sync.FollowMachineEnvelope, Target: logs.ID{3}, Payload: []byte{1}},
		{Log: vlog, Kind: sync.FollowVaultMember, Target: logs.ID{3}},
		{Log: olog, Kind: sync.FollowOrgMember, Target: logs.ID{3}, Role: "admin"},
	}
	s, err := sync.DecodeState(good.Encode())
	ok(t, err)
	s.Outbox = valid
	got, err := sync.DecodeState(encodeState(t, s))
	ok(t, err)
	if len(got.Outbox) != 4 {
		t.Fatalf("outbox %+v", got.Outbox)
	}
	cases := map[string]sync.Followup{
		"kind":             {Log: vlog, Kind: "letter", Target: logs.ID{3}},
		"log-kind":         {Log: olog, Kind: sync.FollowVaultMember, Target: logs.ID{3}},
		"envelope-missing": {Log: vlog, Kind: sync.FollowEnvelope, Target: logs.ID{3}},
		"member-payload":   {Log: olog, Kind: sync.FollowOrgMember, Target: logs.ID{3}, Payload: []byte{1}},
		"envelope-role":    {Log: vlog, Kind: sync.FollowEnvelope, Target: logs.ID{3}, Role: "read", Payload: []byte{1}},
		"kind-no-log":      {Log: logs.LogID{ID: logs.ID{1}}, Kind: "letter", Target: logs.ID{3}},
		"org-on-vault-log": {Log: vlog, Kind: sync.FollowOrgMember, Target: logs.ID{3}},
	}
	for name, f := range cases {
		s.Outbox = append(append([]sync.Followup{}, valid...), f)
		if _, err := sync.DecodeState(encodeState(t, s)); !errors.Is(err, sync.ErrState) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// shareSetup: alice's vault with one item, bob and carol admitted to alice's org.
func shareSetup(t *testing.T) (*fam, *dev, *dev, logs.ID) {
	t.Helper()
	f := newFam(t)
	bob, carol := f.join(t, "bob"), f.join(t, "carol")
	return f, bob, carol, f.a.sharedVault(t)
}

// TestResumeGrant (OI-45, SH-9): a grant whose envelope upload failed keeps the envelope as a follow-up that
// survives a restart; Resume delivers the very envelope the entry references, and bob reads the vault.
func TestResumeGrant(t *testing.T) {
	f, bob, _, v := shareSetup(t)
	w, a := f.w, f.a
	ft := a.withFaults(failOn("PutVaultEnvelope"))
	counter := a.e.State().Counter
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(bob), Role: logs.RoleRead}}), errBoom)
	if a.e.State().Counter != counter+1 {
		t.Fatalf("staging is one state write (CS-4): counter %d after %d", a.e.State().Counter, counter)
	}
	out := a.e.Outbox()
	if len(out) != 2 || out[0].Kind != sync.FollowEnvelope || out[0].Target != acct(bob) || out[1].Kind != sync.FollowVaultMirror {
		t.Fatalf("outbox %+v", out)
	}
	if _, err := bob.read(v); !errors.Is(err, sync.ErrNoKey) {
		t.Fatalf("bob reads without his envelope: %v", err)
	}
	// Re-running the grant refuses (the principal is active); Resume repairs it, also after a restart.
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(bob), Role: logs.RoleRead}}), logs.ErrMalformed)
	n, err := a.e.Resume(w.ctx)
	want(t, err, errBoom)
	if n != 1 || len(a.e.Outbox()) != 1 {
		t.Fatalf("a refused follow-up is kept, the role is set: %d %+v", n, a.e.Outbox())
	}
	ft.hook = nil
	a.reopen()
	if len(a.e.Outbox()) != 1 {
		t.Fatal("the follow-up did not survive the restart")
	}
	n, err = a.e.Resume(w.ctx)
	ok(t, err)
	if n != 1 || len(a.e.Outbox()) != 0 {
		t.Fatalf("resume: %d %+v", n, a.e.Outbox())
	}
	bob.mustRead(t, v, 1)
	if n, err := a.e.Resume(w.ctx); err != nil || n != 0 {
		t.Fatalf("nothing left: %d %v", n, err)
	}
}

// TestResumeRevoke: a revoke whose rotation envelopes and mirror removal failed is completed by Resume: bob's
// membership is dropped even while carol's envelope of the new epoch is refused, and that envelope follows.
func TestResumeRevoke(t *testing.T) {
	f, bob, carol, v := shareSetup(t)
	w, a := f.w, f.a
	a.grant(t, v, logs.RoleRead, bob, carol)
	a.withFaults(failOn("PutVaultEnvelope"))
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(bob)})
	want(t, err, errBoom)
	out := a.e.Outbox()
	if len(out) != 2 || out[0].Target != acct(carol) || out[1].Kind != sync.FollowVaultMirror || out[1].Target != acct(bob) {
		t.Fatalf("outbox %+v", out)
	}
	ok(t, bob.e.SyncVaultLog(w.ctx, v)) // still a mirror member
	_, err = a.e.Resume(w.ctx)
	want(t, err, errBoom)
	want(t, bob.e.SyncVaultLog(w.ctx, v), sync.ErrForbidden)
	a.reopen()
	n, err := a.e.Resume(w.ctx)
	ok(t, err)
	if n != 1 {
		t.Fatalf("resumed %d", n)
	}
	carol.mustRead(t, v, 1)
	if carol.e.VaultLog(v).Epoch() != 1 {
		t.Fatal("no rotation")
	}
}

// TestResumeUnlanded: follow-ups of entries that never reached the server are kept while the log ends before their
// position and dropped once another entry took it, except the one for the mirror, which takes back the role that the
// grant had raised (RV-9); a log that fails to sync keeps its follow-ups while those of
// other logs complete.
func TestResumeUnlanded(t *testing.T) {
	f, bob, carol, v := shareSetup(t)
	w, a := f.w, f.a
	ft := a.withFaults(failOn("AppendLog"))
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(bob), Role: logs.RoleRead}}), errBoom)
	ft.hook = nil
	n, err := a.e.Resume(w.ctx)
	ok(t, err)
	if n != 1 || len(a.e.Outbox()) != 1 || f.member(bob, v) {
		t.Fatalf("an unlanded follow-up is kept while the log is shorter: %d %+v", n, a.e.Outbox())
	}
	// Another grant takes the position: the old follow-up is dropped, the new ones were completed by the grant.
	a.grant(t, v, logs.RoleRead, carol)
	if len(a.e.Outbox()) != 0 {
		t.Fatalf("outbox %+v", a.e.Outbox())
	}
	carol.mustRead(t, v, 1)

	// Two vaults with pending envelopes; the log of one fails to sync.
	v2 := a.sharedVault(t)
	ft.hook = failOn("PutVaultEnvelope")
	want(t, a.e.Grant(w.ctx, a.d, v2, []sync.Share{{Account: acct(bob), Role: logs.RoleRead},
		{Account: acct(carol), Role: logs.RoleRead}}), errBoom)
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(bob), Role: logs.RoleRead}}), errBoom)
	if len(a.e.Outbox()) != 6 { // an envelope and the mirror for each
		t.Fatalf("outbox %+v", a.e.Outbox())
	}
	ft.hook = failOn("GetLog", v2)
	n, err = a.e.Resume(w.ctx)
	want(t, err, errBoom)
	if n != 2 || len(a.e.Outbox()) != 4 || strings.Count(err.Error(), errBoom.Error()) != 1 {
		t.Fatalf("partial resume: %d %+v %v", n, a.e.Outbox(), err)
	}
	bob.mustRead(t, v, 1)
	// Each log is synced once per Resume.
	fetches := 0
	ft.hook = func(op string, id logs.ID) error {
		if op == "GetLog" && id == v2 {
			fetches++
		}
		return nil
	}
	n, err = a.e.Resume(w.ctx)
	ok(t, err)
	if n != 4 || fetches != 1 {
		t.Fatalf("resumed %d with %d fetches of the vault log", n, fetches)
	}
	bob.mustRead(t, v2, 1)
	carol.mustRead(t, v2, 1)
}

// TestStageFails: a state that cannot be saved stops an operation before anything is uploaded.
func TestStageFails(t *testing.T) {
	f, bob, _, v := shareSetup(t)
	w, a := f.w, f.a
	e, err := a.open(func(c *sync.Config) { c.Store = &onceStore{Store: a.store} })
	ok(t, err)
	want(t, e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(bob), Role: logs.RoleRead}}), errBoom)
	if n := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v})); n != 1 {
		t.Fatalf("vault log has %d entries", n)
	}
}

// TestResumeOrg: an admission whose mirror change failed is completed by Resume (the org copy decides); an org log
// that fails to sync keeps it.
func TestResumeOrg(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	x := w.create("bob")
	inv, err := a.e.Invite(w.ctx, f.org.Org)
	ok(t, err)
	ok(t, x.e.JoinOrg(w.ctx, inv))
	if o, _ := x.e.Org(f.org.Org); o.Len() != 1 {
		t.Fatalf("an invited account reads %d org entries, want the genesis (SH-2)", o.Len())
	}
	ft := a.withFaults(failOn("SetOrgMember"))
	want(t, a.e.AddMember(w.ctx, a.d, f.org.Org, acct(x)), errBoom)
	out := a.e.Outbox()
	if len(out) != 1 || out[0].Kind != sync.FollowOrgMember || out[0].Role != "member" {
		t.Fatalf("outbox %+v", out)
	}
	// Still invited: bob reads only the genesis.
	o, err := x.e.SyncOrg(w.ctx, f.org.Org)
	ok(t, err)
	if o.Len() != 1 {
		t.Fatalf("org log %d", o.Len())
	}
	ft.hook = failOn("GetLog", f.org.Org)
	_, err = a.e.Resume(w.ctx)
	want(t, err, errBoom)
	ft.hook = nil
	n, err := a.e.Resume(w.ctx)
	ok(t, err)
	if n != 1 {
		t.Fatalf("resumed %d", n)
	}
	o, err = x.e.SyncOrg(w.ctx, f.org.Org)
	ok(t, err)
	if o.Len() != 2 {
		t.Fatalf("org log %d after admission", o.Len())
	}
}

// onceStore is a Store whose first Save fails (a following one succeeds), so that an operation that ignored the
// failure would complete.
type onceStore struct {
	sync.Store
	failed bool
}

func (s *onceStore) Save(name string, b []byte) error {
	if !s.failed {
		s.failed = true
		return errBoom
	}
	return s.Store.Save(name, b)
}

// TestResumeSuperseded (05 SH-9, RV-9): a later entry changed the role of the target of a mirror change that an
// interrupted operation left out. For an org log it is dropped, not performed: it would undo the mirror change that came
// with that entry. For a vault log the later entry settles it as well.
func TestResumeSuperseded(t *testing.T) {
	t.Run("vault", func(t *testing.T) {
		f, bob, carol, v := shareSetup(t)
		w, a := f.w, f.a
		a.grant(t, v, logs.RoleRead, bob, carol)
		a.withFaults(failOn("SetVaultMember"))
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(bob)})
		want(t, err, errBoom)
		a.withFaults(nil)
		a.mustRead(t, v, 1)
		a.grant(t, v, logs.RoleRead, bob)   // granted again before the removal's follow-up was made up for
		if n := len(a.e.Outbox()); n != 1 { // carol's envelope; the grant settled bob's role
			t.Fatalf("%d follow-ups", n)
		}
		n, err := a.e.Resume(w.ctx)
		ok(t, err)
		if n != 1 || len(a.e.Outbox()) != 0 {
			t.Fatalf("resumed %d, left %+v", n, a.e.Outbox())
		}
		bob.mustRead(t, v, 1)
	})
	t.Run("org", func(t *testing.T) {
		f := newFam(t)
		w, a := f.w, f.a
		b := f.join(t, "bob")
		a.withFaults(failOn("SetOrgMember"))
		want(t, qerr(a.e.SetOrgRole(w.ctx, a.d, f.org.Org, acct(b), logs.OrgAdmin)), errBoom)
		a.withFaults(nil)
		_, err := a.e.SyncOrg(w.ctx, f.org.Org)
		ok(t, err)
		ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, f.org.Org, acct(b), logs.OrgMember)))
		n, err := a.e.Resume(w.ctx)
		ok(t, err)
		if n != 0 || len(a.e.Outbox()) != 0 {
			t.Fatalf("resumed %d, left %+v", n, a.e.Outbox())
		}
		if r := f.mirrorRole(t, b); r != string(logs.OrgMember) {
			t.Fatalf("mirror role %q", r)
		}
		// The other direction.
		ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, f.org.Org, acct(b), logs.OrgAdmin)))
		admin := f.mirrorRole(t, b)
		a.withFaults(failOn("SetOrgMember"))
		want(t, qerr(a.e.SetOrgRole(w.ctx, a.d, f.org.Org, acct(b), logs.OrgMember)), errBoom)
		a.withFaults(nil)
		_, err = a.e.SyncOrg(w.ctx, f.org.Org)
		ok(t, err)
		ok(t, qerr(a.e.SetOrgRole(w.ctx, a.d, f.org.Org, acct(b), logs.OrgAdmin)))
		_, err = a.e.Resume(w.ctx)
		ok(t, err)
		if r := f.mirrorRole(t, b); r != admin || len(a.e.Outbox()) != 0 {
			t.Fatalf("mirror role %q, want %q; left %+v", r, admin, a.e.Outbox())
		}
	})
	t.Run("carried role", func(t *testing.T) { // a fork resolution carries a role over (FR-5), then the account is removed
		f, bob, _, v := shareSetup(t)
		f.a.grant(t, v, logs.RoleRead, bob)
		carried := sync.Followup{Kind: sync.FollowVaultMember, Target: acct(bob), Role: string(logs.RoleRead)}
		if sync.Superseded(f.a.e.VaultLog(v), carried) {
			t.Fatal("the role is still the one in the log")
		}
		_, err := f.a.e.Revoke(f.w.ctx, f.a.d, v, []logs.ID{acct(bob)})
		ok(t, err)
		if !sync.Superseded(f.a.e.VaultLog(v), carried) {
			t.Fatal("the removed account would be a member again")
		}
	})
}

// TestResumeRemovedRecipient (SH-9): the envelopes of a rotation were not sent, and one of its recipients was removed
// since. The server refuses that envelope for good; it is dropped, and the others arrive.
func TestResumeRemovedRecipient(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b, c)
	b.mustRead(t, v, 1)
	c.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	_, err := a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	_, err = a.e.SyncVault(w.ctx, v)
	ok(t, err)
	for _, x := range []struct{ gone, stays *dev }{{b, c}, {c, b}} { // whatever the order of the envelopes is
		fl.hook = failOn("PutVaultEnvelope")
		want(t, a.e.RotateVault(w.ctx, a.d, v), errBoom)
		fl.hook = nil
		_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(x.gone)})
		ok(t, err)
		_, err = a.e.Resume(w.ctx)
		ok(t, err)
		if n := len(a.e.Outbox()); n != 0 {
			t.Fatalf("%d follow-ups left", n)
		}
		_, err = x.stays.e.LoadVaultKeys(w.ctx, x.stays.d, v)
		ok(t, err)
		_, epoch := x.stays.e.Position(v)
		_, err = x.stays.e.Keys().TK(items.ID(v), epoch-1) // the epoch whose envelopes were late
		ok(t, err)
		a.grant(t, v, logs.RoleRead, x.gone)
	}
}
