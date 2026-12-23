package logs

import (
	"slices"
	"testing"
)

// Restrictions of the abandoned branch A that are not role reductions (03 FR-7, FR-8 (iii), (iv)): break-glass
// setups A ended and grants A made temporary (vault logs), a raised threshold, tightened policy keys and members or
// managers removed from groups (org logs). A served branch B that lacks one of them resolves the fork only after the
// resolver carried it over.

// resolvesVault replays a vault branch and checks it against the copy; it returns the fork and Resolve's error.
func (w *world) resolvesVault(copied, entries []*Entry) (*LogFork, error) {
	w.t.Helper()
	v := w.replayVault(entries)
	fk, forked, err := v.Fork(copied)
	ok0(w.t, err)
	if !forked {
		w.t.Fatal("no fork")
	}
	_, err = v.Resolve(fk)
	return fk, err
}

// TestVaultForkBreakGlass (15 BG-2, FR-8 (iv), FR-7; 06 "server forks to drop a non-role restriction"): bob vetoes
// carol's break-glass setup on A; the server withholds the veto from alice, who appends on B. A resolution that does
// not end the setup before its rotation is refused, so the client that saw the veto never sees the setup active
// again (15 T7); the carry-over ends it.
func TestVaultForkBreakGlass(t *testing.T) {
	_, vw := orgVault(t) // bob creates an org-owned vault; carol and dave are org members
	vw.add(TypeGrant, vw.grantBody("alice", RoleAdmin, 0), "bob")
	setup := vw.add(TypeBreakGlass, vw.setup("carol", RoleRead, 3600, 7200), "bob")
	carol := vw.accts["carol"].id
	a := vw.branch(func() { vw.add(TypeEndBreakGlass, EndBreakGlassBody{Responder: carol}, "bob") })
	onB := func(ab *Entry, build func()) []*Entry {
		return vw.branch(func() {
			vw.add(TypeGrant, vw.grantBody("dave", RoleRead, 0), "alice")
			vw.resolveBy(ab, "bob")
			build()
		})
	}
	end := func() { vw.add(TypeEndBreakGlass, EndBreakGlassBody{Responder: carol}, "bob") }
	rotate := func() { vw.rotateBy("bob") }
	uncarried := onB(a[3], rotate)
	fk, err := vw.resolvesVault(a, uncarried)
	wantRule(t, err, ErrFork, "FR-8")
	if !slices.Equal(fk.Ended, []ID{carol}) || len(fk.Reduced) != 0 || fk.ended[carol] != setup.Seq {
		t.Fatalf("ended %v reduced %v", fk.Ended, fk.Reduced)
	}
	if c := vw.replayVault(uncarried).Carry(fk); !slices.Equal(c.Ended, []ID{carol}) || len(c.Roles) != 0 {
		t.Fatalf("carry %+v", c)
	}
	for name, c := range map[string]struct {
		build func()
		err   bool
	}{
		"carried":                {func() { end(); rotate() }, false},
		"carried after a rotate": {func() { rotate(); end() }, true},
		"carried, no rotate yet": {end, false},
		"designated anew on B": {func() {
			end()
			vw.add(TypeBreakGlass, vw.setup("carol", RoleWrite, 0, 900), "alice")
			rotate()
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			entries := onB(a[3], c.build)
			_, err := vw.resolvesVault(a, entries)
			if c.err {
				wantRule(t, err, ErrFork, "FR-8")
				return
			}
			ok0(t, err)
			v := vw.replayVault(entries)
			if bg, ok := v.BreakGlass(carol); ok && bg.Seq == setup.Seq {
				t.Fatal("the vetoed setup is active on the accepted branch")
			}
			if c := v.Carry(fk); !c.Empty() {
				t.Fatalf("carry after the carry-over %+v", c)
			}
		})
	}
	// B vetoed as well (another entry at f): the setup A ended is A's restriction, which B keeps.
	both := vw.branch(func() {
		vw.add(TypeEndBreakGlass, EndBreakGlassBody{Responder: carol}, "alice")
		vw.resolveBy(a[3], "bob")
	})
	fk, err = vw.resolvesVault(a, both)
	ok0(t, err)
	if !slices.Equal(fk.Ended, []ID{carol}) {
		t.Fatalf("ended %v", fk.Ended)
	}
	// A setup ends also through a grant to its responder; one that A made itself is not on B.
	byGrant := vw.branch(func() {
		vw.add(TypeGrant, vw.grantBody("carol", RoleRead, 0), "bob")
		vw.add(TypeRevoke, RevokeBody{Principal: carol}, "bob")
		vw.add(TypeBreakGlass, vw.setup("dave", RoleRead, 0, 900), "bob")
		vw.add(TypeEndBreakGlass, EndBreakGlassBody{Responder: vw.accts["dave"].id}, "bob")
	})
	fk, err = vw.resolvesVault(byGrant, onB(byGrant[3], rotate))
	wantRule(t, err, ErrFork, "FR-8")
	if !slices.Equal(fk.Ended, []ID{carol}) || len(fk.Reduced) != 0 {
		t.Fatalf("ended %v reduced %v", fk.Ended, fk.Reduced)
	}
}

// TestVaultForkUntil (15 TG-1, TG-2, FR-8 (iv)): A turns carol's permanent grant into a temporary one (revoke and a
// grant with until); a B on which carol keeps the permanent grant, or gets a later until, is refused. The carry-over
// revokes her (a set-role keeps B's until); a role A lowered keeps A's until through a set-role.
func TestVaultForkUntil(t *testing.T) {
	w := newWorld(t, KindVault, "alice", "bob", "carol", "dave")
	w.vaultGenesis("alice", VaultShared)
	w.add(TypeGrant, w.grantBody("bob", RoleAdmin, 0), "alice")
	w.add(TypeGrant, w.grantBody("carol", RoleWrite, 0), "alice")
	carol := w.accts["carol"].id
	temp := func(role Role, epoch, until uint64) GrantBody {
		b := w.grantBody("carol", role, epoch)
		b.Until = until
		return b
	}
	a := w.branch(func() {
		w.add(TypeRevoke, RevokeBody{Principal: carol}, "alice")
		w.rotateBy("alice")
		w.add(TypeGrant, temp(RoleWrite, 1, 3600), "alice")
	})
	onB := func(build func()) []*Entry {
		return w.branch(func() {
			w.resolveBy(a[3], "alice")
			build()
		})
	}
	uncarried := onB(func() { w.rotateBy("alice") })
	fk, err := w.resolvesVault(a, uncarried)
	wantRule(t, err, ErrFork, "FR-8")
	if !slices.Equal(fk.Reduced, []ID{carol}) {
		t.Fatalf("reduced %v", fk.Reduced)
	}
	if c := w.replayVault(uncarried).Carry(fk).Roles; len(c) != 1 || c[0].Account != carol || c[0].Role != "" {
		t.Fatalf("carry %+v", c)
	}
	regrant := func(until uint64) func() {
		return func() {
			w.add(TypeRevoke, RevokeBody{Principal: carol}, "alice")
			w.rotateBy("alice")
			w.add(TypeGrant, temp(RoleWrite, 1, until), "alice")
		}
	}
	for name, c := range map[string]struct {
		build func()
		err   bool
	}{
		"revoked": {func() {
			w.add(TypeRevoke, RevokeBody{Principal: carol}, "alice")
			w.rotateBy("alice")
		}, false},
		"granted again":      {regrant(3600), false},
		"granted for longer": {regrant(7200), true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := w.resolvesVault(a, onB(c.build))
			if c.err {
				wantRule(t, err, ErrFork, "FR-8")
				return
			}
			ok0(t, err)
		})
	}

	// From a temporary grant: A lowers it (a set-role keeps the until), or grants it again with an earlier until.
	t2 := newWorld(t, KindVault, "alice", "bob", "carol")
	t2.vaultGenesis("alice", VaultShared)
	t2.add(TypeGrant, t2.grantBody("bob", RoleAdmin, 0), "alice")
	g := t2.grantBody("carol", RoleWrite, 0)
	g.Until = 7200
	t2.add(TypeGrant, g, "alice")
	lowered := t2.branch(func() { t2.add(TypeSetRole, VaultSetRoleBody{Principal: carol, Role: RoleRead}, "alice") })
	shorter := t2.branch(func() {
		t2.add(TypeRevoke, RevokeBody{Principal: carol}, "alice")
		t2.rotateBy("alice")
		g := t2.grantBody("carol", RoleWrite, 1)
		g.Until = 3600
		t2.add(TypeGrant, g, "alice")
		t2.add(TypeSetRole, VaultSetRoleBody{Principal: carol, Role: RoleRead}, "alice")
	})
	b := t2.replayVault(t2.branch(func() {
		t2.add(TypeRevoke, RevokeBody{Principal: carol}, "alice")
		g := t2.grantBody("carol", RoleWrite, 0)
		g.Until = 3600
		t2.add(TypeGrant, g, "alice")
		t2.resolveBy(lowered[3], "alice")
	}))
	fk, _, err = b.Fork(lowered)
	ok0(t, err)
	if c := b.Carry(fk).Roles; len(c) != 1 || c[0].Role != string(RoleRead) || fk.rights[carol].until != 7200 {
		t.Fatalf("carry %+v rights %+v", c, fk.rights[carol])
	}
	b = t2.replayVault(t2.branch(func() { t2.resolveBy(shorter[3], "alice") }))
	fk, _, err = b.Fork(shorter)
	ok0(t, err)
	if c := b.Carry(fk).Roles; len(c) != 1 || c[0].Role != "" || fk.rights[carol] != (right{rank: 1, until: 3600}) {
		t.Fatalf("carry %+v rights %+v", c, fk.rights[carol])
	}
}

// TestRightCovers: a role at least as high and an until no later (none is the latest).
func TestRightCovers(t *testing.T) {
	for _, c := range []struct {
		r, o right
		want bool
	}{
		{right{2, 0}, right{3, 0}, false},
		{right{0, 0}, right{0, 5}, true},
		{right{2, 0}, right{2, 0}, true},
		{right{2, 0}, right{1, 9}, true},
		{right{2, 9}, right{1, 0}, false},
		{right{2, 9}, right{2, 9}, true},
		{right{2, 9}, right{2, 10}, false},
		{right{2, 9}, right{2, 8}, true},
	} {
		if got := c.r.covers(c.o); got != c.want {
			t.Errorf("%+v covers %+v: %v", c.r, c.o, got)
		}
	}
}

// TestOrgForkThreshold (13 QR-1, FR-8 (iv)): A raised the threshold to 2; B keeps 1, so that one admin alone signs
// quorum entries after the switch (here bob makes himself owner). The resolution is refused until the resolver
// carries the threshold over; a B that raised it itself needs nothing; A that raised and lowered again restricts
// nothing.
func TestOrgForkThreshold(t *testing.T) {
	w, a := forkOrg(t) // A: remove carol, dave admin, set-threshold 2, add eve, anchor
	carol, bob := w.accts["carol"].id, w.accts["bob"].id
	f := a[5]
	resolve := func(build func()) *OrgLog {
		o, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
			w.add(TypeAnchor, AnchorBody{}, "bob")
			w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 7, "alice",
				"bob"))
			w.add(TypeRemoveMember, RemoveMemberBody{Member: carol}, "alice")
			build()
		}))
		ok0(t, err)
		return o
	}
	dave := w.accts["dave"].id
	o := resolve(func() {
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: bob, Role: OrgOwner}, 8, "bob"))
		// Signed by A's threshold of admins and by more: not below it.
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: dave, Role: OrgAdmin}, 9, "alice",
			"bob"))
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: dave, Role: OrgMember}, 10,
			"alice", "bob", "dave"))
	})
	fk, _, err := o.Fork(a)
	ok0(t, err)
	if fk.Threshold != 2 || fk.Quorum() != 2 || len(fk.Underquorum) != 1 || fk.Underquorum[0].Type != TypeSetRole {
		t.Fatalf("threshold %d, quorum %d, under %v", fk.Threshold, fk.Quorum(), fk.Underquorum)
	}
	_, err = o.Resolve(fk)
	wantRule(t, err, ErrFork, "FR-8")
	if c := o.Carry(fk); c.Threshold != 2 || len(c.Roles) != 0 {
		t.Fatalf("carry %+v", c)
	}
	carried := resolve(func() {
		w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, 8, "alice"))
	})
	_, err = carried.Resolve(fk)
	ok0(t, err)
	if c := carried.Carry(fk); !c.Empty() {
		t.Fatalf("carry %+v", c)
	}
	// B's own threshold 2 before the resolution: nothing to carry.
	own, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
		w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, 6, "alice"))
		w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 7, "alice",
			"bob"))
		w.add(TypeRemoveMember, RemoveMemberBody{Member: carol}, "alice")
	}))
	ok0(t, err)
	fk, _, _ = own.Fork(a)
	_, err = own.Resolve(fk)
	ok0(t, err)
	// Raised and lowered again on A: no restriction.
	back := w.branch(func() {
		w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, 3, "alice"))
		w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 1}, 4, "alice", "bob"))
	})
	fk, _, err = w.org().Fork(back)
	ok0(t, err)
	if fk.Threshold != 0 {
		t.Fatalf("threshold %d", fk.Threshold)
	}
	// From threshold 2, A lowers it to 1: no restriction. B at 3 keeps A's 2 without a carry-over.
	w2 := sharedOrg(t)
	w2.entries = append(w2.entries, w2.quorum(TypeAddMember, AddMemberBody{Member: w2.accts["eve"].ref(),
		Role: OrgAdmin}, 5, "alice"))
	w2.entries = append(w2.entries, w2.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, 6, "alice"))
	lowered := w2.branch(func() {
		w2.entries = append(w2.entries, w2.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 1}, 7, "alice",
			"bob"))
	})
	fk, _, err = w2.org().Fork(lowered)
	ok0(t, err)
	if fk.Threshold != 0 {
		t.Fatalf("threshold %d", fk.Threshold)
	}
	higher, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
		w.entries = append(w.entries, w.quorum(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(),
			Role: OrgAdmin}, 6, "alice"))
		w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 3}, 7, "alice"))
	}))
	ok0(t, err)
	fk, _, err = higher.Fork(a)
	ok0(t, err)
	if c := higher.Carry(fk); c.Threshold != 0 || fk.Threshold != 2 {
		t.Fatalf("carry %+v", c)
	}
}

// policyBody builds a set-policy body from values (encoded) and optional keys.
func policyBody(values map[string]any, optional ...string) SetPolicyBody {
	b := SetPolicyBody{Policy: map[string]RawCBOR{}, Optional: append([]string{}, optional...)}
	for k, v := range values {
		b.Policy[k] = mustMarshal(v)
	}
	return b
}

// TestOrgForkPolicy (13 PO-2, PO-8, FR-8 (iv)): A tightens share links and loosens admin access; B keeps the old
// policy. Only the tightened key is A's restriction; the carry-over takes it from A into B's policy, and a B that
// is as strict already, or stricter, needs nothing. A key this client does not know counts as tightened when A
// changes it.
func TestOrgForkPolicy(t *testing.T) {
	w := sharedOrg(t)
	setPolicy := func(b SetPolicyBody, pid byte) {
		w.entries = append(w.entries, w.quorum(TypeSetPolicy, b, pid, "alice"))
	}
	setPolicy(policyBody(map[string]any{PolicyAdminAccess: true, "x_hint": 1}, "x_hint"), 5)
	a := w.branch(func() {
		setPolicy(policyBody(map[string]any{PolicyShareLinks: ShareLinksForbid, PolicyAdminAccess: true,
			PolicyIcons: IconsAllow, "x_hint": 1, "a_future": 2}, PolicyIcons, "x_hint"), 6)
		setPolicy(policyBody(map[string]any{PolicyShareLinks: ShareLinksPassword, PolicyIcons: IconsAllow,
			"x_hint": 1, "a_future": 2}, PolicyIcons, "x_hint"), 7)
	})
	f := a[6]
	onB := func(build func()) *OrgLog {
		o, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
			w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 9, "alice"))
			build()
		}))
		ok0(t, err)
		return o
	}
	o := onB(func() {})
	fk, _, err := o.Fork(a)
	ok0(t, err)
	if want := []string{"a_future", PolicyAdminAccess, PolicyShareLinks}; !slices.Equal(fk.Policy, want) {
		t.Fatalf("policy keys %v", fk.Policy)
	}
	_, err = o.Resolve(fk)
	wantRule(t, err, ErrFork, "FR-8")
	c := o.Carry(fk)
	want := policyBody(map[string]any{PolicyShareLinks: ShareLinksPassword, "x_hint": 1, "a_future": 2}, "x_hint")
	if c.Policy == nil || !slices.Equal(c.Policy.Optional, want.Optional) || len(c.Policy.Policy) != 3 {
		t.Fatalf("carry %+v", c.Policy)
	}
	if got := changedKeys(c.Settings); !slices.Equal(got, []string{PolicyShareLinks, PolicyAdminAccess, "a_future"}) {
		t.Fatalf("settings to show %v", got)
	}
	for k, v := range want.Policy {
		if string(c.Policy.Policy[k]) != string(v) {
			t.Fatalf("carry %s", k)
		}
	}
	carried := onB(func() { setPolicy(*c.Policy, 10) })
	_, err = carried.Resolve(fk)
	ok0(t, err)
	if carried.Policy().AdminAccess || carried.Policy().ShareLinks != ShareLinksPassword {
		t.Fatalf("policy %+v", carried.Policy())
	}
	// Stricter on B (forbid, admin access off, the unknown key as on A): nothing to carry.
	stricter := onB(func() {
		setPolicy(policyBody(map[string]any{PolicyShareLinks: ShareLinksForbid, "a_future": 2}), 10)
	})
	_, err = stricter.Resolve(fk)
	ok0(t, err)
	if c := stricter.Carry(fk); !c.Empty() {
		t.Fatalf("carry %+v", c)
	}
	// Relaxed after the carry-over: the head no longer keeps A's restriction.
	relaxed := onB(func() {
		setPolicy(*c.Policy, 10)
		setPolicy(policyBody(map[string]any{"a_future": 2}), 11)
	})
	_, err = relaxed.Resolve(fk)
	wantRule(t, err, ErrFork, "FR-8")
	// The unknown key made optional on B: another value of a key this client cannot judge.
	optional := onB(func() {
		setPolicy(policyBody(map[string]any{PolicyShareLinks: ShareLinksForbid, "a_future": 2}, "a_future"), 10)
	})
	_, err = optional.Resolve(fk)
	wantRule(t, err, ErrFork, "FR-8")
	otherValue := onB(func() {
		setPolicy(policyBody(map[string]any{PolicyShareLinks: ShareLinksForbid, "a_future": 3}, "a_future"), 10)
	})
	_, err = otherValue.Resolve(fk)
	wantRule(t, err, ErrFork, "FR-8")
	// A without a set-policy restricts no key.
	fk, _, err = o.Fork(w.branch(func() { w.add(TypeAnchor, AnchorBody{}, "alice") }))
	ok0(t, err)
	if len(fk.Policy) != 0 {
		t.Fatalf("policy keys %v", fk.Policy)
	}
}

// TestPolicyAtLeast (13 PO-2): the order of each key, strict on the left.
func TestPolicyAtLeast(t *testing.T) {
	idp := func(issuer, client string, age uint64, group string) IdPPolicy {
		return IdPPolicy{Issuer: issuer, ClientID: client, MaxAge: age, Group: group}
	}
	base := idp("https://idp.example.org", "c", 3600, "g")
	cases := []struct {
		key         string
		strict, lax any
	}{
		{PolicyShareLinks, ShareLinksPassword, ShareLinksAllow},
		{PolicyShareLinkMaxDays, uint64(1), uint64(2)},
		{PolicyShareLinkMaxViews, uint64(1), uint64(2)},
		{PolicyMinClient, uint64(2), uint64(1)},
		{PolicyDeviceStorage, "hardware", StorageAny},
		{PolicySSHConfirm, true, false},
		{PolicyBreachCheck, false, true},
		{PolicyExport, false, true},
		{PolicyAdminAccess, false, true},
		{PolicyIcons, IconsForbid, IconsAllow},
		{PolicyIdP, base, idp("https://idp.example.org", "c", 3600, "")},
		{PolicyIdP, base, idp("https://idp.example.org", "c", 3601, "g")},
	}
	for _, c := range cases {
		s := policyBody(map[string]any{c.key: c.strict})
		l := policyBody(map[string]any{c.key: c.lax})
		if !policyAtLeast(c.key, &s, &l) || policyAtLeast(c.key, &l, &s) {
			t.Errorf("%s: %v vs %v", c.key, c.strict, c.lax)
		}
		if !policyAtLeast(c.key, &s, &s) || !policyAtLeast(c.key, &l, &l) {
			t.Errorf("%s: not reflexive", c.key)
		}
	}
	none := policyBody(nil)
	with := policyBody(map[string]any{PolicyIdP: base})
	other := []IdPPolicy{idp("https://other.example.org", "c", 3600, "g"), idp("https://idp.example.org", "d", 3600, "g"),
		idp("https://idp.example.org", "c", 3600, "h")}
	if !policyAtLeast(PolicyIdP, &with, &none) || policyAtLeast(PolicyIdP, &none, &with) {
		t.Error("idp against none")
	}
	for _, v := range other {
		b := policyBody(map[string]any{PolicyIdP: v})
		if policyAtLeast(PolicyIdP, &b, &with) || policyAtLeast(PolicyIdP, &with, &b) {
			t.Errorf("idp %+v comparable", v)
		}
	}
}

// TestOrgForkGroups (OL-3, FR-8 (iii), (iv)): A removes carol from group g1 as member and manager. A B on which she
// is still in the group, or on which she signed a set-group of g1 as its manager, is refused; the carry-over
// removes her (and the accounts the role carry-over removes first); a group B deleted keeps the restriction.
func TestOrgForkGroups(t *testing.T) {
	w := sharedOrg(t) // g1 = {carol, dave} managed by carol
	carol, dave := w.accts["carol"].id, w.accts["dave"].id
	g1 := ID{0x61}
	both := []ID{carol, dave}
	slices.SortFunc(both, compareID)
	a := w.branch(func() {
		w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{dave}, Managers: []ID{}}, "alice")
		w.add(TypeSetGroup, SetGroupBody{Group: ID{0x63}, Members: []ID{dave}, Managers: []ID{}}, "alice")
	})
	f := a[5]
	onB := func(build func()) *OrgLog {
		o, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
			w.add(TypeAnchor, AnchorBody{}, "bob")
			w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 9, "alice"))
			build()
		}))
		ok0(t, err)
		return o
	}
	o := onB(func() {})
	fk, _, err := o.Fork(a)
	ok0(t, err)
	if len(fk.Groups) != 1 || fk.Groups[0].Group != g1 || !slices.Equal(fk.Groups[0].Members, []ID{carol}) ||
		!slices.Equal(fk.Groups[0].Managers, []ID{carol}) {
		t.Fatalf("groups %+v", fk.Groups)
	}
	_, err = o.Resolve(fk)
	wantRule(t, err, ErrFork, "FR-8")
	c := o.Carry(fk)
	if len(c.Groups) != 1 || !slices.Equal(c.Groups[0].Members, []ID{dave}) || len(c.Groups[0].Managers) != 0 ||
		c.Groups[0].Managers == nil {
		t.Fatalf("carry %+v", c.Groups)
	}
	for name, tc := range map[string]struct {
		build func()
		err   bool
	}{
		"carried": {func() { w.add(TypeSetGroup, c.Groups[0], "alice") }, false},
		"deleted": {func() { w.add(TypeDeleteGroup, DeleteGroupBody{Group: g1}, "bob") }, false},
		"member kept": {func() {
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: both, Managers: []ID{dave}}, "alice")
		}, true},
		"manager kept": {func() {
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{dave}, Managers: []ID{carol}}, "alice")
		}, true},
		"other group by its manager": {func() {
			w.add(TypeSetGroup, SetGroupBody{Group: ID{0x64}, Members: []ID{carol}, Managers: []ID{carol}}, "alice")
			w.add(TypeSetGroup, SetGroupBody{Group: ID{0x64}, Members: both, Managers: []ID{carol}}, "carol")
			w.add(TypeSetGroup, c.Groups[0], "alice")
		}, false},
		"another manager": {func() {
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: both, Managers: []ID{dave}}, "alice")
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{dave}, Managers: []ID{dave}}, "dave")
		}, false},
		"signed as manager, admin afterwards": {func() {
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{dave}, Managers: []ID{carol}}, "carol")
			w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: carol, Role: OrgAdmin}, 10,
				"alice"))
			w.add(TypeSetGroup, c.Groups[0], "alice")
		}, true},
		"removed manager as admin": {func() {
			w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: carol, Role: OrgAdmin}, 10,
				"alice"))
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{dave}, Managers: []ID{}}, "carol")
		}, false},
		"signed as manager": {func() {
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{carol}, Managers: []ID{carol}}, "carol")
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{}, Managers: []ID{}}, "alice")
		}, true},
		"other group as admin": {func() {
			w.add(TypeSetGroup, SetGroupBody{Group: ID{0x64}, Members: []ID{carol}, Managers: []ID{}}, "bob")
			w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: []ID{dave}, Managers: []ID{}}, "bob")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			o := onB(tc.build)
			_, err := o.Resolve(fk)
			if tc.err {
				wantRule(t, err, ErrFork, "FR-8")
				return
			}
			ok0(t, err)
			if c := o.Carry(fk); !c.Empty() {
				t.Fatalf("carry %+v", c)
			}
		})
	}
	// A deleted g1 and removed dave: the role carry-over removes dave first, the set-group lists neither.
	deleted := w.branch(func() {
		w.add(TypeDeleteGroup, DeleteGroupBody{Group: g1}, "alice")
		w.add(TypeRemoveMember, RemoveMemberBody{Member: dave}, "alice")
	})
	o = onB(func() {})
	fk, _, err = o.Fork(deleted)
	ok0(t, err)
	if len(fk.Groups) != 1 || !slices.Equal(fk.Groups[0].Members, both) {
		t.Fatalf("groups %+v", fk.Groups)
	}
	c = o.Carry(fk)
	if len(c.Roles) != 1 || len(c.Groups) != 1 || len(c.Groups[0].Members) != 0 || len(c.Groups[0].Managers) != 0 {
		t.Fatalf("carry %+v", c)
	}
	// A only widened g1 (dave becomes a manager too): no restriction.
	widened := w.branch(func() {
		w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: both, Managers: both}, "alice")
	})
	fk, _, err = o.Fork(widened)
	ok0(t, err)
	if len(fk.Groups) != 0 {
		t.Fatalf("groups %+v", fk.Groups)
	}
}

// TestCarryOverEmpty: each part of a carry-over makes it non-empty.
func TestCarryOverEmpty(t *testing.T) {
	if !(CarryOver{}).Empty() {
		t.Fatal("zero")
	}
	for _, c := range []CarryOver{{Roles: []Carried{{}}}, {Ended: []ID{{1}}}, {Groups: []SetGroupBody{{}}},
		{Threshold: 2}, {Policy: &SetPolicyBody{}}} {
		if c.Empty() {
			t.Errorf("%+v", c)
		}
	}
}

// TestMergePolicy: keys taken from the other body keep its optionality, the others keep theirs; a key it lacks is
// removed; the optional keys stay sorted.
func TestMergePolicy(t *testing.T) {
	base := policyBody(map[string]any{PolicyIcons: IconsAllow, PolicyAdminAccess: true, PolicyExport: true,
		"x_zeta": 1, "x_hint": 1}, PolicyIcons, "x_hint", "x_zeta")
	from := policyBody(map[string]any{PolicyIcons: IconsForbid, PolicyExport: false}, PolicyIcons)
	got := mergePolicy(base, &from, []string{PolicyAdminAccess, PolicyExport, PolicyIcons, "x_hint"})
	if !slices.Equal(got.Optional, []string{PolicyIcons, "x_zeta"}) || len(got.Policy) != 3 {
		t.Fatalf("%+v", got)
	}
	if _, ok := base.Policy[PolicyAdminAccess]; !ok || len(base.Optional) != 3 {
		t.Fatal("base changed")
	}
	p, err := decodePolicy(0, &got)
	ok0(t, err)
	if p.Icons != IconsForbid || p.Export || p.AdminAccess || len(p.Unknown) != 0 {
		t.Fatalf("%+v", p)
	}
}

// TestOrgForkGroupCarry (FR-7): the set-group of the carry-over leaves out the accounts the role carry-over removes
// before it, and keeps those it only lowers.
func TestOrgForkGroupCarry(t *testing.T) {
	w := sharedOrg(t)
	bob, carol, dave := w.accts["bob"].id, w.accts["carol"].id, w.accts["dave"].id
	g1 := ID{0x61}
	sorted := func(ids ...ID) []ID {
		slices.SortFunc(ids, compareID)
		return ids
	}
	w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: sorted(bob, carol, dave), Managers: []ID{carol}}, "alice")
	a := w.branch(func() {
		w.add(TypeSetGroup, SetGroupBody{Group: g1, Members: sorted(bob, dave), Managers: []ID{}}, "alice")
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: bob, Role: OrgMember}, 7, "alice"))
		w.add(TypeRemoveMember, RemoveMemberBody{Member: dave}, "alice")
	})
	resolve := func() {
		w.add(TypeAnchor, AnchorBody{}, "alice")
		w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: a[6].Ref()}, 9, "alice"))
	}
	o, err := ReplayOrg(w.log.ID, w.dir, w.branch(resolve))
	ok0(t, err)
	fk, _, err := o.Fork(a)
	ok0(t, err)
	c := o.Carry(fk)
	if len(c.Roles) != 2 || len(c.Groups) != 1 || !slices.Equal(c.Groups[0].Members, []ID{bob}) {
		t.Fatalf("carry %+v", c)
	}
	carried, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
		resolve()
		w.add(TypeRemoveMember, RemoveMemberBody{Member: dave}, "alice")
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: bob, Role: OrgMember}, 10, "alice"))
		w.add(TypeSetGroup, c.Groups[0], "alice")
	}))
	ok0(t, err)
	_, err = carried.Resolve(fk)
	ok0(t, err)
}
