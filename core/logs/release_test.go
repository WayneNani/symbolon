package logs

import (
	"slices"
	"testing"
)

// selfDemotedOrg: in sharedOrg, alice makes dave admin; bob (admin) adds eve as member, sets his own role to member
// (OI-272) and rotates. His entries (seq 2, 6, 7) now wait for his anchor, which he may no longer append.
func selfDemotedOrg(t *testing.T) *world {
	w := sharedOrg(t)
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["dave"].id, Role: OrgAdmin}, 6,
		"alice"))
	w.add(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgMember}, "bob")
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["bob"].id, Role: OrgMember}, 7,
		"bob"))
	w.rotateAccount("bob")
	return w
}

func release(ids ...ID) AnchorBody {
	out := slices.Clone(ids)
	slices.SortFunc(out, compareID)
	return AnchorBody{Release: out}
}

func waitingFor(t *testing.T, got []Waiting, want ...Waiting) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("waiting %v, want %v", got, want)
	}
}

// TestRule_AN4_SelfDemotedOrg reproduces OI-272 and its resolution: the org log waits for an anchor that its signer
// may not append (SR-4) and no other entry can be built on it; an owner releases the account (AN-4).
func TestRule_AN4_SelfDemotedOrg(t *testing.T) {
	w := selfDemotedOrg(t)
	bob := w.accts["bob"].id
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	waitingFor(t, o.Waiting(), Waiting{Account: bob, Seq: 2}, Waiting{Account: bob, Seq: 6}, Waiting{Account: bob, Seq: 7})
	if o.Head().Seq != 1 {
		t.Fatal("usable head", o.Head())
	}
	// The stuck state: bob's anchor with his new identity is refused, he is a member (SR-4).
	wantRule(t, o.Append(w.draft(TypeAnchor, AnchorBody{}, "bob")), ErrUnauthorised, "SR-4")
	// A plain anchor of the owner does not clear bob's objects.
	plain := w.draft(TypeAnchor, AnchorBody{}, "alice")
	ok0(t, o.Append(plain))
	wantRule(t, o.Pending(), ErrAnchorPending, "AN-1")
	// The owner releases bob: his objects are usable, his role stays member.
	w.entries = append(w.entries, plain)
	w.add(TypeAnchor, release(bob), "alice")
	o = w.org()
	waitingFor(t, o.Waiting())
	if r, _ := o.RoleAt(bob, o.Head()); r != OrgMember {
		t.Fatal("bob's role", r)
	}
	if r, _ := o.RoleAt(w.accts["eve"].id, o.Head()); r != OrgMember {
		t.Fatal("eve's role", r)
	}
}

// TestRule_AN4_ReleaseRules: the release list is sorted and unique, names accounts admitted to the log that cannot
// anchor, and only an owner or admin signs it; a demoted account cannot release itself.
func TestRule_AN4_ReleaseRules(t *testing.T) {
	w := selfDemotedOrg(t)
	o, _ := ReplayOrg(w.log.ID, w.dir, w.entries)
	ids := map[string]ID{}
	for n, a := range w.accts {
		ids[n] = a.id
	}
	pair := release(ids["bob"], ids["carol"])
	cases := []struct {
		name, by, rule string
		body           AnchorBody
		want           error
	}{
		{"unsorted", "alice", "AN-4", AnchorBody{Release: []ID{pair.Release[1], pair.Release[0]}}, ErrMalformed},
		{"duplicate", "alice", "AN-4", AnchorBody{Release: []ID{ids["bob"], ids["bob"]}}, ErrMalformed},
		{"never admitted", "alice", "AN-4", release(ID{0x77}), ErrMalformed},
		{"owner named", "alice", "AN-4", release(ids["alice"]), ErrUnauthorised},
		{"demoted account releases itself", "bob", "SR-4", release(ids["bob"]), ErrUnauthorised},
		{"manager releases", "carol", "SR-4", release(ids["bob"]), ErrUnauthorised},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantRule(t, o.Append(w.draft(TypeAnchor, c.body, c.by)), c.want, c.rule)
		})
	}
	// Two accounts at once, one of them without an obligation: valid.
	ok0(t, o.Append(w.draft(TypeAnchor, pair, "alice")))
	ok0(t, o.Pending())
}

// TestRule_AN4_SelfRemovedOrg: an admin that removed itself and rotated is released as a former member.
func TestRule_AN4_SelfRemovedOrg(t *testing.T) {
	w := sharedOrg(t)
	bob := w.accts["bob"].id
	w.entries = append(w.entries, w.quorum(TypeRemoveMember, RemoveMemberBody{Member: bob}, 7, "bob"))
	w.rotateAccount("bob")
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	waitingFor(t, o.Waiting(), Waiting{Account: bob, Seq: 2}, Waiting{Account: bob, Seq: 5})
	// alice rotated as well: her release with the new identity also anchors her own objects.
	w.rotateAccount("alice")
	w.add(TypeAnchor, release(bob), "alice")
	if r, _ := w.org().RoleAt(bob, w.org().Head()); r != OrgNone {
		t.Fatal("bob is back", r)
	}
}

// TestRule_AN4_SupersededReleaser: a release or a removal signed with a superseded identity — the server with a
// removed authority of an admin — does not make the released objects usable: they wait for that admin's anchor.
func TestRule_AN4_SupersededReleaser(t *testing.T) {
	for _, body := range []any{nil, RemoveMemberBody{}} {
		w := selfDemotedOrg(t)
		bob := w.accts["bob"].id
		pre := w.rotateAccount("dave")
		typ, b := TypeAnchor, any(release(bob))
		if body != nil {
			typ, b = TypeRemoveMember, RemoveMemberBody{Member: bob}
		}
		w.entries = append(w.entries, w.draftAt(typ, b, "dave", 0, pre))
		o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
		wantRule(t, err, ErrAnchorPending, "AN-1")
		if o.Head().Seq != 1 {
			t.Fatal("bob's objects are usable before dave anchors", typ, o.Head())
		}
		// dave may anchor himself, so nothing is left for a release.
		waitingFor(t, o.Waiting())
		w.add(TypeAnchor, AnchorBody{}, "dave")
		ok0(t, w.org().Pending())
	}
}

// TestRule_AN4_Vault: the same rule in a vault log (an admin that demoted itself; a release or a revoke signed by a
// superseded admin identity passes the obligation to that admin).
func TestRule_AN4_Vault(t *testing.T) {
	w := sharedVault(t)
	alice, bob, carol := w.accts["alice"].id, w.accts["bob"].id, w.accts["carol"].id
	w.add(TypeSetRole, VaultSetRoleBody{Principal: bob, Role: RoleAdmin}, "alice")
	w.add(TypeSetRole, VaultSetRoleBody{Principal: bob, Role: RoleWrite}, "bob")
	w.add(TypeSetRole, VaultSetRoleBody{Principal: carol, Role: RoleAdmin}, "alice")
	w.rotateAccount("bob")
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	waitingFor(t, v.Waiting(), Waiting{Account: bob, Seq: 4})
	wantRule(t, v.Append(w.draft(TypeAnchor, AnchorBody{}, "bob")), ErrUnauthorised, "SR-4")
	wantRule(t, v.Append(w.draft(TypeAnchor, release(alice), "carol")), ErrUnauthorised, "AN-4")
	wantRule(t, v.Append(w.draft(TypeAnchor, release(ID{0x77}), "carol")), ErrMalformed, "AN-4")
	// A release or a revoke signed with carol's superseded identity hands bob's object to her.
	base := len(w.entries)
	pre := w.rotateAccount("carol")
	for _, en := range []*Entry{w.draftAt(TypeAnchor, release(bob), "carol", 0, pre),
		w.draftAt(TypeRevoke, RevokeBody{Principal: bob}, "carol", 0, pre)} {
		w.entries = append(w.entries[:base], en)
		v, err = ReplayVault(w.log.ID, w.dir, w.entries)
		wantRule(t, err, ErrAnchorPending, "AN-1")
		waitingFor(t, v.Waiting())
		if v.Head().Seq != 3 {
			t.Fatal("usable head", en.Type, v.Head())
		}
		w.add(TypeAnchor, AnchorBody{}, "carol")
		ok0(t, w.vault().Pending())
	}
	// The current admin releases bob.
	w.entries = w.entries[:base]
	w.add(TypeAnchor, release(bob), "alice")
	ok0(t, w.vault().Pending())
}

// TestRule_AN4_Manager: a group manager (a member) signs set-group and rotates; it cannot anchor (SR-4) and is
// released by an admin.
func TestRule_AN4_Manager(t *testing.T) {
	w := sharedOrg(t)
	carol := w.accts["carol"].id
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{carol}, Managers: []ID{carol}}, "carol")
	w.rotateAccount("carol")
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	waitingFor(t, o.Waiting(), Waiting{Account: carol, Seq: 5})
	wantRule(t, o.Append(w.draft(TypeAnchor, AnchorBody{}, "carol")), ErrUnauthorised, "SR-4")
	w.add(TypeAnchor, release(carol), "bob")
	ok0(t, w.org().Pending())
}

// TestRule_AN4_ReleaseKeepsOthers: releasing one account leaves the obligations of another one that cannot anchor.
func TestRule_AN4_ReleaseKeepsOthers(t *testing.T) {
	w := selfDemotedOrg(t)
	bob, carol := w.accts["bob"].id, w.accts["carol"].id
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{carol}, Managers: []ID{carol}}, "carol")
	w.rotateAccount("carol")
	w.add(TypeAnchor, release(bob), "alice")
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	waitingFor(t, o.Waiting(), Waiting{Account: carol, Seq: 8})
	w.add(TypeAnchor, release(carol), "alice")
	ok0(t, w.org().Pending())
}

// TestRule_AN4_WaitingOrder: obligations that pass to a superseded releaser keep their positions, and Waiting lists
// them by position once that releaser cannot anchor either (here: its removed authority also demoted it).
func TestRule_AN4_WaitingOrder(t *testing.T) {
	w := selfDemotedOrg(t)
	bob, carol, dave := w.accts["bob"].id, w.accts["carol"].id, w.accts["dave"].id
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{carol}, Managers: []ID{carol}}, "carol")
	w.rotateAccount("carol")
	pre := w.rotateAccount("dave")
	w.entries = append(w.entries, w.draftAt(TypeAnchor, release(bob), "dave", 0, pre))
	demote := w.quorum(TypeSetRole, OrgSetRoleBody{Member: dave, Role: OrgMember}, 9, "dave")
	demote.Signers[0].Ref = pre
	demote.Sigs = nil
	w.entries = append(w.entries, SignQuorum(demote, w.accts["dave"].idents[0], demote.Signers[0]))
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	waitingFor(t, o.Waiting(), Waiting{Account: dave, Seq: 2}, Waiting{Account: dave, Seq: 6},
		Waiting{Account: dave, Seq: 7}, Waiting{Account: carol, Seq: 8}, Waiting{Account: dave, Seq: 9},
		Waiting{Account: dave, Seq: 10})
}
