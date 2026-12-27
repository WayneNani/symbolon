package logs

import (
	"slices"
	"testing"
)

// rotateAccount rotates an account of the world (after removing a fresh device) and refreshes the directory.
func (w *world) rotateAccount(name string) LogRef {
	a := w.accts[name]
	pre := a.head()
	a.addAuthority("tmp", AuthorityDevice, "d0")
	a.remove("tmp", "d0")
	a.rotate("d0")
	w.refresh()
	return pre
}

func TestRule_AN_StaleIdentity(t *testing.T) {
	w := sharedVault(t)
	alice := w.accts["alice"]
	pre := w.rotateAccount("alice")
	// The removed authority (holding alice's old identity) adds an entry with an old ref.
	stale := w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, pre)
	w.entries = append(w.entries, stale)
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	// Every object alice signed before her rotation waits for her anchor, so nothing after genesis is usable yet.
	if v.Head() != (LogRef{}) {
		t.Fatal("usable head", v.Head())
	}
	wantRule(t, v.CanWrite(alice.id, stale.Ref()), ErrAnchorPending, "AN-1")
	_, err = v.OpenTK(alice.identity(), alice.id, stale.Hash(), nil)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	// The rotating client sees the stale object relative to its pre-rotation position (AN-2).
	cur, old := alice.idents[1].Kid(), alice.idents[0].Kid()
	wantRule(t, StaleSince(w.entries, stale.Seq-1, cur, old), ErrStaleIdentity, "AN-2")
	ok0(t, StaleSince(w.entries, stale.Seq, cur, old))
	ok0(t, StaleSince(w.entries, 0, cur))
	byBob := w.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, LogRef{}) // anchors nothing of alice
	wantRule(t, StaleSince(append(slices.Clone(w.entries), byBob), stale.Seq-1, cur, old), ErrStaleIdentity, "AN-2")
	// Alice re-anchors with her new identity: the obligation is cleared.
	w.add(TypeAnchor, AnchorBody{}, "alice")
	ok0(t, StaleSince(w.entries, stale.Seq-1, cur, old)) // also for a device that has not validated the stale object
	wantRule(t, StaleSince(append(slices.Clone(w.entries), stale), stale.Seq-1, cur, old), ErrStaleIdentity, "AN-2")
	v, err = ReplayVault(w.log.ID, w.dir, w.entries)
	ok0(t, err)
	if v.Head() != w.entries[len(w.entries)-1].Ref() {
		t.Fatal("head after anchor")
	}
	ok0(t, v.Sync(w.entries))
	// After the anchor, an object with alice's old identity and old ref violates SR-3 (stale reference).
	wantRule(t, v.Append(w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, pre)), ErrStaleIdentity, "SR-3")
}

func TestAnchorClearedByRevocation(t *testing.T) {
	w := sharedVault(t)
	w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts["bob"].id, Role: RoleAdmin}, "alice")
	pre := w.rotateAccount("alice")
	w.entries = append(w.entries, w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, pre))
	_, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	// bob removes alice's admin rights: the obligation is cleared.
	w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts["alice"].id, Role: RoleWrite}, "bob")
	_, err = ReplayVault(w.log.ID, w.dir, w.entries)
	ok0(t, err)
	// Revocation by another admin clears too.
	w2 := sharedVault(t)
	w2.add(TypeSetRole, VaultSetRoleBody{Principal: w2.accts["bob"].id, Role: RoleAdmin}, "alice")
	pre2 := w2.rotateAccount("alice")
	w2.entries = append(w2.entries, w2.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, pre2))
	w2.add(TypeRevoke, RevokeBody{Principal: w2.accts["alice"].id}, "bob")
	_, err = ReplayVault(w2.log.ID, w2.dir, w2.entries)
	ok0(t, err)
	// Demoting oneself keeps the obligation.
	w3 := sharedVault(t)
	w3.add(TypeSetRole, VaultSetRoleBody{Principal: w3.accts["bob"].id, Role: RoleAdmin}, "alice")
	pre3 := w3.rotateAccount("bob")
	w3.entries = append(w3.entries, w3.draftAt(TypeSetRole, VaultSetRoleBody{Principal: w3.accts["bob"].id,
		Role: RoleWrite}, "bob", 0, pre3))
	_, err = ReplayVault(w3.log.ID, w3.dir, w3.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
}

func TestAnchorPendingGenesis(t *testing.T) {
	w := newWorld(t, KindVault, "alice")
	pre := w.rotateAccount("alice")
	r := w.accts["alice"].ref()
	w.entries = append(w.entries, w.draftAt(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r},
		Kind: VaultShared}, "alice", 0, pre))
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	if v.Head() != (LogRef{}) {
		t.Fatal("no usable state expected")
	}
}

func TestOrgAnchorPending(t *testing.T) {
	w := sharedOrg(t)
	pre := w.rotateAccount("bob")
	stale := w.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre)
	w.entries = append(w.entries, stale)
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	_, err = o.RoleAt(w.accts["bob"].id, stale.Ref())
	wantRule(t, err, ErrAnchorPending, "AN-1")
	wantRule(t, o.Sync(w.entries), ErrAnchorPending, "AN-1")
	// alice demotes bob to member (quorum): cleared.
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["bob"].id, Role: OrgMember}, 5,
		"alice"))
	_, err = ReplayOrg(w.log.ID, w.dir, w.entries)
	ok0(t, err)
	// Removal by another member clears as well; a self-removal does not.
	w2 := sharedOrg(t)
	pre2 := w2.rotateAccount("bob")
	w2.entries = append(w2.entries, w2.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre2))
	w2.entries = append(w2.entries, w2.quorum(TypeRemoveMember, RemoveMemberBody{Member: w2.accts["bob"].id}, 5, "alice"))
	_, err = ReplayOrg(w2.log.ID, w2.dir, w2.entries)
	ok0(t, err)
	w3 := sharedOrg(t)
	pre3 := w3.rotateAccount("bob")
	w3.entries = append(w3.entries, w3.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre3))
	w3.entries = append(w3.entries, w3.quorum(TypeRemoveMember, RemoveMemberBody{Member: w3.accts["bob"].id}, 5, "bob"))
	_, err = ReplayOrg(w3.log.ID, w3.dir, w3.entries)
	ok0(t, err) // bob's self-removal is signed with his new identity and is itself an anchor
	// A role change to admin keeps it.
	w4 := sharedOrg(t)
	pre4 := w4.rotateAccount("bob")
	w4.entries = append(w4.entries, w4.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre4))
	w4.entries = append(w4.entries, w4.quorum(TypeSetRole, OrgSetRoleBody{Member: w4.accts["bob"].id, Role: OrgOwner}, 5,
		"alice"))
	_, err = ReplayOrg(w4.log.ID, w4.dir, w4.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
}
