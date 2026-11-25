package logs

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// quorum builds the next quorum entry with proposal pid signed by the named accounts (QU-1).
func (w *world) quorum(typ string, body any, pid byte, names ...string) *Entry {
	w.t.Helper()
	var prev *Hash
	if n := len(w.entries); n > 0 {
		h := w.entries[n-1].Hash()
		prev = &h
	}
	var signers []Signer
	for _, n := range names {
		a := w.accts[n]
		signers = append(signers, Signer{Account: a.id, Ref: a.head()})
	}
	slices.SortFunc(signers, func(x, y Signer) int { return compareID(x.Account, y.Account) })
	e, err := NewEntry(Draft{Log: w.log, Seq: uint64(len(w.entries)), Prev: prev, Type: typ, Body: body,
		Signers: signers, Proposal: &ProposalRef{ID: ID{pid}, Expiry: 99}})
	ok0(w.t, err)
	for _, s := range signers {
		for _, a := range w.accts {
			if a.id == s.Account {
				e = SignQuorum(e, a.identity(), s)
			}
		}
	}
	return e
}

func (w *world) org() *OrgLog {
	w.t.Helper()
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	ok0(w.t, err)
	return o
}

// sharedOrg: alice owns, bob admin (quorum), carol and dave members, group g1 = {carol, dave} managed by carol.
func sharedOrg(t *testing.T) *world {
	w := newWorld(t, KindOrg, "alice", "bob", "carol", "dave", "eve")
	w.add(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: w.accts["alice"].ref(), Threshold: 1}, "alice")
	w.entries = append(w.entries, w.quorum(TypeAddMember, AddMemberBody{Member: w.accts["bob"].ref(), Role: OrgAdmin}, 1,
		"alice"))
	w.add(TypeAddMember, AddMemberBody{Member: w.accts["carol"].ref(), Role: OrgMember}, "bob")
	w.add(TypeAddMember, AddMemberBody{Member: w.accts["dave"].ref(), Role: OrgMember}, "alice")
	c, d := w.accts["carol"].id, w.accts["dave"].id
	members := []ID{c, d}
	slices.SortFunc(members, compareID)
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: members, Managers: []ID{c}}, "alice")
	return w
}

func TestOrgHonest(t *testing.T) {
	w := sharedOrg(t)
	alice, bob, carol, dave := w.accts["alice"], w.accts["bob"], w.accts["carol"], w.accts["dave"]
	// A manager may change members if managers stay the same.
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{carol.id}, Managers: []ID{carol.id}}, "carol")
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x62}, Members: []ID{carol.id}, Managers: []ID{}}, "bob")
	w.add(TypeDeleteGroup, DeleteGroupBody{Group: ID{0x62}}, "bob")
	w.add(TypeAnchor, AnchorBody{}, "bob")
	w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: carol.id, Role: OrgOwner}, 2, "alice", "bob"))
	w.entries = append(w.entries, w.quorum(TypeRemoveMember, RemoveMemberBody{Member: carol.id}, 3, "alice"))
	w.add(TypeRemoveMember, RemoveMemberBody{Member: dave.id}, "bob")
	o := w.org()
	if o.Owner() != alice.ref() || o.Ref().Org != w.log.ID || o.Ref().Genesis != w.entries[0].Hash() {
		t.Fatal("owner/ref")
	}
	if (&OrgLog{}).Ref().Genesis != (Hash{}) {
		t.Fatal("empty ref")
	}
	if g, ok := o.Group(ID{0x61}); !ok || len(g.Members) != 0 || len(g.Managers) != 0 {
		t.Fatal("group pruned", g)
	}
	if _, ok := o.Group(ID{0x62}); ok {
		t.Fatal("deleted group")
	}
	if _, ok := o.Group(ID{0x63}); ok {
		t.Fatal("unknown group")
	}
	if r, err := o.RoleAt(carol.id, w.entries[9].Ref()); err != nil || r != OrgOwner {
		t.Fatal("carol owner at 9", r, err)
	}
	if r, _ := o.RoleAt(carol.id, o.Head()); r != OrgNone {
		t.Fatal("carol removed")
	}
	_, err := o.RoleAt(carol.id, LogRef{Seq: 99})
	wantRule(t, err, ErrRollback, "FR-2")
	if m, ok := o.Member(bob.id); !ok || m.AddedBy[0] != alice.id {
		t.Fatal("added by")
	}
	if o.Pending() != nil {
		t.Fatal("pending")
	}
	// Sync, fork and rollback.
	o2 := NewOrgLog(w.log.ID, w.dir)
	ok0(t, o2.Sync(w.entries[:4]))
	ok0(t, o2.Sync(w.entries))
	wantRule(t, o2.Sync(w.entries[:3]), ErrRollback, "FR-2")
	saved := w.entries
	w.entries = saved[:4:4]
	alt := w.draft(TypeAnchor, AnchorBody{}, "alice")
	w.entries = saved
	wantRule(t, o2.Sync(append(saved[:4:4], alt)), ErrFork, "FR-6")
	wantRule(t, NewOrgLog(w.log.ID, w.dir).Sync(append(saved[:1:1], saved[2])), ErrChain, "LV-2")
	_, err = ReplayOrg(w.log.ID, w.dir, append(saved[:1:1], saved[2]))
	wantRule(t, err, ErrChain, "LV-2")
}

// TestRule_M2_OrgAnchoring / BW08 at the log level: OL-4.
func TestOrgAnchored(t *testing.T) {
	w := sharedOrg(t)
	o := w.org()
	alice, bob, carol := w.accts["alice"].id, w.accts["bob"].id, w.accts["carol"].id
	pins := map[ID]bool{alice: true}
	pinned := func(id ID) bool { return pins[id] }
	ok0(t, o.Anchored(w.accts["dave"].id, pinned))
	wantRule(t, o.Anchored(carol, pinned), ErrUnauthorised, "OL-4") // added by bob, not pinned
	wantRule(t, o.Anchored(ID{1}, pinned), ErrUnauthorised, "OL-4")
	wantRule(t, o.Anchored(alice, func(ID) bool { return false }), ErrUnauthorised, "OL-4")
	wantRule(t, o.GroupAnchored(ID{0x61}, pinned), ErrUnauthorised, "OL-4") // carol not anchored
	pins[bob] = true
	ok0(t, o.GroupAnchored(ID{0x61}, pinned))
	wantRule(t, o.GroupAnchored(ID{0x62}, pinned), ErrUnauthorised, "OL-4")
	wantRule(t, o.GroupAnchored(ID{0x61}, func(id ID) bool { return id != alice }), ErrUnauthorised, "OL-4")
}

type orgCase struct {
	name string
	bad  func(w *world) *Entry
	err  error
	rule string
}

func TestOrgRules(t *testing.T) {
	cases := []orgCase{
		{"LV-3_org_ref", func(w *world) *Entry {
			w.orgRef = &LogRef{}
			return w.draft(TypeAnchor, AnchorBody{}, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-4_no_sigs", func(w *world) *Entry {
			return w.draft(TypeAnchor, AnchorBody{}, "alice").WithSigs(nil)
		}, ErrUnauthorised, "LV-4"},
		{"LV-3_signers_unsorted", func(w *world) *Entry {
			e := w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 7, "alice", "bob")
			e.Signers = []Signer{e.Signers[1], e.Signers[0]}
			return e
		}, ErrMalformed, "LV-3"},
		{"SR-2_unknown_signer", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			e.Signers[0].Account = ID{0x44}
			return e.WithSigs(nil).Sign(w.accts["alice"].identity())
		}, ErrUnauthorised, "SR-2"},
		{"LV-3_unknown_type", func(w *world) *Entry {
			return w.draft(TypeGrant, AnchorBody{}, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_threshold_body", func(w *world) *Entry {
			return w.quorum(TypeSetThreshold, badBody, 8, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_policy_body", func(w *world) *Entry {
			return w.quorum(TypeSetPolicy, badBody, 8, "alice")
		}, ErrMalformed, "LV-3"},
		{"OC-2_ca_phase4", func(w *world) *Entry {
			return w.draft(TypeSetCA, AnchorBody{}, "alice")
		}, ErrNotSupported, "OC-2"},
		{"LV-3_anchor_body", func(w *world) *Entry {
			return w.draft(TypeAnchor, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_proposal_on_plain_type", func(w *world) *Entry {
			return w.quorum(TypeAnchor, AnchorBody{}, 9, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-6_two_signers_plain", func(w *world) *Entry {
			e := w.quorum(TypeAnchor, AnchorBody{}, 9, "alice", "bob")
			e.Proposal = nil
			return e
		}, ErrUnauthorised, "LV-6"},
		{"SR-4_member_signs", func(w *world) *Entry {
			return w.draft(TypeAnchor, AnchorBody{}, "carol")
		}, ErrUnauthorised, "SR-4"},
		{"LV-5_plain_signature", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			return e.WithSigs(w.draft(TypeDeleteGroup, AnchorBody{}, "alice").Sigs)
		}, ErrSignature, "LV-5"},
		{"QU-1_missing_proposal", func(w *world) *Entry {
			return w.draft(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, "alice")
		}, ErrMalformed, "QU-1"},
		{"QU-3_replayed_proposal", func(w *world) *Entry {
			return w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 1, "alice")
		}, ErrMalformed, "QU-3"},
		{"M1_QU-2_non_admin", func(w *world) *Entry {
			return w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 7, "alice", "carol")
		}, ErrUnauthorised, "QU-2"},
		{"M1_QU-1_other_base", func(w *world) *Entry {
			e := w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 7, "alice")
			e.Prev = hashp(w.entries[1].Hash())
			return e
		}, ErrChain, "LV-2"},
		{"M1_QU-1_signature", func(w *world) *Entry {
			e := w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 7, "alice")
			return e.WithSigs(w.draft(TypeSetRole, AnchorBody{}, "alice").Sigs)
		}, ErrSignature, "LV-5"},
		{"LV-3_add_member_body", func(w *world) *Entry {
			return w.draft(TypeAddMember, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_add_member_role", func(w *world) *Entry {
			return w.draft(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgOwner}, "alice")
		}, ErrMalformed, "LV-3"},
		{"PN-5_ca_cert", func(w *world) *Entry {
			return w.draft(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgMember, CACert: []byte{1}}, "alice")
		}, ErrNotSupported, "PN-5"},
		{"OL-3_add_existing", func(w *world) *Entry {
			return w.draft(TypeAddMember, AddMemberBody{Member: w.accts["carol"].ref(), Role: OrgMember}, "alice")
		}, ErrMalformed, "OL-3"},
		{"OL-6_add_admin_without_quorum", func(w *world) *Entry {
			return w.draft(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgAdmin}, "alice")
		}, ErrMalformed, "QU-1"},
		{"LV-3_remove_body", func(w *world) *Entry {
			return w.draft(TypeRemoveMember, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"OL-3_remove_non_member", func(w *world) *Entry {
			return w.draft(TypeRemoveMember, RemoveMemberBody{Member: w.accts["eve"].id}, "alice")
		}, ErrMalformed, "OL-3"},
		{"OL-2_remove_last_owner", func(w *world) *Entry {
			return w.quorum(TypeRemoveMember, RemoveMemberBody{Member: w.accts["alice"].id}, 8, "bob")
		}, ErrMalformed, "OL-2"},
		{"LV-3_set_role_body", func(w *world) *Entry {
			return w.draft(TypeSetRole, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_set_role_role", func(w *world) *Entry {
			return w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: "king"}, 8, "alice")
		}, ErrMalformed, "LV-3"},
		{"OL-3_set_role_non_member", func(w *world) *Entry {
			return w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["eve"].id, Role: OrgAdmin}, 8, "alice")
		}, ErrMalformed, "OL-3"},
		{"OL-2_demote_last_owner", func(w *world) *Entry {
			return w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["alice"].id, Role: OrgAdmin}, 8, "alice")
		}, ErrMalformed, "OL-2"},
		{"LV-3_set_group_body", func(w *world) *Entry {
			return w.draft(TypeSetGroup, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_set_group_null_members", func(w *world) *Entry {
			return w.draft(TypeSetGroup, SetGroupBody{Group: ID{1}, Managers: []ID{}}, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_set_group_null_managers", func(w *world) *Entry {
			return w.draft(TypeSetGroup, SetGroupBody{Group: ID{1}, Members: []ID{}}, "alice")
		}, ErrMalformed, "LV-3"},
		{"OL-3_unsorted_members", func(w *world) *Entry {
			c, d := w.accts["carol"].id, w.accts["dave"].id
			m := []ID{c, d}
			slices.SortFunc(m, func(x, y ID) int { return -compareID(x, y) })
			return w.draft(TypeSetGroup, SetGroupBody{Group: ID{1}, Members: m, Managers: []ID{}}, "alice")
		}, ErrMalformed, "OL-3"},
		{"OL-3_non_member", func(w *world) *Entry {
			return w.draft(TypeSetGroup, SetGroupBody{Group: ID{1}, Members: []ID{w.accts["eve"].id}, Managers: []ID{}}, "alice")
		}, ErrMalformed, "OL-3"},
		{"OL-3_manager_non_member", func(w *world) *Entry {
			return w.draft(TypeSetGroup, SetGroupBody{Group: ID{1}, Members: []ID{}, Managers: []ID{w.accts["eve"].id}}, "alice")
		}, ErrMalformed, "OL-3"},
		{"SR-4_manager_changes_managers", func(w *world) *Entry {
			c := w.accts["carol"].id
			return w.draft(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{c}, Managers: []ID{}}, "carol")
		}, ErrUnauthorised, "SR-4"},
		{"SR-4_non_manager_member", func(w *world) *Entry {
			d := w.accts["dave"].id
			return w.draft(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{d}, Managers: []ID{w.accts["carol"].id}}, "dave")
		}, ErrUnauthorised, "SR-4"},
		{"LV-3_delete_group_body", func(w *world) *Entry {
			return w.draft(TypeDeleteGroup, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"OL-3_delete_unknown_group", func(w *world) *Entry {
			return w.draft(TypeDeleteGroup, DeleteGroupBody{Group: ID{9}}, "alice")
		}, ErrMalformed, "OL-3"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := sharedOrg(t)
			bad := c.bad(w)
			o := w.org()
			n := o.Len()
			wantRule(t, o.Append(bad), c.err, c.rule)
			if o.Len() != n {
				t.Fatal("state changed")
			}
		})
	}
}

func TestOrgGenesisRules(t *testing.T) {
	cases := []orgCase{
		{"LV-3_type", func(w *world) *Entry { return w.draft(TypeAnchor, AnchorBody{}, "alice") }, ErrMalformed, "LV-3"},
		{"LV-3_proposal", func(w *world) *Entry {
			return w.quorum(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: w.accts["alice"].ref(), Threshold: 1}, 1, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_body", func(w *world) *Entry { return w.draft(TypeGenesis, badBody, "alice") }, ErrMalformed, "LV-3"},
		{"OL-1_org_id", func(w *world) *Entry {
			return w.draft(TypeGenesis, OrgGenesisBody{Org: ID{1}, Owner: w.accts["alice"].ref(), Threshold: 1}, "alice")
		}, ErrMalformed, "OL-1"},
		{"OL-2_threshold", func(w *world) *Entry {
			return w.draft(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: w.accts["alice"].ref(), Threshold: 2}, "alice")
		}, ErrMalformed, "OL-2"},
		{"LV-6_two_signers", func(w *world) *Entry {
			e := w.quorum(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: w.accts["alice"].ref(), Threshold: 1}, 1, "alice", "bob")
			e.Proposal = nil
			return e
		}, ErrUnauthorised, "LV-6"},
		{"OL-1_signer_not_owner", func(w *world) *Entry {
			return w.draft(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: w.accts["alice"].ref(), Threshold: 1}, "bob")
		}, ErrUnauthorised, "OL-1"},
		{"BW09_owner_genesis_kid", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			r.Genesis = crypto.Kid{1}
			return w.draft(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: r, Threshold: 1}, "alice")
		}, crypto.ErrKeyChanged, "OL-1"},
		{"LV-5_signature", func(w *world) *Entry {
			e := w.draft(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: w.accts["alice"].ref(), Threshold: 1}, "alice")
			return e.WithSigs(w.draft(TypeAnchor, AnchorBody{}, "alice").Sigs)
		}, ErrSignature, "LV-5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, KindOrg, "alice", "bob")
			o := NewOrgLog(w.log.ID, w.dir)
			wantRule(t, o.Append(c.bad(w)), c.err, c.rule)
		})
	}
}

// orgVault: an org-owned vault of sharedOrg, created by bob (admin).
func orgVault(t *testing.T) (*world, *world) {
	ow := sharedOrg(t)
	o := ow.org()
	ok0(t, ow.dir.AddOrg(o))
	vw := &world{t: t, dir: ow.dir, accts: ow.accts, log: LogID{Kind: KindVault, ID: idOf(6, 1)}}
	ref := o.Head()
	vw.orgRef = &ref
	or := o.Ref()
	vw.add(TypeGenesis, VaultGenesisBody{Vault: vw.log.ID, Owner: Owner{Org: &or}, Kind: VaultShared}, "bob")
	return ow, vw
}

func TestOrgVault(t *testing.T) {
	ow, vw := orgVault(t)
	vw.add(TypeGrant, vw.grantBody("carol", RoleRead, 0), "bob")
	v := vw.vault()
	if v.Owner().Org == nil {
		t.Fatal("org owner")
	}
	// VL-3: eve is not a member of the org at org_ref.
	wantRule(t, v.Append(vw.draft(TypeGrant, vw.grantBody("eve", RoleRead, 0), "bob")), ErrUnauthorised, "VL-3")
	// VL-7: org_ref missing, decreasing, unknown org, beyond the org log.
	saved := vw.orgRef
	vw.orgRef = nil
	wantRule(t, v.Append(vw.draft(TypeAnchor, AnchorBody{}, "bob")), ErrMalformed, "VL-7")
	vw.orgRef = &LogRef{Seq: 1, Hash: ow.entries[1].Hash()}
	wantRule(t, v.Append(vw.draft(TypeAnchor, AnchorBody{}, "bob")), ErrMalformed, "VL-7")
	vw.orgRef = &LogRef{Seq: 99}
	wantRule(t, v.Append(vw.draft(TypeAnchor, AnchorBody{}, "bob")), ErrRollback, "FR-2")
	vw.orgRef = saved
	ok0(t, v.Append(vw.draft(TypeAnchor, AnchorBody{}, "bob")))
	// Genesis rules for org owners.
	cases := []struct {
		name string
		mut  func(b *VaultGenesisBody, w *world)
		who  string
		err  error
		rule string
	}{
		{"VL-1_personal_org_vault", func(b *VaultGenesisBody, _ *world) { b.Kind = VaultPersonal }, "bob", ErrMalformed, "VL-1"},
		{"VL-7_no_org_ref", func(_ *VaultGenesisBody, w *world) { w.orgRef = nil }, "bob", ErrMalformed, "VL-7"},
		{"VL-7_unknown_org", func(b *VaultGenesisBody, _ *world) { b.Owner.Org = &OrgRef{Org: ID{1}} }, "bob", ErrUnauthorised, "VL-7"},
		{"BW09_org_genesis_replaced", func(b *VaultGenesisBody, _ *world) { b.Owner.Org.Genesis = Hash{1} }, "bob", crypto.ErrKeyChanged, "VL-7"},
		{"VL-1_member_creates", func(_ *VaultGenesisBody, _ *world) {}, "carol", ErrUnauthorised, "VL-1"},
	}
	o, _ := ow.dir.Org(ow.org().Ref())
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := &world{t: t, dir: ow.dir, accts: ow.accts, log: LogID{Kind: KindVault, ID: idOf(6, 2)}}
			ref := o.Head()
			w.orgRef = &ref
			or := o.Ref()
			b := VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Org: &or}, Kind: VaultShared}
			c.mut(&b, w)
			e := w.draft(TypeGenesis, b, c.who)
			wantRule(t, NewVaultLog(w.log.ID, w.dir).Append(e), c.err, c.rule)
		})
	}
	// VL-7 with an org log that waits for an anchor (AN-1): the entry waits too; its signer is not unauthorised.
	w := &world{t: t, dir: ow.dir, accts: ow.accts, log: LogID{Kind: KindVault, ID: idOf(6, 3)}}
	ref := o.Head()
	w.orgRef = &ref
	or := o.Ref()
	e := w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Org: &or}, Kind: VaultShared}, "bob")
	for _, c := range []struct {
		cause, want error
	}{
		{fail("AN-1", 3, ErrAnchorPending), ErrAnchorPending},
		{crypto.ErrPublicKey, ErrUnauthorised}, // any other failure: the signer is unauthorised
	} {
		err := NewVaultLog(w.log.ID, failingOrgs{ow.dir, c.cause}).Append(e)
		wantRule(t, err, c.cause, "VL-7")
		var re *RuleError
		if !errors.As(err, &re) || re.Err != c.want {
			t.Fatalf("%v: got %v, want %v", c.cause, err, c.want)
		}
	}
}

// failingOrgs fails every org log with err.
type failingOrgs struct {
	Resolver
	err error
}

func (f failingOrgs) Org(OrgRef) (*OrgLog, error) { return nil, f.err }

func TestDirectory(t *testing.T) {
	a := newAcct(t, 600)
	b := newAcct(t, 640)
	d := NewDirectory()
	if d.Pinned(a.id) {
		t.Fatal("pinned")
	}
	ok0(t, d.PinAccount(a.ref()))
	ok0(t, d.PinAccount(a.ref()))
	if !d.Pinned(a.id) {
		t.Fatal("not pinned")
	}
	// LP07/DL02: a substituted genesis for a pinned account.
	other := a.ref()
	other.Genesis = crypto.Kid{1}
	if err := d.PinAccount(other); err != crypto.ErrKeyChanged {
		t.Fatal(err)
	}
	fake := newAcct(t, 680)
	fake.id = a.id
	fake.entries = nil
	fake.push(fake.genesisEntry(fake.deviceRecord("d0")))
	if err := d.AddAccount(fake.replay()); err != crypto.ErrKeyChanged {
		t.Fatal(err)
	}
	ok0(t, d.AddAccount(a.replay()))
	ok0(t, d.AddAccount(b.replay()))
	if err := d.PinAccount(AccountRef{Account: b.id, Genesis: crypto.Kid{2}}); err != crypto.ErrKeyChanged {
		t.Fatal(err)
	}
	if l, err := d.Account(a.id); err != nil || l.Account() != a.id {
		t.Fatal("account")
	}
	_, err := d.Account(ID{1})
	wantRule(t, err, ErrUnauthorised, "SR-2")
	// Orgs (BW09).
	w := sharedOrg(t)
	o := w.org()
	ok0(t, d.PinOrg(o.Ref()))
	ok0(t, d.PinOrg(o.Ref()))
	if err := d.PinOrg(OrgRef{Org: o.Ref().Org, Genesis: Hash{1}}); err != crypto.ErrKeyChanged {
		t.Fatal(err)
	}
	ok0(t, d.AddOrg(o))
	if _, err := d.Org(o.Ref()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Org(OrgRef{Org: o.Ref().Org, Genesis: Hash{1}}); err != crypto.ErrKeyChanged {
		t.Fatal(err)
	}
	_, err = d.Org(OrgRef{Org: ID{1}})
	wantRule(t, err, ErrUnauthorised, "VL-7")
	fakeOrg := NewOrgLog(o.Ref().Org, w.dir)
	if err := d.AddOrg(fakeOrg); err != crypto.ErrKeyChanged {
		t.Fatal(err)
	}
}

func TestConditionGaps(t *testing.T) {
	// Rotation reasons recovery and fork.
	a := newAcct(t, 700)
	for _, r := range []string{ReasonRecovery, ReasonFork} {
		b, nid := a.rotateBody(r)
		a.push(a.next(TypeRotate, b).Sign(a.keys["d0"], nid))
		a.idents = append(a.idents, nid)
		a.epoch++
		a.personal++
	}
	l := a.replay()
	// Pinning an account whose stored log matches.
	d := NewDirectory()
	ok0(t, d.AddAccount(l))
	ok0(t, d.PinAccount(a.ref()))
	// QuorumMessage of an entry without proposal.
	if len(QuorumMessage(a.entries[1], Signer{})) == 0 {
		t.Fatal("quorum message")
	}
	// Re-adding a removed org member; the owner creates an org vault; admins may write; secrets vaults; re-grants.
	ow := sharedOrg(t)
	ow.add(TypeRemoveMember, RemoveMemberBody{Member: ow.accts["dave"].id}, "alice")
	ow.add(TypeAddMember, AddMemberBody{Member: ow.accts["dave"].ref(), Role: OrgMember}, "alice")
	o := ow.org()
	ok0(t, ow.dir.AddOrg(o))
	vw := &world{t: t, dir: ow.dir, accts: ow.accts, log: LogID{Kind: KindVault, ID: idOf(6, 3)}}
	ref := o.Head()
	vw.orgRef = &ref
	or := o.Ref()
	vw.add(TypeGenesis, VaultGenesisBody{Vault: vw.log.ID, Owner: Owner{Org: &or}, Kind: VaultSecrets}, "alice")
	vw.add(TypeGrant, vw.grantBody("dave", RoleRead, 0), "alice")
	vw.add(TypeRevoke, RevokeBody{Principal: ow.accts["dave"].id}, "alice")
	vw.add(TypeGrant, vw.grantBody("dave", RoleWrite, 0), "alice")
	v := vw.vault()
	ok0(t, v.CanWrite(ow.accts["alice"].id, v.Head()))
	ok0(t, v.CanWrite(ow.accts["dave"].id, v.Head()))
}

// TestOrgMembersAndGroups: Members and Groups list the state at Head, sorted.
func TestOrgMembersAndGroups(t *testing.T) {
	w := sharedOrg(t)
	if got := NewOrgLog(w.log.ID, w.dir).Members(); len(got) != 0 {
		t.Fatal("members of an empty copy")
	}
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x60}, Members: []ID{}, Managers: []ID{}}, "alice")
	w.add(TypeDeleteGroup, DeleteGroupBody{Group: ID{0x60}}, "alice")
	w.add(TypeRemoveMember, RemoveMemberBody{Member: w.accts["dave"].id}, "alice")
	o := w.org()
	ms := o.Members()
	if len(ms) != 3 {
		t.Fatalf("members %d", len(ms))
	}
	for i := 1; i < len(ms); i++ {
		if compareID(ms[i-1].Ref.Account, ms[i].Ref.Account) >= 0 {
			t.Fatal("members not sorted")
		}
	}
	gs := o.Groups()
	if len(gs) != 1 || gs[0].ID != (ID{0x61}) || len(gs[0].Members) != 1 {
		t.Fatalf("groups %+v", gs)
	}
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x59}, Members: []ID{}, Managers: []ID{}}, "alice")
	if gs := w.org().Groups(); len(gs) != 2 || gs[0].ID != (ID{0x59}) {
		t.Fatalf("groups sorted %+v", gs)
	}
}
