package logs

import (
	"slices"
	"testing"
)

// forge replaces the account log that the world's directory serves for name by a log with the same account id but
// other keys (another genesis kid), as a malicious server would serve to a verifier that has not validated the
// account before, and makes name sign with the forged identity from then on. It returns the real builder.
func (w *world) forge(name string, base int) *acct {
	w.t.Helper()
	real := w.accts[name]
	f := newAcct(w.t, base)
	f.id = real.id
	f.entries = nil
	f.push(f.genesisEntry(f.deviceRecord("d0")))
	w.dir.accounts[real.id] = f.replay()
	w.accts[name] = f
	return real
}

// TestSR5OrgSigner (security review of AP 2.5): an org admin whose account log the verifier resolves with another
// genesis kid than its add-member names cannot sign org entries, neither single entries nor quorum entries.
func TestSR5OrgSigner(t *testing.T) {
	setup := func(t *testing.T) *world {
		w := newWorld(t, KindOrg, "alice", "bob", "carol", "eve")
		w.add(TypeGenesis, OrgGenesisBody{Org: w.log.ID, Owner: w.accts["alice"].ref(), Threshold: 1}, "alice")
		w.entries = append(w.entries, w.quorum(TypeAddMember, AddMemberBody{Member: w.accts["bob"].ref(), Role: OrgAdmin},
			1, "alice"))
		w.add(TypeAddMember, AddMemberBody{Member: w.accts["carol"].ref(), Role: OrgMember}, "alice")
		return w
	}
	t.Run("honest", func(t *testing.T) {
		w := setup(t)
		w.add(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgMember}, "bob")
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 2,
			"bob"))
		w.org()
	})
	t.Run("single", func(t *testing.T) {
		w := setup(t)
		w.forge("bob", 900)
		w.add(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgMember}, "bob")
		_, err := ReplayOrg(w.log.ID, w.dir, w.entries)
		wantRule(t, err, ErrUnauthorised, "SR-5")
	})
	t.Run("quorum", func(t *testing.T) {
		w := setup(t)
		w.forge("bob", 900)
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 2,
			"bob"))
		_, err := ReplayOrg(w.log.ID, w.dir, w.entries)
		wantRule(t, err, ErrUnauthorised, "SR-5")
	})
	t.Run("quorum_second_signer", func(t *testing.T) {
		w := setup(t)
		w.forge("bob", 900)
		if !idLess(w.accts["alice"].id, w.accts["bob"].id) {
			t.Fatal("bob must sort after alice")
		}
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["carol"].id, Role: OrgAdmin}, 2,
			"alice", "bob"))
		_, err := ReplayOrg(w.log.ID, w.dir, w.entries)
		wantRule(t, err, ErrUnauthorised, "SR-5")
	})
	t.Run("manager", func(t *testing.T) {
		w := setup(t)
		c := w.accts["carol"].id
		w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{c}, Managers: []ID{c}}, "bob")
		w.forge("carol", 900)
		w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{}, Managers: []ID{c}}, "carol")
		_, err := ReplayOrg(w.log.ID, w.dir, w.entries)
		wantRule(t, err, ErrUnauthorised, "SR-5")
	})
}

// TestSR5VaultSigner: a vault admin (granted, or the creator) and a writer resolved with another genesis kid than
// their grant cannot sign vault entries or heads.
func TestSR5VaultSigner(t *testing.T) {
	t.Run("granted_admin", func(t *testing.T) {
		w := sharedVault(t)
		w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts["bob"].id, Role: RoleAdmin}, "alice")
		v := w.vault()
		w.forge("bob", 900)
		// A replay from genesis fails at bob's grant (VL-3); a copy that validated the grant before relies on SR-5.
		wantRule(t, v.Append(w.draft(TypeAnchor, AnchorBody{}, "bob")), ErrUnauthorised, "SR-5")
	})
	t.Run("creator", func(t *testing.T) {
		w := sharedVault(t)
		v := w.vault()
		w.forge("alice", 900)
		wantRule(t, v.Append(w.draft(TypeAnchor, AnchorBody{}, "alice")), ErrUnauthorised, "SR-5")
	})
	t.Run("writer", func(t *testing.T) {
		w := sharedVault(t)
		v := w.vault()
		acc := NewAccess(w.dir)
		acc.AddVault(v)
		at := v.Head()
		bob := w.accts["bob"]
		_, err := acc.Writer(w.log.ID, at, Signer{Account: bob.id, Ref: bob.head()})
		ok0(t, err)
		w.forge("bob", 900)
		f := w.accts["bob"]
		_, err = acc.Writer(w.log.ID, at, Signer{Account: f.id, Ref: f.head()})
		wantRule(t, err, ErrUnauthorised, "SR-5")
	})
}

// TestSR5OrgVault: the creator of an org-owned vault and an account granted in it must have the genesis kid of
// their org membership.
func TestSR5OrgVault(t *testing.T) {
	t.Run("creator", func(t *testing.T) {
		ow, _ := orgVault(t)
		o, _ := ow.dir.Org(ow.org().Ref())
		w := &world{t: t, dir: ow.dir, accts: ow.accts, log: LogID{Kind: KindVault, ID: idOf(6, 3)}}
		ref, or := o.Head(), o.Ref()
		w.orgRef = &ref
		w.forge("bob", 900)
		e := w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Org: &or}, Kind: VaultShared}, "bob")
		wantRule(t, NewVaultLog(w.log.ID, w.dir).Append(e), ErrUnauthorised, "SR-5")
	})
	t.Run("grantee", func(t *testing.T) {
		_, vw := orgVault(t)
		v := vw.vault()
		vw.forge("carol", 900)
		// The grant names carol with the forged genesis kid that the served log has, not the one of her add-member.
		wantRule(t, v.Append(vw.draft(TypeGrant, vw.grantBody("carol", RoleRead, 0), "bob")), ErrUnauthorised, "VL-3")
	})
}

// TestVaultAccounts: every account that is or was a principal, sorted; machines are not accounts (05 MA-6).
func TestVaultAccounts(t *testing.T) {
	w := sharedVault(t)
	m := ID{0xee}
	w.add(TypeGrant, GrantBody{Principal: Principal{Machine: &m}, Bundle: KeyOf(key(77).Bundle()), Role: RoleRead,
		Envelope: Hash{1}}, "alice")
	w.add(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id}, "alice")
	v := w.vault()
	want := []ID{w.accts["alice"].id, w.accts["bob"].id, w.accts["carol"].id}
	slices.SortFunc(want, compareID)
	for range 20 { // map order is random: a missing sort shows within a few calls
		if got := v.Accounts(); !slices.Equal(got, want) {
			t.Fatalf("accounts %v, want %v", got, want)
		}
	}
	if NewVaultLog(w.log.ID, w.dir).Accounts() != nil {
		t.Fatal("empty log")
	}
}
