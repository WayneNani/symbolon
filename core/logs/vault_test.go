package logs

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// world holds accounts, a directory and one vault or org log under construction.
type world struct {
	t       *testing.T
	dir     *Directory
	accts   map[string]*acct
	log     LogID
	entries []*Entry
	orgRef  *LogRef
	bare    bool // draft leaves out head where the body has none (the tests of VL-11)
}

func newWorld(t *testing.T, kind Kind, names ...string) *world {
	t.Helper()
	w := &world{t: t, dir: NewDirectory(), accts: map[string]*acct{}, log: LogID{Kind: kind, ID: idOf(5, 1)}}
	for i, n := range names {
		w.accts[n] = newAcct(t, 400+40*i)
	}
	w.refresh()
	return w
}

// refresh replays all accounts into the directory.
func (w *world) refresh() {
	for _, a := range w.accts {
		ok0(w.t, w.dir.AddAccount(a.replay()))
	}
}

// draftAt builds the next entry signed by account name with identity epoch ep at account position ref.
func (w *world) draftAt(typ string, body any, name string, ep int, ref LogRef) *Entry {
	w.t.Helper()
	a := w.accts[name]
	if !w.bare {
		body = w.bound(body)
	}
	var prev *Hash
	if n := len(w.entries); n > 0 {
		h := w.entries[n-1].Hash()
		prev = &h
	}
	e, err := NewEntry(Draft{Log: w.log, Seq: uint64(len(w.entries)), Prev: prev, Type: typ, Body: body,
		Signers: []Signer{{Account: a.id, Ref: ref}}, OrgRef: w.orgRef})
	ok0(w.t, err)
	return e.Sign(a.idents[ep])
}

// bound returns the body of a vault-log entry with the head it must carry (VL-11): the one that the last entry with head
// names, or the empty chain.
func (w *world) bound(body any) any {
	if w.log.Kind != KindVault || len(w.entries) == 0 {
		return body
	}
	if g := CheckedBody[VaultGenesisBody](w.entries[0].Body); g.Kind == VaultPersonal {
		return body
	}
	head := func(h HeadBinding) HeadBinding {
		if !h.IsZero() {
			return h
		}
		for _, e := range slices.Backward(w.entries) {
			if last := BoundHead(e); !last.IsZero() {
				return last
			}
		}
		return NoHead()
	}
	switch b := body.(type) {
	case RevokeBody:
		b.Head = head(b.Head)
		return b
	case VaultRotateBody:
		b.Head = head(b.Head)
		return b
	case VaultSetRoleBody:
		if b.Role == RoleRead {
			b.Head = head(b.Head)
		}
		return b
	case VaultResolveForkBody:
		b.Head = head(b.Head)
		return b
	case VaultAnchorBody:
		if len(b.Release) > 0 {
			b.Head = head(b.Head)
		}
		return b
	case ResolveForkBody:
		return VaultResolveForkBody{Abandoned: b.Abandoned, Head: head(HeadBinding{})}
	case AnchorBody:
		if len(b.Release) > 0 {
			return VaultAnchorBody{Release: b.Release, Head: head(HeadBinding{})}
		}
	}
	return body
}

// draft builds the next entry signed by the current identity of name at its account head.
func (w *world) draft(typ string, body any, name string) *Entry {
	a := w.accts[name]
	return w.draftAt(typ, body, name, len(a.idents)-1, a.head())
}

func (w *world) add(typ string, body any, name string) *Entry {
	e := w.draft(typ, body, name)
	w.entries = append(w.entries, e)
	return e
}

func (w *world) principal(name string) Principal {
	r := w.accts[name].ref()
	return Principal{Account: &r}
}

func (w *world) grantBody(name string, role Role, epoch uint64) GrantBody {
	return GrantBody{Principal: w.principal(name), Bundle: KeyOf(w.accts[name].identity().Bundle()), Role: role,
		Epoch: epoch, Envelope: Hash{byte(len(w.entries))}}
}

func (w *world) vault() *VaultLog {
	w.t.Helper()
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	ok0(w.t, err)
	return v
}

func (w *world) vaultGenesis(owner string, kind VaultKind) *Entry {
	r := w.accts[owner].ref()
	return w.add(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r}, Kind: kind,
		TKCommit: TKCommit(w.log.ID, 0, ak(0))}, owner)
}

// sharedVault: alice creates a shared vault, grants bob write and carol read.
func sharedVault(t *testing.T) *world {
	w := newWorld(t, KindVault, "alice", "bob", "carol", "dave")
	w.vaultGenesis("alice", VaultShared)
	w.add(TypeGrant, w.grantBody("bob", RoleWrite, 0), "alice")
	w.add(TypeGrant, w.grantBody("carol", RoleRead, 0), "alice")
	return w
}

func TestVaultHonest(t *testing.T) {
	w := sharedVault(t)
	m := ID{0xee}
	w.add(TypeGrant, GrantBody{Principal: Principal{Machine: &m}, Bundle: KeyOf(key(77).Bundle()), Role: RoleRead,
		Envelope: Hash{1}, Via: []ID{{1}}}, "alice")
	w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts["bob"].id, Role: RoleAdmin}, "alice")
	w.add(TypeSetRole, VaultSetRoleBody{Principal: m, Role: RoleRead}, "bob")
	w.add(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id}, "bob")
	v := w.vault()
	if !v.RotationPending() {
		t.Fatal("revoke must set pending rotation")
	}
	w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(w.log.ID, 1, ak(1)), Envelopes: []EnvelopeRef{
		{Principal: w.accts["alice"].id}, {Principal: m}}}, "bob")
	w.add(TypeAnchor, AnchorBody{}, "alice")
	v = w.vault()
	if v.RotationPending() || v.Epoch() != 1 || v.Vault() != w.log.ID || v.Kind() != VaultShared {
		t.Fatal("state")
	}
	if v.Owner().Account.Account != w.accts["alice"].id {
		t.Fatal("owner")
	}
	if len(v.Principals()) != 3 {
		t.Fatal("principals", len(v.Principals()))
	}
	if p, ok := v.Principal(w.accts["carol"].id); !ok || p.RoleAt(v.Head().Seq) != RoleNone || p.RoleAt(3) != RoleRead {
		t.Fatal("carol history")
	}
	if _, ok := v.TKCommit(1); !ok {
		t.Fatal("tk commit 1")
	}
	if _, ok := v.TKCommit(2); ok {
		t.Fatal("tk commit 2")
	}
	// VaultAccess: carol could write never; bob could write at 1; at the end bob is admin.
	at := w.entries[1].Ref()
	ok0(t, v.CanWrite(w.accts["bob"].id, at))
	wantRule(t, v.CanWrite(w.accts["carol"].id, w.entries[2].Ref()), ErrUnauthorised, "IT-3")
	wantRule(t, v.CanWrite(ID{1}, at), ErrUnauthorised, "IT-3")
	wantRule(t, v.CanWrite(w.accts["bob"].id, LogRef{Seq: 1}), ErrFork, "FR-2")
	wantRule(t, v.CanWrite(w.accts["bob"].id, LogRef{Seq: 99}), ErrRollback, "FR-2")
	if ep, err := v.EpochAt(w.entries[2].Ref()); err != nil || ep != 0 {
		t.Fatal("epoch at 2")
	}
	if ep, err := v.EpochAt(v.Head()); err != nil || ep != 1 {
		t.Fatal("epoch at head")
	}
	_, err := v.EpochAt(LogRef{Seq: 99})
	wantRule(t, err, ErrRollback, "FR-2")
	if v.Pending() != nil {
		t.Fatal("pending")
	}
	// Sync: extends, detects fork and rollback.
	v2 := NewVaultLog(w.log.ID, w.dir)
	ok0(t, v2.Sync(w.entries[:3]))
	ok0(t, v2.Sync(w.entries))
	wantRule(t, v2.Sync(w.entries[:2]), ErrRollback, "FR-2")
	saved := w.entries
	w.entries = saved[:2:2]
	alt := w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, w.accts["alice"].head())
	w.entries = saved
	forked := append(saved[:2:2], alt)
	wantRule(t, v2.Sync(forked), ErrFork, "FR-6")
	wantRule(t, NewVaultLog(w.log.ID, w.dir).Sync(append(w.entries[:1:1], w.entries[2])), ErrChain, "LV-2")
	// Access adapter for core/items.
	acc := NewAccess(w.dir)
	_, err = acc.VaultEpoch(w.log.ID, at)
	wantRule(t, err, ErrUnauthorised, "IT-3")
	_, err = acc.Writer(w.log.ID, at, Signer{})
	wantRule(t, err, ErrUnauthorised, "IT-3")
	acc.AddVault(v)
	if ep, err := acc.VaultEpoch(w.log.ID, at); err != nil || ep != 0 {
		t.Fatal("VaultEpoch")
	}
	bob := w.accts["bob"]
	info, err := acc.Writer(w.log.ID, at, Signer{Account: bob.id, Ref: bob.head()})
	ok0(t, err)
	if info.Bundle.Kid() != bob.identity().Kid() {
		t.Fatal("writer identity")
	}
	_, err = acc.Writer(w.log.ID, at, Signer{Account: w.accts["carol"].id, Ref: bob.head()})
	wantRule(t, err, ErrUnauthorised, "IT-3")
	delete(w.dir.accounts, bob.id)
	_, err = acc.Writer(w.log.ID, at, Signer{Account: bob.id, Ref: bob.head()})
	wantRule(t, err, ErrUnauthorised, "SR-2")
}

type vaultCase struct {
	name string
	bad  func(w *world) *Entry
	err  error
	rule string
}

func TestVaultRules(t *testing.T) {
	cases := []vaultCase{
		{"LV-1_other_log", func(w *world) *Entry {
			id0 := w.log.ID
			w.log.ID = ID{3}
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			w.log.ID = id0
			return e
		}, ErrMalformed, "LV-1"},
		{"LV-4_no_sigs", func(w *world) *Entry {
			return w.draft(TypeAnchor, AnchorBody{}, "alice").WithSigs(nil)
		}, ErrUnauthorised, "LV-4"},
		{"LV-3_proposal", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			e.Proposal = &ProposalRef{}
			return e.WithSigs(nil).Sign(w.accts["alice"].identity())
		}, ErrMalformed, "LV-3"},
		{"LV-6_two_signatures", func(w *world) *Entry {
			return w.draft(TypeAnchor, AnchorBody{}, "alice").Sign(w.accts["bob"].identity())
		}, ErrUnauthorised, "LV-6"},
		{"LV-3_signers_count", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			e.Signers = nil
			return e.WithSigs(nil).Sign(w.accts["alice"].identity())
		}, ErrMalformed, "LV-3"},
		{"SR-2_unknown_account", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			e.Signers[0].Account = ID{0x42}
			return e.WithSigs(nil).Sign(w.accts["alice"].identity())
		}, ErrUnauthorised, "SR-2"},
		{"SR-2_ref_fork", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			e.Signers[0].Ref.Hash = Hash{1}
			return e.WithSigs(nil).Sign(w.accts["alice"].identity())
		}, ErrFork, "FR-2"},
		{"SR-2_ref_beyond", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			e.Signers[0].Ref.Seq = 50
			return e.WithSigs(nil).Sign(w.accts["alice"].identity())
		}, ErrRollback, "FR-2"},
		{"SR-2_kid_not_identity", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			return e.WithSigs(nil).Sign(w.accts["alice"].keys["d0"])
		}, ErrUnauthorised, "SR-2"},
		{"SR-3_ref_decreases", func(w *world) *Entry {
			w.accts["alice"].addAuthority("d1", AuthorityDevice, "d0")
			w.refresh()
			w.add(TypeAnchor, AnchorBody{}, "alice")
			return w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, w.accts["alice"].entries[0].Ref())
		}, ErrStaleIdentity, "SR-3"},
		{"LV-5_signature", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			other := w.draft(TypeGrant, AnchorBody{}, "alice")
			return e.WithSigs(other.Sigs)
		}, ErrSignature, "LV-5"},
		{"SR-4_not_admin", func(w *world) *Entry {
			return w.draft(TypeAnchor, AnchorBody{}, "bob")
		}, ErrUnauthorised, "SR-4"},
		{"LV-3_unknown_type", func(w *world) *Entry {
			return w.draft("add-member", AnchorBody{}, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_anchor_body", func(w *world) *Entry {
			return w.draft(TypeAnchor, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"VL-7_org_ref_on_account_vault", func(w *world) *Entry {
			w.orgRef = &LogRef{}
			return w.draft(TypeAnchor, AnchorBody{}, "alice")
		}, ErrMalformed, "VL-7"},
		{"LV-3_grant_body", func(w *world) *Entry {
			return w.draft(TypeGrant, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_grant_principal_both", func(w *world) *Entry {
			b := w.grantBody("dave", RoleRead, 0)
			b.Principal.Machine = &ID{1}
			return w.draft(TypeGrant, b, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_grant_principal_none", func(w *world) *Entry {
			b := w.grantBody("dave", RoleRead, 0)
			b.Principal.Account = nil
			return w.draft(TypeGrant, b, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_grant_role", func(w *world) *Entry {
			return w.draft(TypeGrant, w.grantBody("dave", "owner", 0), "alice")
		}, ErrMalformed, "LV-3"},
		{"VL-3_active", func(w *world) *Entry {
			return w.draft(TypeGrant, w.grantBody("bob", RoleRead, 0), "alice")
		}, ErrMalformed, "VL-3"},
		{"VL-3_epoch", func(w *world) *Entry {
			return w.draft(TypeGrant, w.grantBody("dave", RoleRead, 1), "alice")
		}, ErrMalformed, "VL-3"},
		{"MK-3_machine_write", func(w *world) *Entry {
			m := ID{0xee}
			return w.draft(TypeGrant, GrantBody{Principal: Principal{Machine: &m}, Bundle: KeyOf(key(77).Bundle()),
				Role: RoleWrite}, "alice")
		}, ErrMalformed, "MK-3"},
		{"VL-3_unknown_account", func(w *world) *Entry {
			b := w.grantBody("dave", RoleRead, 0)
			b.Principal.Account.Account = ID{0x43}
			return w.draft(TypeGrant, b, "alice")
		}, ErrUnauthorised, "VL-3"},
		{"VL-3_genesis_kid_changed", func(w *world) *Entry {
			b := w.grantBody("dave", RoleRead, 0)
			b.Principal.Account.Genesis = crypto.Kid{1}
			return w.draft(TypeGrant, b, "alice")
		}, crypto.ErrKeyChanged, "VL-3"},
		{"VL-3_bundle_not_identity", func(w *world) *Entry {
			b := w.grantBody("dave", RoleRead, 0)
			b.Bundle = KeyOf(w.accts["dave"].keys["d0"].Bundle())
			return w.draft(TypeGrant, b, "alice")
		}, ErrMalformed, "VL-3"},
		{"LV-3_set_role_body", func(w *world) *Entry {
			return w.draft(TypeSetRole, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_set_role_role", func(w *world) *Entry {
			return w.draft(TypeSetRole, VaultSetRoleBody{Principal: w.accts["bob"].id, Role: "root"}, "alice")
		}, ErrMalformed, "LV-3"},
		{"VL-4_set_role_inactive", func(w *world) *Entry {
			return w.draft(TypeSetRole, VaultSetRoleBody{Principal: w.accts["dave"].id, Role: RoleRead}, "alice")
		}, ErrMalformed, "VL-4"},
		{"MK-3_set_role_machine", func(w *world) *Entry {
			m := ID{0xee}
			w.add(TypeGrant, GrantBody{Principal: Principal{Machine: &m}, Bundle: KeyOf(key(77).Bundle()), Role: RoleRead},
				"alice")
			return w.draft(TypeSetRole, VaultSetRoleBody{Principal: m, Role: RoleAdmin}, "alice")
		}, ErrMalformed, "MK-3"},
		{"VL-4_last_admin_set_role", func(w *world) *Entry {
			return w.draft(TypeSetRole, VaultSetRoleBody{Principal: w.accts["alice"].id, Role: RoleWrite}, "alice")
		}, ErrMalformed, "VL-4"},
		{"LV-3_revoke_body", func(w *world) *Entry {
			return w.draft(TypeRevoke, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"VL-4_revoke_inactive", func(w *world) *Entry {
			return w.draft(TypeRevoke, RevokeBody{Principal: w.accts["dave"].id}, "alice")
		}, ErrMalformed, "VL-4"},
		{"VL-4_revoke_last_admin", func(w *world) *Entry {
			return w.draft(TypeRevoke, RevokeBody{Principal: w.accts["alice"].id}, "alice")
		}, ErrMalformed, "VL-4"},
		{"LV-3_rotate_body", func(w *world) *Entry {
			return w.draft(TypeRotate, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_rotate_null_envelopes", func(w *world) *Entry {
			return w.draft(TypeRotate, VaultRotateBody{Epoch: 1}, "alice")
		}, ErrMalformed, "LV-3"},
		{"VL-5_epoch", func(w *world) *Entry {
			return w.draft(TypeRotate, VaultRotateBody{Epoch: 2, Envelopes: []EnvelopeRef{}}, "alice")
		}, ErrMalformed, "VL-5"},
		{"VL-5_missing_envelope", func(w *world) *Entry {
			return w.draft(TypeRotate, VaultRotateBody{Epoch: 1, Envelopes: []EnvelopeRef{
				{Principal: w.accts["bob"].id}}}, "alice")
		}, ErrMalformed, "VL-5"},
		{"VL-5_wrong_principal", func(w *world) *Entry {
			return w.draft(TypeRotate, VaultRotateBody{Epoch: 1, Envelopes: []EnvelopeRef{
				{Principal: w.accts["alice"].id}, {Principal: w.accts["bob"].id}}}, "alice")
		}, ErrMalformed, "VL-5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := sharedVault(t)
			bad := c.bad(w)
			v := w.vault()
			n := v.Len()
			wantRule(t, v.Append(bad), c.err, c.rule)
			if v.Len() != n {
				t.Fatal("state changed")
			}
		})
	}
}

func TestVaultGenesisRules(t *testing.T) {
	cases := []vaultCase{
		{"LV-2_prev", func(w *world) *Entry {
			e := w.draft(TypeAnchor, AnchorBody{}, "alice")
			e.Prev = &Hash{}
			return e.WithSigs(nil).Sign(w.accts["alice"].identity())
		}, ErrChain, "LV-2"},
		{"LV-3_type", func(w *world) *Entry {
			return w.draft(TypeAnchor, AnchorBody{}, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_body", func(w *world) *Entry {
			return w.draft(TypeGenesis, badBody, "alice")
		}, ErrMalformed, "LV-3"},
		{"VL-1_vault_id", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: ID{1}, Owner: Owner{Account: &r}, Kind: VaultShared}, "alice")
		}, ErrMalformed, "VL-1"},
		{"LV-3_kind", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r}, Kind: "team"}, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_owner_both", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r, Org: &OrgRef{}},
				Kind: VaultShared}, "alice")
		}, ErrMalformed, "LV-3"},
		{"LV-3_owner_none", func(w *world) *Entry {
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Kind: VaultShared}, "alice")
		}, ErrMalformed, "LV-3"},
		{"VL-7_org_ref_present", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			w.orgRef = &LogRef{}
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r}, Kind: VaultShared}, "alice")
		}, ErrMalformed, "VL-7"},
		{"VL-1_signer_not_owner", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r}, Kind: VaultShared}, "bob")
		}, ErrUnauthorised, "VL-1"},
		{"VL-1_owner_genesis_kid", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			r.Genesis = crypto.Kid{1}
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r}, Kind: VaultShared}, "alice")
		}, crypto.ErrKeyChanged, "VL-1"},
		{"VL-1_personal_not_account_vault", func(w *world) *Entry {
			r := w.accts["alice"].ref()
			return w.draft(TypeGenesis, VaultGenesisBody{Vault: w.log.ID, Owner: Owner{Account: &r}, Kind: VaultPersonal}, "alice")
		}, ErrMalformed, "VL-1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, KindVault, "alice", "bob")
			v := NewVaultLog(w.log.ID, w.dir)
			wantRule(t, v.Append(c.bad(w)), c.err, c.rule)
		})
	}
}

func TestPersonalVault(t *testing.T) {
	w := newWorld(t, KindVault, "alice", "bob")
	alice := w.accts["alice"]
	w.log.ID = alice.pv
	w.vaultGenesis("alice", VaultPersonal)
	v := w.vault()
	// VL-2: no grants in personal vaults.
	wantRule(t, v.Append(w.draft(TypeGrant, w.grantBody("bob", RoleRead, 0), "alice")), ErrMalformed, "VL-2")
	// AL-6: after an account rotate the personal vault shows a pending rotation until its own rotate.
	alice.addAuthority("d1", AuthorityDevice, "d0")
	alice.remove("d1", "d0")
	alice.rotate("d0")
	w.refresh()
	acct, _ := w.dir.Account(alice.id)
	if !PersonalRotationPending(acct, v) {
		t.Fatal("personal rotation not pending")
	}
	ok0(t, v.Append(w.draft(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(alice.pv, 1, ak(1)),
		Envelopes: []EnvelopeRef{}}, "alice")))
	w.entries = v.Entries()
	if PersonalRotationPending(acct, v) {
		t.Fatal("still pending")
	}
	ok0(t, v.CheckTK(1, ak(1)))
	wantRule(t, v.CheckTK(1, ak(2)), ErrTKCommit, "TK-1")
	wantRule(t, v.CheckTK(5, ak(1)), ErrTKCommit, "TK-1")
}

func TestOpenTK(t *testing.T) {
	w := newWorld(t, KindVault, "alice", "bob", "carol")
	alice, bob, carol := w.accts["alice"], w.accts["bob"], w.accts["carol"]
	w.vaultGenesis("alice", VaultShared)
	vid := w.log.ID
	ctx0 := TKContextBytes(vid, 0, bob.id)
	env0 := seal(t, alice.identity(), bob.identity().Bundle(), ctx0, TKPayload{First: 0, TKs: [][]byte{ak(0)}})
	g := w.grantBody("bob", RoleRead, 0)
	g.Envelope = HashOf(env0)
	grant := w.add(TypeGrant, g, "alice")
	gc := w.grantBody("carol", RoleRead, 0)
	w.add(TypeGrant, gc, "alice")
	ctx1 := TKContextBytes(vid, 1, bob.id)
	env1 := seal(t, alice.identity(), bob.identity().Bundle(), ctx1, TKPayload{First: 1, TKs: [][]byte{ak(1)}})
	rot := w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(vid, 1, ak(1)), Envelopes: envRefs{
		{Principal: bob.id, Envelope: HashOf(env1)}, {Principal: carol.id}}.sortedBy()}, "alice")
	v := w.vault()
	tks, err := v.OpenTK(bob.identity(), bob.id, grant.Hash(), env0)
	ok0(t, err)
	if len(tks) != 1 || tks[0].Epoch != 0 {
		t.Fatal("grant tks")
	}
	tks, err = v.OpenTK(bob.identity(), bob.id, rot.Hash(), env1)
	ok0(t, err)
	if tks[0].Epoch != 1 {
		t.Fatal("rotate tks")
	}
	mk := func(ctx []byte, p any) []byte { return seal(t, alice.identity(), bob.identity().Bundle(), ctx, p) }
	// Envelopes with modified payloads need entries that reference them: build a vault whose grant references env.
	withGrant := func(env []byte) (*VaultLog, Hash) {
		w2 := newWorld(t, KindVault, "alice", "bob")
		w2.accts["alice"], w2.accts["bob"] = alice, bob
		w2.refresh()
		w2.vaultGenesis("alice", VaultShared)
		g := w2.grantBody("bob", RoleRead, 0)
		g.Envelope = HashOf(env)
		e := w2.add(TypeGrant, g, "alice")
		return w2.vault(), e.Hash()
	}
	cases := []struct {
		name  string
		build func() (*VaultLog, Hash, []byte)
		err   error
		rule  string
	}{
		{"VL-6_unknown_entry", func() (*VaultLog, Hash, []byte) { return v, Hash{1}, env0 }, ErrEnvelope, "VL-6"},
		{"VL-6_genesis", func() (*VaultLog, Hash, []byte) { return v, w.entries[0].Hash(), env0 }, ErrEnvelope, "VL-6"},
		{"VL-6_grant_other_principal", func() (*VaultLog, Hash, []byte) { return v, w.entries[2].Hash(), env0 }, ErrEnvelope, "VL-6"},
		{"SC-6_hash_mismatch", func() (*VaultLog, Hash, []byte) { return v, grant.Hash(), env1 }, ErrEnvelope, "SC-6"},
		{"VL-6_wrong_sender", func() (*VaultLog, Hash, []byte) {
			env := seal(t, carol.identity(), bob.identity().Bundle(), ctx0, TKPayload{TKs: [][]byte{ak(0)}})
			v, h := withGrant(env)
			return v, h, env
		}, ErrEnvelope, "VL-6"},
		{"TK-3_payload", func() (*VaultLog, Hash, []byte) {
			env := mk(ctx0, badBody)
			v, h := withGrant(env)
			return v, h, env
		}, ErrEnvelope, "TK-3"},
		{"TK-3_empty", func() (*VaultLog, Hash, []byte) {
			env := mk(ctx0, TKPayload{TKs: [][]byte{}})
			v, h := withGrant(env)
			return v, h, env
		}, ErrEnvelope, "TK-3"},
		{"TK-3_first_after_epoch", func() (*VaultLog, Hash, []byte) {
			env := mk(ctx0, TKPayload{First: 1, TKs: [][]byte{ak(0)}})
			v, h := withGrant(env)
			return v, h, env
		}, ErrEnvelope, "TK-3"},
		{"TK-3_range", func() (*VaultLog, Hash, []byte) {
			env := mk(ctx0, TKPayload{First: 0, TKs: [][]byte{ak(0), ak(1)}})
			v, h := withGrant(env)
			return v, h, env
		}, ErrEnvelope, "TK-3"},
		{"H4_tk_commit", func() (*VaultLog, Hash, []byte) {
			env := mk(ctx0, TKPayload{First: 0, TKs: [][]byte{ak(5)}})
			v, h := withGrant(env)
			return v, h, env
		}, ErrTKCommit, "VL-6"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, h, env := c.build()
			_, err := v.OpenTK(bob.identity(), bob.id, h, env)
			wantRule(t, err, c.err, c.rule)
		})
	}
	_, err = v.OpenTK(alice.identity(), alice.id, rot.Hash(), env1)
	wantRule(t, err, ErrEnvelope, "VL-6")
	// VL-5: a rotate envelope carries only the new epoch.
	w4 := newWorld(t, KindVault, "alice", "bob")
	w4.accts["alice"], w4.accts["bob"] = alice, bob
	w4.refresh()
	w4.vaultGenesis("alice", VaultShared)
	w4.add(TypeGrant, w4.grantBody("bob", RoleRead, 0), "alice")
	two := mk(ctx1, TKPayload{First: 0, TKs: [][]byte{ak(0), ak(1)}})
	r4 := w4.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(vid, 1, ak(1)),
		Envelopes: []EnvelopeRef{{Principal: bob.id, Envelope: HashOf(two)}}}, "alice")
	_, err = w4.vault().OpenTK(bob.identity(), bob.id, r4.Hash(), two)
	wantRule(t, err, ErrEnvelope, "VL-5")
}

// sortedBy sorts envelope references by principal (VL-5).
func (r envRefs) sortedBy() []EnvelopeRef {
	out := append([]EnvelopeRef(nil), r...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if idLess(out[j].Principal, out[i].Principal) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

type envRefs []EnvelopeRef

func TestReplayVaultError(t *testing.T) {
	w := sharedVault(t)
	v, err := ReplayVault(ID{1}, w.dir, w.entries)
	wantRule(t, err, ErrMalformed, "LV-1")
	if v.Len() != 0 {
		t.Fatal("len")
	}
}

// TestVaultTail: Active and LastEpoch describe the state after the last entry, also while it waits for an anchor;
// EnvelopeFor names the envelope an entry addresses to a principal.
func TestVaultTail(t *testing.T) {
	w := sharedVault(t)
	bob, carol := w.accts["bob"], w.accts["carol"]
	empty := NewVaultLog(w.log.ID, w.dir)
	if len(empty.Active()) != 0 || empty.LastEpoch() != 0 {
		t.Fatal("empty copy")
	}
	if _, ok := empty.EnvelopeFor(0, bob.id); ok {
		t.Fatal("envelope in an empty copy")
	}
	w.add(TypeRevoke, RevokeBody{Principal: carol.id}, "alice")
	w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(w.log.ID, 1, ak(1)), Envelopes: []EnvelopeRef{
		{Principal: bob.id, Envelope: Hash{7}}}}, "alice")
	v := w.vault()
	if got := v.Active(); len(got) != 2 || v.LastEpoch() != 1 {
		t.Fatalf("tail: %d principals, epoch %d", len(got), v.LastEpoch())
	}
	if h, ok := v.EnvelopeFor(4, bob.id); !ok || h != (Hash{7}) {
		t.Fatalf("rotate envelope %v %v", h, ok)
	}
	if _, ok := v.EnvelopeFor(4, carol.id); ok {
		t.Fatal("revoked principal addressed")
	}
	if _, ok := v.EnvelopeFor(0, bob.id); ok {
		t.Fatal("genesis addresses an envelope")
	}
	if _, ok := v.EnvelopeFor(5, bob.id); ok {
		t.Fatal("beyond the copy")
	}
	if h, ok := v.EnvelopeFor(1, bob.id); !ok || h != (Hash{1}) {
		t.Fatalf("grant envelope %v %v", h, ok)
	}
}

// TestGrantIdentityBeyond (VL-3, 04 SY-8): a granted identity that the copy of the account's log does not hold names that
// log as possibly too short.
func TestGrantIdentityBeyond(t *testing.T) {
	w := sharedVault(t)
	dave := w.accts["dave"]
	b := w.grantBody("dave", RoleRead, 0)
	b.Bundle = KeyOf(dave.keys["d0"].Bundle())
	err := w.vault().Append(w.draft(TypeGrant, b, "alice"))
	wantRule(t, err, ErrMalformed, "VL-3")
	l := dave.replay()
	var beyond *BeyondError
	if !errors.As(err, &beyond) || beyond.Log != l.ID() || beyond.Ref != (LogRef{Seq: l.Len()}) {
		t.Fatalf("cause %+v of %v", beyond, err)
	}
}

// TestRule_VL3_PrincipalKeepsKind: a principal id keeps its kind across grants (VL-3). A machine grant that reuses the
// id of a revoked account principal (or the other way round) is malformed; otherwise the account's write history
// would belong to a principal without an account reference, and checking an old revision or head of that account
// (Access.Writer, SR-5) would dereference nil. Regression of review finding S1 (2026-12-21).
func TestRule_VL3_PrincipalKeepsKind(t *testing.T) {
	revoked := func(w *world, id ID, keep ...string) {
		w.add(TypeRevoke, RevokeBody{Principal: id}, "alice")
		var envs []EnvelopeRef
		for _, n := range keep {
			envs = append(envs, EnvelopeRef{Principal: w.accts[n].id})
		}
		slices.SortFunc(envs, func(a, b EnvelopeRef) int { return compareID(a.Principal, b.Principal) })
		w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(w.log.ID, 1, ak(1)), Envelopes: envs}, "alice")
	}
	machine := func(id ID) GrantBody {
		return GrantBody{Principal: Principal{Machine: &id}, Bundle: KeyOf(key(77).Bundle()), Role: RoleRead, Epoch: 1,
			Envelope: Hash{1}}
	}
	t.Run("account_becomes_machine", func(t *testing.T) {
		w := sharedVault(t)
		bob := w.accts["bob"].id
		revoked(w, bob, "carol")
		v := w.vault()
		n := v.Len()
		wantRule(t, v.Append(w.draft(TypeGrant, machine(bob), "alice")), ErrMalformed, "VL-3")
		if v.Len() != n {
			t.Fatal("state changed")
		}
	})
	t.Run("machine_becomes_account", func(t *testing.T) {
		w := sharedVault(t)
		dave := w.accts["dave"].id
		b := machine(dave)
		b.Epoch = 0
		w.add(TypeGrant, b, "alice")
		revoked(w, dave, "bob", "carol")
		wantRule(t, w.vault().Append(w.draft(TypeGrant, w.grantBody("dave", RoleRead, 1), "alice")), ErrMalformed,
			"VL-3")
	})
	t.Run("account_again", func(t *testing.T) {
		w := sharedVault(t)
		revoked(w, w.accts["bob"].id, "carol")
		w.add(TypeGrant, w.grantBody("bob", RoleWrite, 1), "alice")
		if r, _ := w.vault().RoleAt(w.accts["bob"].id, w.vault().Head()); r != RoleWrite {
			t.Fatal("re-grant of an account", r)
		}
	})
	t.Run("machine_again", func(t *testing.T) {
		w := sharedVault(t)
		m := ID{0xee}
		b := machine(m)
		b.Epoch = 0
		w.add(TypeGrant, b, "alice")
		revoked(w, m, "bob", "carol")
		w.add(TypeGrant, machine(m), "alice")
		if r, _ := w.vault().RoleAt(m, w.vault().Head()); r != RoleRead {
			t.Fatal("re-grant of a machine", r)
		}
	})
}

// TestBoundWithoutAccount: SR-5 for a principal without an account reference (a machine, or an unknown id) is
// ErrUnauthorised, never a nil dereference, whatever the log data (defence in depth behind VL-3 and MK-3).
func TestBoundWithoutAccount(t *testing.T) {
	w := sharedVault(t)
	v := w.vault()
	carol := w.accts["carol"]
	acct, err := w.dir.Account(carol.id)
	ok0(t, err)
	wantRule(t, v.bound(2, ID{0x99}, acct), ErrUnauthorised, "SR-5")
	v.principals[carol.id].Principal = Principal{Machine: &carol.id}
	wantRule(t, v.bound(2, carol.id, acct), ErrUnauthorised, "SR-5")
	a := NewAccess(w.dir)
	a.AddVault(v)
	v.principals[carol.id].roles.set(2, RoleWrite)
	_, err = a.Writer(w.log.ID, v.Head(), Signer{Account: carol.id, Ref: carol.head()})
	wantRule(t, err, ErrUnauthorised, "SR-5")
}

// TestRevokedSinceRotate (05 RV-7): the removals that wait for a rotate, after each entry of a log.
func TestRevokedSinceRotate(t *testing.T) {
	w := newWorld(t, KindVault, "alice", "bob", "carol", "dave")
	revoked := func(names ...string) []ID {
		var out []ID
		for _, n := range names {
			out = append(out, w.accts[n].id)
		}
		return out
	}
	step := func(what string, e *Entry, waiting ...string) {
		t.Helper()
		v := w.vault()
		var got []ID
		for _, r := range v.RevokedSinceRotate() {
			got = append(got, RevokedPrincipal(r))
		}
		if !slices.Equal(got, revoked(waiting...)) {
			t.Fatalf("%s (seq %d): waiting %v, want %v", what, e.Seq, got, waiting)
		}
	}
	empty := NewVaultLog(w.log.ID, w.dir)
	if empty.RevokedSinceRotate() != nil {
		t.Fatal("empty log")
	}
	rotate := func(epoch uint64, names ...string) *Entry {
		var refs []EnvelopeRef
		for _, id := range revoked(names...) {
			refs = append(refs, EnvelopeRef{Principal: id})
		}
		return w.add(TypeRotate, VaultRotateBody{Epoch: epoch, TKCommit: TKCommit(w.log.ID, epoch, ak(byte(epoch))),
			Envelopes: refs}, "alice")
	}
	role := func(name string, r Role) *Entry {
		return w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts[name].id, Role: r}, "alice")
	}
	step("genesis", w.vaultGenesis("alice", VaultShared))
	step("grant", w.add(TypeGrant, w.grantBody("bob", RoleWrite, 0), "alice"))
	step("grant", w.add(TypeGrant, w.grantBody("carol", RoleRead, 0), "alice"))
	step("promotion", role("carol", RoleWrite))
	step("demotion", role("carol", RoleRead))
	step("promotion again", role("carol", RoleAdmin))
	step("revoke", w.add(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id}, "alice"), "carol")
	step("second revoke", w.add(TypeRevoke, RevokeBody{Principal: w.accts["bob"].id}, "alice"), "carol", "bob")
	step("granted again", w.add(TypeGrant, w.grantBody("carol", RoleWrite, 0), "alice"), "bob")
	step("rotate", rotate(1, "carol"))
	step("anchor", w.add(TypeAnchor, AnchorBody{}, "alice"))
	step("fork resolution", w.add(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 10, Hash: Hash{3}}}, "alice"))
	if !w.vault().RotationPending() {
		t.Fatal("a fork resolution waits for a rotate as well")
	}
}
