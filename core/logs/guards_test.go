package logs

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Tests that kill surviving mutants of guard checks (mutation testing, docs/mutation-equivalents.md). Each attack
// input passes every other check, so only the targeted rule can reject it; where several rules report the same
// sentinel, the rule and seq of the RuleError are checked.

// wantAt checks sentinel, rule and seq of an error.
func wantAt(t *testing.T, err error, sentinel error, rule string, seq uint64) {
	t.Helper()
	wantRule(t, err, sentinel, rule)
	var re *RuleError
	errors.As(err, &re)
	if re.Seq != seq {
		t.Fatalf("seq %d, want %d (%v)", re.Seq, seq, err)
	}
}

// resolveBase is the fork of TestResolveConditions: shared prefix genesis, r1 (recovery), d1 (device); the own
// branch a adds da (seq 3, by d1), the candidate b adds db (seq 3, by d0).
func resolveBase(t *testing.T, n int) (*acct, *acct) {
	a := newAcct(t, n)
	a.addAuthority("r1", AuthorityRecovery, "d0")
	a.addAuthority("d1", AuthorityDevice, "d0")
	b := a.clone(20)
	a.addAuthority("da", AuthorityDevice, "d1")
	b.addAuthority("db", AuthorityDevice, "d0")
	return a, b
}

// wantRefused resolves and requires FR-5 at seq with the copy unchanged.
func wantRefused(t *testing.T, a, b *acct, seq uint64) error {
	t.Helper()
	l := a.replay()
	before := l.Head()
	_, err := l.Resolve(b.entries)
	wantAt(t, err, ErrFork, "FR-5", seq)
	if l.Head() != before {
		t.Fatal("copy changed")
	}
	return err
}

// TestResolveGuards: every FR-5 condition rejects an otherwise valid resolution on its own.
func TestResolveGuards(t *testing.T) {
	// The honest resolution the attacks are built on.
	a, b := resolveBase(t, 2000)
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
	b.rotate("d0")
	if _, err := a.replay().Resolve(b.entries); err != nil {
		t.Fatal(err)
	}

	t.Run("invalid tail after a valid resolution", func(t *testing.T) {
		a, b := resolveBase(t, 2010)
		b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
		b.rotate("d0")
		b.push(b.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}).Sign(key(2019)))
		err := wantRefused(t, a, b, 3)
		if !errors.Is(err, ErrUnauthorised) {
			t.Fatalf("replay cause dropped: %v", err)
		}
	})
	t.Run("no resolution of the own entry", func(t *testing.T) {
		a, b := resolveBase(t, 2020)
		b.add(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 3, Hash: Hash{4}}}, "r1")
		_ = wantRefused(t, a, b, 3)
	})
	t.Run("entry by an authority removed in the own branch, removed in the candidate too", func(t *testing.T) {
		a, b := resolveBase(t, 2040)
		a.remove("d1", "d0")
		a.rotate("d0")
		b.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{2}, Name: nameCT}, "d1")
		b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
		b.remove("d1", "r1")
		b.rotate("d0")
		_ = wantRefused(t, a, b, 4)
	})
	t.Run("removal carried over only after the first rotate", func(t *testing.T) {
		a, b := resolveBase(t, 2050)
		a.remove("d1", "d0")
		a.rotate("d0")
		b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
		b.rotate("d0") // seals the new AK to d1, which the own branch removed
		b.remove("d1", "d0")
		b.rotate("d0")
		_ = wantRefused(t, a, b, 5)
	})
}

// TestAccountGuards: genesis, rotate, set-min-version and signature-count rules on inputs that pass every other
// check.
func TestAccountGuards(t *testing.T) {
	a := newAcct(t, 2100)
	l := a.replay()
	if _, ok := l.EpochOf(5); ok {
		t.Fatal("EpochOf beyond the copy")
	}
	// A seq-0 entry of another type with a genesis body.
	g := a.draft(0, nil, TypeAddCredential, a.genesisBody(a.deviceRecord("d0"))).Sign(a.idents[0], a.keys["d0"])
	wantAt(t, NewAccountLog(a.id).Append(g), ErrMalformed, "LV-3", 0)
	// A genesis with a third signature.
	third := key(2199) // a third key that sorts after both expected kids, so the first two pass the kid check
	for i := 2190; compareKid(third.Kid(), a.idents[0].Kid()) <= 0 || compareKid(third.Kid(), a.keys["d0"].Kid()) <= 0; i-- {
		third = key(i)
	}
	g3 := a.draft(0, nil, TypeGenesis, a.genesisBody(a.deviceRecord("d0"))).Sign(a.idents[0], a.keys["d0"], third)
	wantAt(t, NewAccountLog(a.id).Append(g3), ErrUnauthorised, "LV-6", 0)

	// Passkeys are not devices.
	a.addAuthority("p1", AuthorityPasskey, "d0")
	l = a.replay()
	if _, ok := l.ActiveAt(a.keys["p1"].Kid(), AuthorityDevice, l.Head().Seq); ok {
		t.Fatal("passkey reported as device")
	}

	// Rotate: the genesis identity again, an earlier rotate's identity again, a lower epoch, a lower personal
	// epoch, a wrong or missing identity signature, a third signature.
	rot := func(mod func(*RotateBody), signers ...*crypto.AuthorityKeys) error {
		b, nid := a.rotateBody(ReasonScheduled)
		mod(&b)
		if len(signers) == 0 {
			signers = []*crypto.AuthorityKeys{a.keys["d0"], nid}
		}
		e := a.next(TypeRotate, b).Sign(signers...)
		return a.replay().Append(e)
	}
	seq := uint64(len(a.entries))
	b0, _ := a.rotateBody(ReasonScheduled)
	b0.Identity = KeyOf(a.idents[0].Bundle())
	wantAt(t, a.replay().Append(a.next(TypeRotate, b0).Sign(a.keys["d0"], a.idents[0])), ErrMalformed, "AL-6", seq)
	wantAt(t, rot(func(b *RotateBody) { b.Epoch = 0 }), ErrMalformed, "AL-6", seq)
	wantAt(t, rot(func(b *RotateBody) { b.PersonalEpoch = 0 }), ErrMalformed, "AL-6", seq)
	wantAt(t, rot(func(*RotateBody) {}, a.keys["d0"], key(2198)), ErrUnauthorised, "LV-6", seq)
	bx, nidx := a.rotateBody(ReasonScheduled)
	wantAt(t, a.replay().Append(a.next(TypeRotate, withExtra(t, bx)).Sign(a.keys["d0"], nidx)), ErrMalformed, "LV-3", seq)
	b1, nid1 := a.rotateBody(ReasonScheduled)
	wantAt(t, a.replay().Append(a.next(TypeRotate, b1).Sign(nid1)), ErrUnauthorised, "LV-6", seq)
	wantAt(t, a.replay().Append(a.next(TypeRotate, b1).Sign(a.keys["d0"], nid1, key(2197))), ErrUnauthorised, "LV-6", seq)
	first := a.rotate("d0")
	var fb RotateBody
	ok0(t, cbor.Unmarshal(first.Body, &fb))
	b2, _ := a.rotateBody(ReasonScheduled)
	b2.Identity = fb.Identity
	wantAt(t, a.replay().Append(a.next(TypeRotate, b2).Sign(a.keys["d0"], a.idents[1])), ErrMalformed, "AL-6",
		uint64(len(a.entries)))

	// set-min-version below the current one.
	supportedVersion = 3
	defer func() { supportedVersion = Version }()
	m := newAcct(t, 2150)
	m.add(TypeSetMinVersion, SetMinVersionBody{MinVersion: 2}, "d0")
	wantAt(t, m.replay().Append(m.next(TypeSetMinVersion, SetMinVersionBody{MinVersion: 1}).Sign(m.keys["d0"])),
		ErrMalformed, "AL-7", 2)

	// An entry of an unknown type whose body is not canonical: the generic text check reports the decoder's cause.
	u := m.next("x-unknown", AnchorBody{})
	u.Body = []byte{0xa1, 0x61, 'a', 0x18, 0x01}
	err := m.replay().Append(u.Sign(m.keys["d0"]))
	wantAt(t, err, ErrMalformed, "LV-3", 2)
	if !errors.Is(err, cbor.ErrNotCanonical) {
		t.Fatalf("decoder cause dropped: %v", err)
	}
}

// TestOpenAKCauses: an envelope that does not open keeps the cause; a payload that decodes but is not canonical is
// refused.
func TestOpenAKCauses(t *testing.T) {
	a, l := akAccount(t)
	add := a.entries[2].Hash()
	d1 := a.keys["d1"]
	_, _, err := l.OpenAK(d1, add, nil, seal(t, a.keys["p1"], d1.Bundle(), AKContextBytes(a.id, Hash{2}, nil),
		AKPayload{AK: ak(0)}))
	wantRule(t, err, ErrEnvelope, "AK-3")
	if !errors.Is(err, crypto.ErrWrongContext) {
		t.Fatalf("cause dropped: %v", err)
	}
	p, err := cbor.Marshal(AKPayload{AK: ak(0)})
	ok0(t, err)
	i := bytes.Index(p, []byte{0x58, 0x20})
	if i < 0 {
		t.Fatal("setup")
	}
	long := append(append(append([]byte{}, p[:i]...), 0x59, 0x00, 0x20), p[i+2:]...)
	env, err := crypto.SCSeal(a.keys["p1"], d1.Bundle(), AKContextBytes(a.id, add, nil), long)
	ok0(t, err)
	_, _, err = l.OpenAK(d1, add, nil, env)
	wantRule(t, err, ErrEnvelope, "AK-3")
}

// TestChainGuards: LV-2 for an entry that repeats the last seq with the right prev, a served list that goes back
// within the copy, an empty served list for a one-entry copy, and LV-7 for a value after the first map key.
func TestChainGuards(t *testing.T) {
	a := newAcct(t, 2200)
	a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}, "d0")
	l := a.replay()
	h := a.entries[1].Hash()
	again := a.draft(1, &h, TypeAddCredential, AddCredentialBody{CredentialID: []byte{2}, Name: nameCT}).Sign(a.keys["d0"])
	wantAt(t, l.Append(again), ErrChain, "LV-2", 1)
	wantAt(t, l.Sync([]*Entry{a.entries[0], a.entries[0]}), ErrChain, "LV-2", 0)
	one := newAcct(t, 2210).replay()
	wantRule(t, one.Sync(nil), ErrRollback, "FR-2")
	// A text after the first element of a list, and a key after the first map entry (Go maps have no order: 199
	// keys are valid and one is not, so a walk that stops after the first entry misses it unless it comes first).
	body, err := cbor.Marshal([]string{"a", "e\u0301"})
	ok0(t, err)
	_, err = checkText(&Entry{Type: "x", Body: body})
	wantRule(t, err, ErrMalformed, "LV-7")
	m := map[string]string{"e\u0301": "a"}
	for i := range 199 {
		m[string(rune('a'+i%26))+string(rune('a'+i/26))] = "a"
	}
	body, err = cbor.Marshal(m)
	ok0(t, err)
	_, err = checkText(&Entry{Type: "x", Body: body})
	wantRule(t, err, ErrMalformed, "LV-7")
}

// withExtra returns a body as a map with an additional key that sorts after every known key: the strict decoder
// fills every field and then reports the unknown key.
func withExtra(t *testing.T, body any) map[string]any {
	return withKey(t, body, "zzzzzzzzzzzzzzzzzzzzzzzzzzzz", uint64(1))
}

// withKey returns a body as a map with one more key.
func withKey(t *testing.T, body any, key string, value any) map[string]any {
	t.Helper()
	b, err := cbor.Marshal(body)
	ok0(t, err)
	var m map[string]any
	ok0(t, cbor.Unmarshal(b, &m))
	m[key] = value
	return m
}

// sortedIDs returns the ids in ascending order.
func sortedIDs(ids ...ID) []ID {
	out := append([]ID{}, ids...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if compareID(out[j], out[i]) < 0 {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// TestVaultGuards: vault rules on entries that pass every other check.
func TestVaultGuards(t *testing.T) {
	w := sharedVault(t)
	alice, bob, carol, dave := w.accts["alice"], w.accts["bob"], w.accts["carol"], w.accts["dave"]
	v := w.vault()
	n := uint64(len(w.entries))
	// Bodies with an extra key.
	wantAt(t, v.Append(w.draft(TypeGrant, withExtra(t, w.grantBody("dave", RoleRead, 0)), "alice")), ErrMalformed, "LV-3", n)
	wantAt(t, v.Append(w.draft(TypeSetRole, withExtra(t, VaultSetRoleBody{Principal: bob.id, Role: RoleAdmin}), "alice")),
		ErrMalformed, "LV-3", n)
	envs := func() []EnvelopeRef {
		var out []EnvelopeRef
		for _, id := range sortedIDs(bob.id, carol.id) {
			out = append(out, EnvelopeRef{Principal: id})
		}
		return out
	}
	rot := func(epoch uint64, refs []EnvelopeRef) VaultRotateBody {
		return VaultRotateBody{Epoch: epoch, TKCommit: TKCommit(w.log.ID, epoch, ak(byte(epoch))), Envelopes: refs}
	}
	wantAt(t, v.Append(w.draft(TypeRotate, withExtra(t, rot(1, envs())), "alice")), ErrMalformed, "LV-3", n)
	// VL-5: the epoch is exactly the next one; no envelope beyond the principals.
	wantAt(t, v.Append(w.draft(TypeRotate, rot(2, envs()), "alice")), ErrMalformed, "VL-5", n)
	wantAt(t, v.Append(w.draft(TypeRotate, rot(0, envs()), "alice")), ErrMalformed, "VL-5", n)
	extra := append(envs(), EnvelopeRef{Principal: ID{0xff, 0xff}})
	wantAt(t, v.Append(w.draft(TypeRotate, rot(1, extra), "alice")), ErrMalformed, "VL-5", n)
	// The sole admin may set herself to admin (VL-4: an admin remains).
	ok0(t, v.Append(w.draft(TypeSetRole, VaultSetRoleBody{Principal: alice.id, Role: RoleAdmin}, "alice")))
	w.entries = v.Entries()
	// After a rotate, a grant must carry the current epoch.
	w.add(TypeRotate, rot(1, envs()), "alice")
	v = w.vault()
	if got, _ := v.EnvelopeFor(uint64(len(w.entries)-1), sortedIDs(bob.id, carol.id)[1]); got != (Hash{}) {
		t.Fatal("setup: envelope hashes are zero here")
	}
	if _, ok := v.EnvelopeFor(uint64(len(w.entries)-1), sortedIDs(bob.id, carol.id)[1]); !ok {
		t.Fatal("second envelope of a rotate not found")
	}
	if _, ok := v.EnvelopeFor(v.Len()+5, bob.id); ok {
		t.Fatal("EnvelopeFor beyond the copy")
	}
	wantAt(t, v.Append(w.draft(TypeGrant, w.grantBody("dave", RoleRead, 0), "alice")), ErrMalformed, "VL-3",
		uint64(len(w.entries)))
	g := w.add(TypeGrant, w.grantBody("dave", RoleRead, 1), "alice")
	v = w.vault()
	if p, _ := v.Principal(dave.id); p.Bundle == nil || p.Bundle.Kid() != dave.identity().Kid() {
		t.Fatal("grant bundle not recorded", g.Seq)
	}
	// VL-1: the owner names another account with the signer's genesis kid.
	w2 := newWorld(t, KindVault, "alice", "bob")
	ref := AccountRef{Account: w2.accts["bob"].id, Genesis: w2.accts["alice"].idents[0].Kid()}
	e := w2.draft(TypeGenesis, VaultGenesisBody{Vault: w2.log.ID, Owner: Owner{Account: &ref}, Kind: VaultShared,
		TKCommit: TKCommit(w2.log.ID, 0, ak(0))}, "alice")
	wantAt(t, NewVaultLog(w2.log.ID, w2.dir).Append(e), ErrUnauthorised, "VL-1", 0)
	// A seq-0 entry of another type with a genesis body.
	r := w2.accts["alice"].ref()
	e = w2.draft(TypeAnchor, VaultGenesisBody{Vault: w2.log.ID, Owner: Owner{Account: &r}, Kind: VaultShared,
		TKCommit: TKCommit(w2.log.ID, 0, ak(0))}, "alice")
	wantAt(t, NewVaultLog(w2.log.ID, w2.dir).Append(e), ErrMalformed, "LV-3", 0)
	// VaultLog.Sync reports an unanchored object; Access reports the epoch.
	acc := NewAccess(w.dir)
	acc.AddVault(v)
	if ep, err := acc.VaultEpoch(w.log.ID, v.Head()); err != nil || ep != 1 {
		t.Fatal("VaultEpoch", ep, err)
	}
	pre := w.rotateAccount("alice")
	w.entries = append(w.entries, w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, pre))
	wantRule(t, NewVaultLog(w.log.ID, w.dir).Sync(w.entries), ErrAnchorPending, "AN-1")
}

// TestTKPayloadGuards: a grant envelope with too few TKs for its epoch range, with a first epoch beyond the entry's,
// or with a payload that decodes but is not canonical, is refused (TK-3).
func TestTKPayloadGuards(t *testing.T) {
	w := newWorld(t, KindVault, "alice", "dave")
	alice, dave := w.accts["alice"], w.accts["dave"]
	w.vaultGenesis("alice", VaultShared)
	vid := w.log.ID
	w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(vid, 1, ak(1)), Envelopes: []EnvelopeRef{}}, "alice")
	w.add(TypeRotate, VaultRotateBody{Epoch: 2, TKCommit: TKCommit(vid, 2, ak(2)), Envelopes: []EnvelopeRef{}}, "alice")
	ctx := TKContextBytes(vid, 2, dave.id)
	short := seal(t, alice.identity(), dave.identity().Bundle(), ctx, TKPayload{First: 0, TKs: [][]byte{ak(0), ak(1)}})
	p, err := cbor.Marshal(TKPayload{First: 0, TKs: [][]byte{ak(0), ak(1), ak(2)}})
	ok0(t, err)
	i := bytes.Index(p, []byte{0x58, 0x20})
	long := append(append(append([]byte{}, p[:i]...), 0x59, 0x00, 0x20), p[i+2:]...)
	nonCanon, err := crypto.SCSeal(alice.identity(), dave.identity().Bundle(), ctx, long)
	ok0(t, err)
	// A first epoch beyond the entry's whose list length matches the wrapped difference: epoch − First = 2 − (2⁶⁴ − 1)
	// wraps to 3, so four TKs pass the length check; only the order check of First and epoch refuses it.
	wrapped := seal(t, alice.identity(), dave.identity().Bundle(), ctx,
		TKPayload{First: math.MaxUint64, TKs: [][]byte{ak(0), ak(1), ak(2), ak(3)}})
	for name, env := range map[string][]byte{"short": short, "non-canonical": nonCanon, "wrapped first": wrapped} {
		t.Run(name, func(t *testing.T) {
			saved := w.entries
			g := w.grantBody("dave", RoleRead, 2)
			g.Envelope = HashOf(env)
			grant := w.add(TypeGrant, g, "alice")
			_, err := w.vault().OpenTK(dave.identity(), dave.id, grant.Hash(), env)
			wantAt(t, err, ErrEnvelope, "TK-3", grant.Seq)
			w.entries = saved
		})
	}
}

// TestDropRightsGuards: promoting a principal to admin, or a principal demoting itself, does not clear its open
// AN-1 obligations; the usable head stays before them.
func TestDropRightsGuards(t *testing.T) {
	w := sharedVault(t)
	bob := w.accts["bob"]
	w.add(TypeSetRole, VaultSetRoleBody{Principal: bob.id, Role: RoleAdmin}, "alice")
	pre := w.rotateAccount("bob")
	stale := w.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre)
	w.entries = append(w.entries, stale)
	w.add(TypeSetRole, VaultSetRoleBody{Principal: bob.id, Role: RoleAdmin}, "alice")
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	if v.Head().Seq != stale.Seq-1 {
		t.Fatal("promotion cleared the obligation", v.Head())
	}
	w.entries = append(w.entries, w.draftAt(TypeSetRole, VaultSetRoleBody{Principal: bob.id, Role: RoleWrite}, "bob", 0, pre))
	v, err = ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	if v.Head().Seq != stale.Seq-1 {
		t.Fatal("self-demotion cleared the obligation", v.Head())
	}
}

// TestObligationsPerAccount: an anchor by one account does not clear another account's obligation, whatever the
// numbers of their account-log positions.
func TestObligationsPerAccount(t *testing.T) {
	w := sharedVault(t)
	bob := w.accts["bob"]
	w.add(TypeSetRole, VaultSetRoleBody{Principal: bob.id, Role: RoleAdmin}, "alice")
	pre := w.rotateAccount("alice") // alice's rotate is at seq 3 of her log
	w.entries = append(w.entries, w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, pre))
	for i := range 3 {
		bob.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{byte(i)}, Name: nameCT}, "d0")
	}
	w.refresh()
	w.add(TypeAnchor, AnchorBody{}, "bob") // bob's ref is at seq 3 of his log
	_, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
}

// TestSignerGuards: more signer elements than signatures is LV-3; every signature of a multi-signer entry is
// verified; a directory pins an account whose log it already holds.
func TestSignerGuards(t *testing.T) {
	w := sharedVault(t)
	v := w.vault()
	e := w.draft(TypeAnchor, AnchorBody{}, "alice")
	bob := w.accts["bob"]
	signers := []Signer{e.Signers[0], {Account: bob.id, Ref: bob.head()}}
	if compareID(signers[1].Account, signers[0].Account) < 0 {
		signers[0], signers[1] = signers[1], signers[0]
	}
	e.Signers = signers
	wantAt(t, v.Append(e.WithSigs(nil).Sign(w.accts["alice"].identity())), ErrMalformed, "LV-3", e.Seq)

	o := sharedOrg(t)
	org := o.org()
	q := o.quorum(TypeAnchor, AnchorBody{}, 9, "alice", "bob")
	other := o.quorum(TypeAnchor, AnchorBody{}, 10, "alice", "bob") // the same signers over another core
	sigs := append([]SignerSig{}, q.Sigs...)
	last := len(sigs) - 1
	sigs[last] = other.Sigs[last]
	if err := org.Append(q.WithSigs(sigs)); err == nil {
		t.Fatal("forged second signature accepted")
	}

	d := NewDirectory()
	a := newAcct(t, 2300)
	ok0(t, d.AddAccount(a.replay()))
	ok0(t, d.PinAccount(a.ref()))
	if !d.Pinned(a.id) {
		t.Fatal("pin of a stored account not recorded")
	}
}

// TestOrgGuards: org rules on entries that pass every other check.
func TestOrgGuards(t *testing.T) {
	w := sharedOrg(t)
	alice, bob, carol, dave, eve := w.accts["alice"], w.accts["bob"], w.accts["carol"], w.accts["dave"], w.accts["eve"]
	o := w.org()
	n := uint64(len(w.entries))
	wantAt(t, o.Append(w.draft(TypeAddMember, withExtra(t, AddMemberBody{Member: eve.ref(), Role: OrgMember}), "alice")),
		ErrMalformed, "LV-3", n)
	wantAt(t, o.Append(w.quorum(TypeSetRole, withExtra(t, OrgSetRoleBody{Member: carol.id, Role: OrgAdmin}), 5, "alice")),
		ErrMalformed, "LV-3", n)
	wantAt(t, o.Append(w.draft(TypeSetGroup, withExtra(t, SetGroupBody{Group: ID{0x62}, Members: []ID{carol.id},
		Managers: []ID{}}), "alice")), ErrMalformed, "LV-3", n)
	// An invalid role without a proposal (a plain entry by an admin).
	wantAt(t, o.Append(w.draft(TypeSetRole, OrgSetRoleBody{Member: carol.id, Role: "boss"}, "alice")), ErrMalformed, "LV-3", n)
	// The sole owner may set herself to owner (OL-2: an owner remains).
	ok0(t, o.Append(w.quorum(TypeSetRole, OrgSetRoleBody{Member: alice.id, Role: OrgOwner}, 6, "alice")))
	w.entries = o.Entries()

	// Members are sorted.
	ms := o.Members()
	for i := 1; i < len(ms); i++ {
		if compareID(ms[i-1].Ref.Account, ms[i].Ref.Account) >= 0 {
			t.Fatal("members not sorted")
		}
	}
	// OL-4: carol was added by bob; without the owner pinned she is not anchored. A group set by bob whose member
	// dave alice added: without bob pinned the group is not anchored.
	all := func(except ID) func(ID) bool { return func(id ID) bool { return id != except } }
	wantRule(t, o.Anchored(carol.id, all(alice.id)), ErrUnauthorised, "OL-4")
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x63}, Members: []ID{dave.id}, Managers: []ID{}}, "bob")
	o = w.org()
	ok0(t, o.GroupAnchored(ID{0x63}, all(carol.id)))
	wantRule(t, o.GroupAnchored(ID{0x63}, all(bob.id)), ErrUnauthorised, "OL-4")

	// SR-3: alice signs at a later account position, then at an earlier one.
	alice.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{1}, Name: nameCT}, "d0")
	w.refresh()
	w.add(TypeAnchor, AnchorBody{}, "alice")
	o = w.org()
	old := alice.entries[len(alice.entries)-2].Ref()
	wantAt(t, o.Append(w.draftAt(TypeAnchor, AnchorBody{}, "alice", 0, old)), ErrStaleIdentity, "SR-3", uint64(len(w.entries)))

	// Genesis: another type, threshold 0, an owner account other than the signer with the signer's genesis kid.
	w2 := newWorld(t, KindOrg, "alice", "bob")
	gen := func(typ string, b OrgGenesisBody) error {
		return NewOrgLog(w2.log.ID, w2.dir).Append(w2.draft(typ, b, "alice"))
	}
	good := OrgGenesisBody{Org: w2.log.ID, Owner: w2.accts["alice"].ref(), Threshold: 1}
	wantAt(t, gen(TypeAnchor, good), ErrMalformed, "LV-3", 0)
	zero := good
	zero.Threshold = 0
	wantAt(t, gen(TypeGenesis, zero), ErrMalformed, "OL-2", 0)
	other := good
	other.Owner = AccountRef{Account: w2.accts["bob"].id, Genesis: w2.accts["alice"].idents[0].Kid()}
	wantAt(t, gen(TypeGenesis, other), ErrUnauthorised, "OL-1", 0)
}

// TestOrgSelfRemovalKeepsObligation: an admin that removes itself keeps its open AN-1 obligations (the usable head
// stays before them).
func TestOrgSelfRemovalKeepsObligation(t *testing.T) {
	w := sharedOrg(t)
	bob := w.accts["bob"]
	pre := w.rotateAccount("bob")
	stale := w.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre)
	w.entries = append(w.entries, stale)
	before, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	// bob (admin) removes himself by quorum, again with the old identity.
	var prev *Hash
	h := w.entries[len(w.entries)-1].Hash()
	prev = &h
	e, err := NewEntry(Draft{Log: w.log, Seq: uint64(len(w.entries)), Prev: prev, Type: TypeRemoveMember,
		Body: RemoveMemberBody{Member: bob.id}, Signers: []Signer{{Account: bob.id, Ref: pre}},
		Proposal: &ProposalRef{ID: ID{8}, Expiry: 99}})
	ok0(t, err)
	w.entries = append(w.entries, SignQuorum(e, bob.idents[0], Signer{Account: bob.id, Ref: pre}))
	o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	if o.Head() != before.Head() {
		t.Fatal("self-removal cleared the obligation", o.Head())
	}
}

// TestPersonalVaultAhead: a personal vault ahead of an older copy of the account log is not pending.
func TestPersonalVaultAhead(t *testing.T) {
	w := newWorld(t, KindVault, "alice")
	alice := w.accts["alice"]
	w.log.ID = alice.pv
	w.vaultGenesis("alice", VaultPersonal)
	old := alice.replay()
	alice.addAuthority("d1", AuthorityDevice, "d0")
	alice.remove("d1", "d0")
	alice.rotate("d0")
	w.refresh()
	w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(alice.pv, 1, ak(1)), Envelopes: []EnvelopeRef{}}, "alice")
	if PersonalRotationPending(old, w.vault()) {
		t.Fatal("a vault ahead of the account copy reported pending")
	}
}

// TestSortedAccessors: credentials, groups and principals are returned sorted (enough of them that map order is never
// sorted by chance).
func TestSortedAccessors(t *testing.T) {
	a := newAcct(t, 2400)
	for i := range 12 {
		a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte{byte(200 - 7*i)}, Name: nameCT}, "d0")
	}
	cs := a.replay().Credentials()
	for i := 1; i < len(cs); i++ {
		if bytes.Compare(cs[i-1].ID, cs[i].ID) >= 0 {
			t.Fatal("credentials not sorted")
		}
	}
	w := sharedVault(t)
	for i := range 9 {
		m := ID{byte(0xf0 - 13*i), 1}
		w.add(TypeGrant, GrantBody{Principal: Principal{Machine: &m}, Bundle: KeyOf(key(2410 + i).Bundle()), Role: RoleRead,
			Envelope: Hash{byte(i)}}, "alice")
	}
	o := sharedOrg(t)
	carol := o.accts["carol"].id
	for i := range 10 {
		o.add(TypeSetGroup, SetGroupBody{Group: ID{byte(0xf0 - 11*i)}, Members: []ID{carol}, Managers: []ID{}}, "alice")
	}
	gs := o.org().Groups()
	for i := 1; i < len(gs); i++ {
		if compareID(gs[i-1].ID, gs[i].ID) >= 0 {
			t.Fatal("groups not sorted")
		}
	}
	ps := w.vault().Principals()
	if len(ps) < 12 {
		t.Fatal("setup", len(ps))
	}
	for i := 1; i < len(ps); i++ {
		if compareID(ps[i-1].ID, ps[i].ID) >= 0 {
			t.Fatal("principals not sorted")
		}
	}
}
