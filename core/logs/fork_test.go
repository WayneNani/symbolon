package logs

import (
	"slices"
	"testing"
)

// branch builds entries on top of the world's current entries and returns them; the world keeps its entries.
func (w *world) branch(build func()) []*Entry {
	w.t.Helper()
	saved := w.entries
	w.entries = slices.Clone(saved)
	build()
	out := w.entries
	w.entries = saved
	return out
}

// rotateBy appends a vault rotate signed by name with an envelope reference for every other active principal.
func (w *world) rotateBy(name string) *Entry {
	w.t.Helper()
	v, _ := ReplayVault(w.log.ID, w.dir, w.entries)
	refs := []EnvelopeRef{}
	for _, p := range v.Active() {
		if p.ID != w.accts[name].id {
			refs = append(refs, EnvelopeRef{Principal: p.ID})
		}
	}
	ep := v.LastEpoch() + 1
	return w.add(TypeRotate, VaultRotateBody{Epoch: ep, TKCommit: TKCommit(w.log.ID, ep, ak(byte(ep))),
		Envelopes: append([]EnvelopeRef{}, envRefs(refs).sortedBy()...)}, name)
}

func (w *world) resolveBy(abandoned *Entry, name string) *Entry {
	return w.add(TypeResolveFork, ResolveForkBody{Abandoned: abandoned.Ref()}, name)
}

func (w *world) replayVault(entries []*Entry) *VaultLog {
	w.t.Helper()
	v, err := ReplayVault(w.log.ID, w.dir, entries)
	ok0(w.t, err)
	return v
}

// forkVault: the common prefix of a vault fork (alice creates a shared vault, grants bob admin and carol write,
// seq 0…2) and branch A (alice revokes carol at seq 3, rotates, grants eve read).
func forkVault(t *testing.T) (*world, []*Entry) {
	w := newWorld(t, KindVault, "alice", "bob", "carol", "dave", "eve")
	w.vaultGenesis("alice", VaultShared)
	w.add(TypeGrant, w.grantBody("bob", RoleAdmin, 0), "alice")
	w.add(TypeGrant, w.grantBody("carol", RoleWrite, 0), "alice")
	a := w.branch(func() {
		w.add(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id}, "alice")
		w.rotateBy("alice")
		w.add(TypeGrant, w.grantBody("eve", RoleRead, 1), "alice")
		// bob is lowered and raised again: his rights at A's head equal those after f − 1 (not reduced)
		w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts["bob"].id, Role: RoleWrite}, "alice")
		w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts["bob"].id, Role: RoleAdmin}, "alice")
	})
	return w, a
}

// TestVaultFork (03 FR-6, FR-8 (i)…(iv), FR-7 carry-over, VL-10): the fork of branch A against served branches B
// and the conditions under which B resolves it.
func TestVaultFork(t *testing.T) {
	w, a := forkVault(t)
	id := func(n string) ID { return w.accts[n].id }
	copied := a[1:] // a copy that does not start at genesis
	resolved := w.branch(func() {
		w.add(TypeGrant, w.grantBody("dave", RoleRead, 0), "bob")
		w.resolveBy(a[3], "alice")
		w.add(TypeRevoke, RevokeBody{Principal: id("carol")}, "alice")
		w.rotateBy("alice")
	})
	b := w.replayVault(resolved)
	if !b.RotationPending() == (b.Epoch() != 1) {
		t.Fatal("rotation")
	}
	fk, forked, err := b.Fork(copied)
	ok0(t, err)
	if !forked || fk.Seq != 3 || fk.Own[0] != a[3] || len(fk.Own) != 5 || fk.Served != resolved[3] {
		t.Fatalf("fork %+v", fk)
	}
	if !slices.Equal(fk.Reduced, []ID{id("carol")}) || !slices.Equal(fk.OnlyOwn, []ID{id("eve")}) {
		t.Fatalf("reduced %v, only own %v", fk.Reduced, fk.OnlyOwn)
	}
	res, err := b.Resolve(fk)
	ok0(t, err)
	if res.Abandoned != a[3].Ref() || res.Resolve != resolved[4].Ref() {
		t.Fatalf("resolution %+v", res)
	}
	if c := b.Carry(fk); !c.Empty() {
		t.Fatalf("carry after the carry-over: %+v", c)
	}
	// Before the carry-over the resolver carries carol's removal over.
	early := w.replayVault(resolved[:5])
	if c := early.Carry(fk).Roles; len(c) != 1 || c[0].Account != id("carol") || c[0].Role != "" {
		t.Fatalf("carry %+v", c)
	}
	// No fork: the served branch holds the copy.
	if _, forked, err := w.replayVault(a).Fork(copied); err != nil || forked {
		t.Fatal("no fork expected")
	}
	// A fork before the copy cannot be compared.
	_, _, err = b.Fork(a[4:])
	wantRule(t, err, ErrFork, "FR-6")
	// bob is an admin before the fork and on A (lowered and raised again), but B demoted him: he cannot resolve.
	demoted := w.replayVault(w.branch(func() {
		w.add(TypeSetRole, VaultSetRoleBody{Principal: id("bob"), Role: RoleWrite}, "alice")
	}))
	dfk, _, err := demoted.Fork(copied)
	ok0(t, err)
	ok0(t, demoted.CanResolve(dfk, id("alice")))
	wantRule(t, demoted.CanResolve(dfk, id("bob")), ErrFork, "FR-8")
	// dave became an admin on B only: no admin before the fork (ii), so he cannot resolve.
	promoted := w.replayVault(w.branch(func() { w.add(TypeGrant, w.grantBody("dave", RoleAdmin, 0), "bob") }))
	pfk, _, err := promoted.Fork(copied)
	ok0(t, err)
	wantRule(t, promoted.CanResolve(pfk, id("dave")), ErrFork, "FR-8")

	refused := map[string][]*Entry{
		// (i) no resolution, or one that abandons another entry of A.
		"none": w.branch(func() {
			w.add(TypeGrant, w.grantBody("dave", RoleRead, 0), "bob")
			w.add(TypeRevoke, RevokeBody{Principal: id("carol")}, "alice")
			w.rotateBy("alice")
		}),
		"other entry": w.branch(func() {
			w.add(TypeGrant, w.grantBody("dave", RoleRead, 0), "bob")
			w.resolveBy(a[4], "alice")
			w.add(TypeRevoke, RevokeBody{Principal: id("carol")}, "alice")
			w.rotateBy("alice")
		}),
		// (ii) a resolver that holds admin only on B.
		"admin only on B": w.branch(func() {
			w.add(TypeGrant, w.grantBody("dave", RoleAdmin, 0), "bob")
			w.resolveBy(a[3], "dave")
			w.add(TypeRevoke, RevokeBody{Principal: id("carol")}, "dave")
		}),
		// (iv) the removal of carol is not carried over at the rotate, or not at all.
		"no carry at rotate": w.branch(func() {
			w.add(TypeGrant, w.grantBody("dave", RoleRead, 0), "bob")
			w.resolveBy(a[3], "alice")
			w.rotateBy("alice")
			w.add(TypeRevoke, RevokeBody{Principal: id("carol")}, "alice")
		}),
		"no carry": w.branch(func() {
			w.resolveBy(a[3], "bob")
		}),
	}
	for name, entries := range refused {
		t.Run(name, func(t *testing.T) {
			v := w.replayVault(entries)
			fk, _, err := v.Fork(copied)
			ok0(t, err)
			_, err = v.Resolve(fk)
			wantRule(t, err, ErrFork, "FR-8")
		})
	}
	// A carry-over without a rotate yet is checked at the head.
	pending := w.replayVault(w.branch(func() {
		w.resolveBy(a[3], "bob")
		w.add(TypeRevoke, RevokeBody{Principal: id("carol")}, "bob")
	}))
	fk, _, err = pending.Fork(copied)
	ok0(t, err)
	if !slices.Equal(fk.Reduced, []ID{id("carol")}) {
		t.Fatalf("reduced %v", fk.Reduced)
	}
	_, err = pending.Resolve(fk)
	ok0(t, err)
	// OnlyOwn names signers of A without a role on B and accounts A left a role, sorted by id.
	signed := w.branch(func() {
		w.add(TypeAnchor, AnchorBody{}, "bob")
		w.add(TypeSetRole, VaultSetRoleBody{Principal: id("carol"), Role: RoleRead}, "alice")
	})
	revoked := w.replayVault(w.branch(func() {
		w.add(TypeRevoke, RevokeBody{Principal: id("bob")}, "alice")
		w.add(TypeRevoke, RevokeBody{Principal: id("carol")}, "alice")
	}))
	fk, _, err = revoked.Fork(signed)
	ok0(t, err)
	want := []ID{id("bob"), id("carol")}
	slices.SortFunc(want, compareID)
	if !slices.Equal(fk.OnlyOwn, want) {
		t.Fatalf("only own %v", fk.OnlyOwn)
	}
}

// TestVaultForkReducedAdmin (FR-8 (ii), (iii)): A lowers bob to write; bob cannot resolve, and a B on which bob
// signed after the fork point is refused even when alice resolves and carries the change over.
func TestVaultForkReducedAdmin(t *testing.T) {
	w, _ := forkVault(t)
	bob := w.accts["bob"].id
	a := w.branch(func() {
		w.add(TypeSetRole, VaultSetRoleBody{Principal: bob, Role: RoleWrite}, "alice")
	})
	copied := a[2:]
	for name, entries := range map[string][]*Entry{
		"resolved by the reduced admin": w.branch(func() { w.resolveBy(a[3], "bob") }),
		"signed by the reduced admin": w.branch(func() {
			w.add(TypeGrant, w.grantBody("dave", RoleRead, 0), "bob")
			w.resolveBy(a[3], "alice")
			w.add(TypeSetRole, VaultSetRoleBody{Principal: bob, Role: RoleWrite}, "alice")
		}),
	} {
		v := w.replayVault(entries)
		fk, _, err := v.Fork(copied)
		ok0(t, err)
		if !slices.Equal(fk.Reduced, []ID{bob}) {
			t.Fatalf("%s: reduced %v", name, fk.Reduced)
		}
		_, err = v.Resolve(fk)
		wantRule(t, err, ErrFork, "FR-8")
	}
	// B removed bob entirely: more than A's reduction, nothing to carry over, the resolution stands.
	more := w.replayVault(w.branch(func() {
		w.add(TypeRevoke, RevokeBody{Principal: bob}, "alice")
		w.resolveBy(a[3], "alice")
		w.rotateBy("alice")
	}))
	fk0, _, err := more.Fork(copied)
	ok0(t, err)
	if c := more.Carry(fk0); !c.Empty() {
		t.Fatalf("carry %+v", c)
	}
	_, err = more.Resolve(fk0)
	ok0(t, err)
	carried := w.replayVault(w.branch(func() { w.resolveBy(a[3], "alice") }))
	fk, _, _ := carried.Fork(copied)
	if c := carried.Carry(fk).Roles; len(c) != 1 || c[0].Account != bob || c[0].Role != string(RoleWrite) {
		t.Fatalf("carry %+v", c)
	}
	// Before signing: alice may resolve; bob, an admin whose rights A reduced (iii), and carol, a writer (ii), not.
	ok0(t, carried.CanResolve(fk, w.accts["alice"].id))
	wantRule(t, carried.CanResolve(fk, bob), ErrFork, "FR-8")
	wantRule(t, carried.CanResolve(fk, w.accts["carol"].id), ErrFork, "FR-8")
}

// TestVaultForkRollback (FR-6, VL-10): the server rolled the log back to the prefix; a resolution at the abandoned
// seq itself (abandoned.seq = seq) resolves the fork; without it the fork has no served entry and no resolution.
func TestVaultForkRollback(t *testing.T) {
	w, a := forkVault(t)
	rolled := w.replayVault(w.entries)
	fk, forked, err := rolled.Fork(a)
	ok0(t, err)
	if !forked || fk.Seq != 3 || fk.Served != nil {
		t.Fatalf("rollback fork %+v", fk)
	}
	_, err = rolled.Resolve(fk)
	wantRule(t, err, ErrFork, "FR-8")
	resolved := w.replayVault(w.branch(func() {
		w.resolveBy(a[3], "alice")
		w.add(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id}, "alice")
		w.rotateBy("alice")
	}))
	fk, _, err = resolved.Fork(a)
	ok0(t, err)
	if fk.Served == nil || fk.Served.Type != TypeResolveFork {
		t.Fatal("served entry at the fork point")
	}
	_, err = resolved.Resolve(fk)
	ok0(t, err)
}

// TestResolveForkRules (VL-10, OL-8): the body of resolve-fork in vault and org logs.
func TestResolveForkRules(t *testing.T) {
	w, a := forkVault(t)
	cases := map[string]struct {
		body any
		name string
		err  error
		rule string
	}{
		"genesis":         {ResolveForkBody{Abandoned: LogRef{Seq: 0, Hash: Hash{1}}}, "alice", ErrMalformed, "VL-10"},
		"after the entry": {ResolveForkBody{Abandoned: LogRef{Seq: 4, Hash: Hash{1}}}, "alice", ErrMalformed, "VL-10"},
		"own position":    {ResolveForkBody{Abandoned: w.entries[2].Ref()}, "alice", ErrMalformed, "VL-10"},
		"malformed":       {map[string]uint64{"abandoned": 1}, "alice", ErrMalformed, "LV-3"},
		"not an admin":    {ResolveForkBody{Abandoned: a[3].Ref()}, "carol", ErrUnauthorised, "SR-4"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			entries := w.branch(func() { w.add(TypeResolveFork, c.body, c.name) })
			_, err := ReplayVault(w.log.ID, w.dir, entries)
			wantRule(t, err, c.err, c.rule)
		})
	}
	// abandoned.seq = seq and abandoned.seq < seq with another hash are valid.
	ok0(t, w.vaultResolves(w.branch(func() { w.add(TypeResolveFork, ResolveForkBody{Abandoned: a[3].Ref()}, "alice") })))
	ok0(t, w.vaultResolves(w.branch(func() {
		w.add(TypeAnchor, AnchorBody{}, "alice")
		w.add(TypeResolveFork, ResolveForkBody{Abandoned: a[3].Ref()}, "alice")
	})))
	// VL-2: personal vaults have no resolve-fork.
	p := newWorld(t, KindVault, "alice")
	p.log.ID = p.accts["alice"].pv
	p.vaultGenesis("alice", VaultPersonal)
	p.add(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 1, Hash: Hash{1}}}, "alice")
	_, err := ReplayVault(p.log.ID, p.dir, p.entries)
	wantRule(t, err, ErrMalformed, "VL-2")
	// OL-8: a quorum entry in org logs.
	o := sharedOrg(t)
	ab := LogRef{Seq: 5, Hash: Hash{1}}
	plain := o.branch(func() { o.add(TypeResolveFork, ResolveForkBody{Abandoned: ab}, "alice") })
	_, err = ReplayOrg(o.log.ID, o.dir, plain)
	wantRule(t, err, ErrMalformed, "QU-1")
	q := o.branch(func() {
		o.entries = append(o.entries, o.quorum(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 0, Hash: Hash{1}}},
			9, "alice"))
	})
	_, err = ReplayOrg(o.log.ID, o.dir, q)
	wantRule(t, err, ErrMalformed, "OL-8")
	q = o.branch(func() {
		o.entries = append(o.entries, o.quorum(TypeResolveFork, ResolveForkBody{Abandoned: ab}, 9, "alice"))
	})
	_, err = ReplayOrg(o.log.ID, o.dir, q)
	ok0(t, err)
}

func (w *world) vaultResolves(entries []*Entry) error {
	v, err := ReplayVault(w.log.ID, w.dir, entries)
	if err != nil {
		return err
	}
	if !v.RotationPending() {
		return ErrMalformed
	}
	return nil
}

// forkOrg: the prefix of sharedOrg (alice owner, bob admin, carol and dave members, a group) and a branch A on
// which alice removes carol, raises the threshold to 2, makes dave an admin and adds eve.
func forkOrg(t *testing.T) (*world, []*Entry) {
	w := sharedOrg(t)
	a := w.branch(func() {
		w.add(TypeRemoveMember, RemoveMemberBody{Member: w.accts["carol"].id}, "alice")
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["dave"].id,
			Role: OrgAdmin}, 2, "alice"))
		w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, 3, "alice"))
		w.add(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgMember}, "alice")
		w.add(TypeAnchor, AnchorBody{}, "alice")
	})
	return w, a
}

// TestOrgFork (FR-8 for org logs): A's threshold 2 needs two signers authorised on both branches; the removal of
// carol and the threshold are carried over at B's head; eve held a role only on A.
func TestOrgFork(t *testing.T) {
	w, a := forkOrg(t)
	carol := w.accts["carol"].id
	f := a[5]
	resolve := func(pid byte, names ...string) []*Entry {
		return w.branch(func() {
			w.add(TypeAnchor, AnchorBody{}, "bob")
			w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, pid, names...))
			w.add(TypeRemoveMember, RemoveMemberBody{Member: carol}, "alice")
			w.entries = append(w.entries, w.quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, pid+1, "alice"))
		})
	}
	for name, c := range map[string]struct {
		entries []*Entry
		err     error
	}{
		"two signers": {resolve(7, "alice", "bob"), nil},
		"one signer":  {resolve(7, "alice"), ErrFork},
		"no carry": {w.branch(func() {
			w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 7, "alice",
				"bob"))
		}), ErrFork},
	} {
		t.Run(name, func(t *testing.T) {
			o, err := ReplayOrg(w.log.ID, w.dir, c.entries)
			ok0(t, err)
			fk, forked, err := o.Fork(a[3:])
			ok0(t, err)
			if !forked || fk.Seq != 5 {
				t.Fatalf("fork %+v", fk)
			}
			if !slices.Equal(fk.Reduced, []ID{carol}) || !slices.Equal(fk.OnlyOwn, []ID{w.accts["eve"].id}) {
				t.Fatalf("reduced %v, only own %v", fk.Reduced, fk.OnlyOwn)
			}
			_, err = o.Resolve(fk)
			if c.err == nil {
				ok0(t, err)
				return
			}
			wantRule(t, err, c.err, "FR-8")
		})
	}
	o, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
		w.entries = append(w.entries, w.quorum(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 7, "alice"))
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: w.accts["bob"].id,
			Role: OrgMember}, 8, "alice"))
	}))
	ok0(t, err)
	fk, _, _ := o.Fork(a)
	if c := o.Carry(fk); len(c.Roles) != 1 || c.Roles[0].Account != carol || c.Roles[0].Role != "" || c.Threshold != 2 {
		t.Fatalf("carry %+v", c)
	}
	// Before signing: an admin may resolve, carol (reduced by A) not.
	ok0(t, o.CanResolve(fk, w.accts["alice"].id))
	wantRule(t, o.CanResolve(fk, carol), ErrFork, "FR-8")
}

// TestDivergence (FR-6): where a copy leaves a served log, and the forks it cannot compare.
func TestDivergence(t *testing.T) {
	w, a := forkVault(t)
	b := w.branch(func() { w.add(TypeGrant, w.grantBody("dave", RoleRead, 0), "bob") })
	noPrev := *a[4]
	noPrev.Prev = nil
	badPrev := *a[4]
	h := Hash{9}
	badPrev.Prev = &h
	cases := []struct {
		name           string
		copied, served []*Entry
		seq            uint64
		forked         bool
		err            error
	}{
		{"empty copy", nil, b, 0, false, nil},
		{"held", a[:3], b, 0, false, nil},
		{"differs inside", a[2:], b, 3, true, nil},
		{"differs first", a[3:], b[:3], 3, true, nil},
		{"served ends inside", a[1:], a[:4], 4, true, nil},
		{"served ends before the copy", a[4:], b[:3], 4, false, ErrFork},
		{"genesis", b[:1], a, 0, false, ErrFork},
		{"no prev", []*Entry{&noPrev}, a[:4], 4, false, ErrFork},
		{"other prev", []*Entry{&badPrev}, a[:4], 4, false, ErrFork},
		{"chain", a, []*Entry{a[1]}, 0, false, ErrChain},
		{"repeated seq", a, []*Entry{a[0], a[0]}, 0, false, ErrChain},
		{"first differs inside", a[3:], b, 3, true, nil},
	}
	g := *b[0]
	g.Body = []byte{0xa0}
	cases[6].copied = []*Entry{&g}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			seq, forked, err := Divergence(c.copied, c.served)
			if c.err != nil {
				if err == nil {
					t.Fatal("no error")
				}
				wantRule(t, err, c.err, map[bool]string{true: "LV-2", false: "FR-6"}[c.err == ErrChain])
				return
			}
			ok0(t, err)
			if seq != c.seq || forked != c.forked {
				t.Fatalf("got %d %v", seq, forked)
			}
		})
	}
}

// TestDroppableAbandoned (FR-9): only entries of a switched account at positions of its abandoned branch, of types
// that reduce nobody's rights.
func TestDroppableAbandoned(t *testing.T) {
	w, _ := forkVault(t)
	alice := w.accts["alice"]
	own := alice.replay()
	gone := LogRef{Seq: 0, Hash: Hash{1}} // another entry than alice's genesis: an abandoned position
	beyond := LogRef{Seq: 99, Hash: Hash{1}}
	at := func(typ string, body any, name string, ref LogRef) *Entry {
		return w.draftAt(typ, body, name, len(w.accts[name].idents)-1, ref)
	}
	anchor := at(TypeAnchor, AnchorBody{}, "alice", gone)
	rotate := at(TypeRotate, VaultRotateBody{}, "alice", gone)
	grant := at(TypeGrant, GrantBody{}, "alice", gone)
	forkedRef := LogRef{Seq: own.Head().Seq, Hash: Hash{2}}
	onFork := at(TypeAnchor, AnchorBody{}, "alice", forkedRef)
	ahead := at(TypeAnchor, AnchorBody{}, "alice", beyond)
	revoke := at(TypeRevoke, RevokeBody{}, "alice", gone)
	valid := at(TypeAnchor, AnchorBody{}, "alice", alice.head())
	other := at(TypeAnchor, AnchorBody{}, "bob", gone)
	two := *anchor
	two.Signers = append(slices.Clone(anchor.Signers), anchor.Signers[0])
	none := *anchor
	none.Signers = nil
	o := sharedOrg(t)
	o.accts["alice"] = alice
	orgAnchor := o.draftAt(TypeAnchor, AnchorBody{}, "alice", len(alice.idents)-1, gone)
	orgAdd := o.draftAt(TypeAddMember, AddMemberBody{}, "alice", len(alice.idents)-1, gone)
	orgRemove := o.draftAt(TypeRemoveMember, RemoveMemberBody{}, "alice", len(alice.idents)-1, gone)
	for name, c := range map[string]struct {
		suffix []*Entry
		want   bool
	}{
		"re-anchoring":       {[]*Entry{anchor, rotate, grant}, true},
		"on a forked branch": {[]*Entry{onFork}, true},
		"org":                {[]*Entry{orgAnchor, orgAdd}, true},
		"empty":              {nil, false},
		"revoke":             {[]*Entry{anchor, revoke}, false},
		"org removal":        {[]*Entry{orgRemove}, false},
		"valid position":     {[]*Entry{anchor, valid}, false},
		"beyond the head":    {[]*Entry{ahead}, false},
		"other account":      {[]*Entry{other}, false},
		"two signers":        {[]*Entry{&two}, false},
		"no signer":          {[]*Entry{&none}, false},
	} {
		switched := func(id ID) (*AccountLog, bool) { return own, id == own.Account() }
		if got := DroppableAbandoned(c.suffix, switched); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// TestOrgForkSigners (FR-8 (ii) for org logs): A's threshold after f − 1 counts, not a later one of B; signers that
// are owners or admins only on B do not count; more authorised signers than the threshold are fine; a role A
// lowered is carried over with its name.
func TestOrgForkSigners(t *testing.T) {
	w := sharedOrg(t)
	carol, bob := w.accts["carol"].id, w.accts["bob"].id
	a := w.branch(func() { w.add(TypeRemoveMember, RemoveMemberBody{Member: carol}, "alice") })
	f := a[5]
	check := func(name string, entries []*Entry, want error) {
		t.Helper()
		o, err := ReplayOrg(w.log.ID, w.dir, entries)
		ok0(t, err)
		fk, _, err := o.Fork(a)
		ok0(t, err)
		_, err = o.Resolve(fk)
		if want == nil {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return
		}
		wantRule(t, err, want, "FR-8")
	}
	q := func(typ string, body any, pid byte, names ...string) {
		w.entries = append(w.entries, w.quorum(typ, body, pid, names...))
	}
	check("raised later on B", w.branch(func() {
		q(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgAdmin}, 7, "alice")
		q(TypeSetThreshold, SetThresholdBody{Threshold: 2}, 8, "alice")
		q(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 9, "alice", "eve")
		w.add(TypeRemoveMember, RemoveMemberBody{Member: carol}, "alice")
	}), nil)
	check("admin only on B", w.branch(func() {
		q(TypeAddMember, AddMemberBody{Member: w.accts["eve"].ref(), Role: OrgAdmin}, 7, "alice")
		q(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 9, "eve")
		w.add(TypeRemoveMember, RemoveMemberBody{Member: carol}, "eve")
	}), ErrFork)
	check("two signers at threshold 1", w.branch(func() {
		q(TypeResolveFork, ResolveForkBody{Abandoned: f.Ref()}, 9, "alice", "bob")
		w.add(TypeRemoveMember, RemoveMemberBody{Member: carol}, "alice")
	}), nil)
	lowered := w.branch(func() { q(TypeSetRole, OrgSetRoleBody{Member: bob, Role: OrgMember}, 6, "alice") })
	o, err := ReplayOrg(w.log.ID, w.dir, w.branch(func() {
		q(TypeResolveFork, ResolveForkBody{Abandoned: lowered[5].Ref()}, 9, "alice")
	}))
	ok0(t, err)
	fk, _, err := o.Fork(lowered)
	ok0(t, err)
	if !slices.Equal(fk.Reduced, []ID{bob}) {
		t.Fatalf("reduced %v", fk.Reduced)
	}
	if c := o.Carry(fk).Roles; len(c) != 1 || c[0].Account != bob || c[0].Role != string(OrgMember) {
		t.Fatalf("carry %+v", c)
	}
}

// TestForkReducedSorted: the accounts A reduced are listed sorted by id, whatever the order of A's entries.
func TestForkReducedSorted(t *testing.T) {
	w := sharedOrg(t)
	ids := []ID{w.accts["dave"].id, w.accts["carol"].id, w.accts["bob"].id}
	a := w.branch(func() {
		w.add(TypeRemoveMember, RemoveMemberBody{Member: ids[0]}, "alice")
		w.add(TypeRemoveMember, RemoveMemberBody{Member: ids[1]}, "alice")
		w.entries = append(w.entries, w.quorum(TypeSetRole, OrgSetRoleBody{Member: ids[2], Role: OrgMember}, 6, "alice"))
	})
	fk, _, err := w.org().Fork(a)
	ok0(t, err)
	want := slices.Clone(ids)
	slices.SortFunc(want, compareID)
	if !slices.Equal(fk.Reduced, want) {
		t.Fatalf("reduced %v", fk.Reduced)
	}
}
