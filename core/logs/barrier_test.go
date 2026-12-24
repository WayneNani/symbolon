package logs

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
)

func named(seq uint64, b byte) HeadBinding { return BindHead(HeadRef{Seq: seq, Hash: Hash{b}}) }

// barrierVault: alice creates a shared vault, bob is admin, carol and dave write.
func barrierVault(t *testing.T) *world {
	w := newWorld(t, KindVault, "alice", "bob", "carol", "dave")
	w.vaultGenesis("alice", VaultShared)
	w.add(TypeGrant, w.grantBody("bob", RoleAdmin, 0), "alice")
	w.add(TypeGrant, w.grantBody("carol", RoleWrite, 0), "alice")
	w.add(TypeGrant, w.grantBody("dave", RoleWrite, 0), "alice")
	return w
}

// barrierEntry drafts the next entry of a kind that VL-11 names, with the field head as given.
func (w *world) barrierEntry(kind string, h HeadBinding) *Entry {
	w.t.Helper()
	carol := w.accts["carol"].id
	switch kind {
	case TypeRevoke:
		return w.draft(TypeRevoke, RevokeBody{Principal: carol, Head: h}, "alice")
	case TypeSetRole:
		return w.draft(TypeSetRole, VaultSetRoleBody{Principal: carol, Role: RoleRead, Head: h}, "alice")
	case TypeResolveFork:
		return w.draft(TypeResolveFork, VaultResolveForkBody{
			Abandoned: LogRef{Seq: uint64(len(w.entries)), Hash: Hash{9}}, Head: h}, "alice")
	case TypeAnchor:
		return w.draft(TypeAnchor, VaultAnchorBody{Release: []ID{carol}, Head: h}, "alice")
	default:
		return w.rotateEntry("alice", h)
	}
}

// rotateEntry drafts a rotate with an envelope reference for every other active principal.
func (w *world) rotateEntry(name string, h HeadBinding) *Entry {
	w.t.Helper()
	v, _ := ReplayVault(w.log.ID, w.dir, w.entries)
	refs := []EnvelopeRef{}
	for _, p := range v.Active() {
		if p.ID != w.accts[name].id {
			refs = append(refs, EnvelopeRef{Principal: p.ID})
		}
	}
	ep := v.LastEpoch() + 1
	return w.draft(TypeRotate, VaultRotateBody{Epoch: ep, TKCommit: TKCommit(w.log.ID, ep, ak(byte(ep))),
		Envelopes: refs, Head: h}, name)
}

// refused checks that the log refuses e under a rule with ErrMalformed and is unchanged by it.
func refused(t *testing.T, v *VaultLog, e *Entry, rule string) {
	t.Helper()
	before := v.Clone()
	wantRule(t, v.Append(e), ErrMalformed, rule)
	if !reflect.DeepEqual(v, before) {
		t.Fatal("a refused entry changed the copy")
	}
}

var barrierKinds = []string{TypeRevoke, TypeRotate, TypeSetRole, TypeResolveFork, TypeAnchor}

// TestRule_VL11_Kinds: each kind of entry that ends a right, starts an epoch or releases heads carries head in version
// 3, a head or null; without it version 3 is refused (VL-11), and head under an earlier version is refused (EV-2).
func TestRule_VL11_Kinds(t *testing.T) {
	for _, kind := range barrierKinds {
		t.Run(kind, func(t *testing.T) {
			w := barrierVault(t)
			for _, h := range []HeadBinding{NoHead(), named(0, 1), named(7, 1)} {
				e := w.barrierEntry(kind, h)
				if e.V != 3 {
					t.Fatalf("written version %d", e.V)
				}
				back, err := Decode(e.Encode())
				ok0(t, err)
				v := w.vault()
				ok0(t, v.Append(back))
				if got := v.Barriers(); !slices.Equal(got, []Barrier{{Seq: 4, Head: h}}) {
					t.Fatalf("barriers %+v", got)
				}
				refused(t, w.vault(), w.relabel(e, 2, "alice"), "EV-2")
				refused(t, w.vault(), w.relabel(e, 1, "alice"), "EV-2")
			}
			old := w.barrierEntry(kind, HeadBinding{})
			if old.V != BaseVersion {
				t.Fatalf("an entry without head has version %d", old.V)
			}
			refused(t, w.vault(), w.relabel(old, 3, "alice"), "VL-11")
			for _, v := range []uint64{1, 2} { // the formats before head stay valid (VL-12)
				l := w.vault()
				ok0(t, l.Append(w.relabel(old, v, "alice")))
				if len(l.Barriers()) != 0 {
					t.Fatal("a barrier without head")
				}
			}
			w.entries = append(w.entries, w.rotateEntry("alice", NoHead()))
			for _, v := range []uint64{1, 2} { // but not once a barrier stands, also one that names the empty chain
				refused(t, w.vault(), w.relabel(w.barrierEntry(kind, HeadBinding{}), v, "alice"), "VL-12")
			}
		})
	}
}

// TestRule_VL11_OtherEntries: every other entry carries no head: a role that may write, an anchor without a release
// (VL-11), any entry of a personal vault, and entries whose body does not know the key (LV-3).
func TestRule_VL11_OtherEntries(t *testing.T) {
	w := barrierVault(t)
	carol := w.accts["carol"].id
	for _, h := range []HeadBinding{NoHead(), named(0, 1)} {
		for _, r := range []Role{RoleWrite, RoleAdmin} {
			refused(t, w.vault(), w.draft(TypeSetRole, VaultSetRoleBody{Principal: carol, Role: r, Head: h}, "alice"), "VL-11")
		}
		refused(t, w.vault(), w.draft(TypeAnchor, VaultAnchorBody{Head: h}, "alice"), "VL-11")
	}
	refused(t, w.vault(), w.draft(TypeGrant, withKey(t, w.grantBody("dave", RoleRead, 0), "head", nil), "alice"), "LV-3")
	// Without head they are valid in every version (EV-1), before and after a barrier.
	for range 2 {
		for _, e := range []*Entry{w.draft(TypeAnchor, VaultAnchorBody{}, "alice"),
			w.draft(TypeSetRole, VaultSetRoleBody{Principal: carol, Role: RoleAdmin}, "alice")} {
			for _, v := range []uint64{1, 2, 3} {
				ok0(t, w.vault().Append(w.relabel(e, v, "alice")))
			}
		}
		w.entries = append(w.entries, w.rotateEntry("alice", named(3, 1)))
	}

	p := newWorld(t, KindVault, "alice")
	p.log.ID = p.accts["alice"].pv
	p.vaultGenesis("alice", VaultPersonal)
	for _, h := range []HeadBinding{NoHead(), named(0, 1)} {
		refused(t, p.vault(), p.rotateEntry("alice", h), "VL-11")
		refused(t, p.vault(), p.draft(TypeAnchor, VaultAnchorBody{Head: h}, "alice"), "VL-11")
	}
	for _, v := range []uint64{1, 2, 3} {
		l := p.vault()
		ok0(t, l.Append(p.relabel(p.rotateEntry("alice", HeadBinding{}), v, "alice")))
		if len(l.Barriers()) != 0 {
			t.Fatal("a barrier in a personal vault")
		}
	}

	o, s := orgVault(t) // a vault for secrets is no personal one
	r := o.org().Ref()
	s.entries = nil
	s.add(TypeGenesis, VaultGenesisBody{Vault: s.log.ID, Owner: Owner{Org: &r}, Kind: VaultSecrets}, "alice")
	ok0(t, s.vault().Append(s.rotateEntry("alice", NoHead())))
	refused(t, s.vault(), s.relabel(s.rotateEntry("alice", HeadBinding{}), 3, "alice"), "VL-11")
}

// TestRule_VL11_OtherLogs: org and account logs have no heads, their entries of the same types do not know the key.
func TestRule_VL11_OtherLogs(t *testing.T) {
	w := sharedOrg(t)
	bob := w.accts["bob"].id
	anchor := w.draft(TypeAnchor, VaultAnchorBody{Head: NoHead()}, "alice")
	role := w.quorum(TypeSetRole, withKey(t, OrgSetRoleBody{Member: bob, Role: OrgMember}, "head", nil), 9, "alice")
	fork := w.quorum(TypeResolveFork, VaultResolveForkBody{Abandoned: LogRef{Seq: 1}, Head: named(1, 1)}, 9, "alice")
	unsigned := w.draft(TypeResolveFork, VaultResolveForkBody{Abandoned: LogRef{Seq: 1}, Head: named(1, 1)}, "alice")
	for _, e := range []*Entry{anchor, role, fork, unsigned} {
		if e.V != BaseVersion {
			t.Fatalf("%s: version %d", e.Type, e.V)
		}
		wantRule(t, w.org().Append(e), ErrMalformed, "LV-3")
	}
	a := newAcct(t, 700)
	a.addAuthority("r1", AuthorityRecovery, "d0")
	e := a.next(TypeResolveFork, VaultResolveForkBody{Abandoned: LogRef{Seq: 2, Hash: Hash{9}}, Head: NoHead()})
	wantRule(t, a.replay().Append(e.Sign(a.keys["r1"])), ErrMalformed, "LV-3")
}

// headModel says independently of the implementation whether an entry that VL-11 names may follow the earlier ones:
// it compares with every earlier entry, not with the last one, and counts the empty chain as the head −1.
func headModel(earlier []HeadBinding, h HeadBinding, v uint64) bool {
	number := func(b HeadBinding) (int, Hash) {
		if r, ok := b.Head(); ok {
			return int(r.Seq), r.Hash
		}
		return -1, Hash{}
	}
	for _, b := range earlier {
		if b.IsZero() {
			continue
		}
		if h.IsZero() {
			return false // VL-12
		}
		n, nh := number(h)
		m, mh := number(b)
		if n < m || n == m && nh != mh {
			return false
		}
	}
	return h.IsZero() == (v < 3)
}

// TestModel_VaultHeads appends every sequence of up to three rotations with every state of the field and compares the
// log with headModel.
func TestModel_VaultHeads(t *testing.T) {
	type step struct {
		h HeadBinding
		v uint64
	}
	steps := []step{{HeadBinding{}, 1}, {HeadBinding{}, 3}, {NoHead(), 3}, {named(0, 1), 3}, {named(0, 2), 3},
		{named(1, 1), 3}, {named(2, 1), 3}}
	w := newWorld(t, KindVault, "alice")
	w.vaultGenesis("alice", VaultShared)
	var walk func(l *VaultLog, earlier []HeadBinding)
	walk = func(l *VaultLog, earlier []HeadBinding) {
		if len(earlier) == 3 {
			return
		}
		for _, s := range steps {
			c := l.Clone()
			e := w.relabel(w.rotateEntry("alice", s.h), s.v, "alice")
			err := c.Append(e)
			if want := headModel(earlier, s.h, s.v); (err == nil) != want {
				t.Fatalf("after %+v: %+v v%d: %v, model %v", earlier, s.h, s.v, err, want)
			}
			if err != nil {
				wantRule(t, err, ErrMalformed, "")
				continue
			}
			next := append(slices.Clone(earlier), s.h)
			var want []Barrier
			for i, h := range next {
				if !h.IsZero() {
					want = append(want, Barrier{Seq: uint64(i) + 1, Head: h})
				}
			}
			if got := c.Barriers(); !slices.Equal(got, want) {
				t.Fatalf("barriers %+v, want %+v", got, want)
			}
			w.entries = append(w.entries, e)
			walk(c, next)
			w.entries = w.entries[:len(w.entries)-1]
		}
	}
	walk(w.vault(), nil)
}

// TestRule_VL11_AllKindsCount: the last named head is that of the last barrier of any kind, also across entries that
// are none.
func TestRule_VL11_AllKindsCount(t *testing.T) {
	for _, kind := range barrierKinds {
		w := barrierVault(t)
		w.entries = append(w.entries, w.barrierEntry(kind, named(5, 1)))
		w.add(TypeAnchor, VaultAnchorBody{}, "bob")
		for _, h := range []HeadBinding{NoHead(), named(4, 1), named(5, 2)} {
			refused(t, w.vault(), w.rotateEntry("alice", h), "VL-11")
		}
		for _, h := range []HeadBinding{named(5, 1), named(6, 2)} {
			ok0(t, w.vault().Append(w.rotateEntry("alice", h)))
		}
	}
}

// TestRule_VL11_NullAfterZeroHash: null is not the head 0 with a hash of zeros, which an admin can name.
func TestRule_VL11_NullAfterZeroHash(t *testing.T) {
	w := barrierVault(t)
	w.entries = append(w.entries, w.rotateEntry("alice", named(0, 0)))
	refused(t, w.vault(), w.rotateEntry("alice", NoHead()), "VL-11")
}

// TestBarriersUsable (04 HD-11, AN-1): an entry that waits for an anchor is no barrier yet, nor is one after it; the
// rules of the log count it already. The result is the caller's.
func TestBarriersUsable(t *testing.T) {
	w := barrierVault(t)
	w.entries = append(w.entries, w.rotateEntry("alice", named(1, 1)))
	pre := w.rotateAccount("bob")
	bob := w.accts["bob"].id
	stale := w.draftAt(TypeSetRole, VaultSetRoleBody{Principal: w.accts["dave"].id, Role: RoleRead, Head: named(2, 2)},
		"bob", 0, pre)
	w.entries = append(w.entries, stale)
	w.entries = append(w.entries, w.rotateEntry("alice", named(3, 3)))
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	if got := v.Barriers(); !slices.Equal(got, []Barrier{{4, named(1, 1)}}) {
		t.Fatalf("barriers of a waiting log %+v", got)
	}
	refused(t, v, w.rotateEntry("alice", named(2, 2)), "VL-11")
	w.entries = append(w.entries, w.draft(TypeRevoke, RevokeBody{Principal: bob, Head: named(3, 3)}, "alice"))
	v = w.vault()
	want := []Barrier{{4, named(1, 1)}, {5, named(2, 2)}, {6, named(3, 3)}, {7, named(3, 3)}}
	got := v.Barriers()
	if !slices.Equal(got, want) {
		t.Fatalf("barriers %+v", got)
	}
	got[0].Seq = 99
	if !slices.Equal(v.Barriers(), want) {
		t.Fatal("the caller changed the log")
	}
}

// TestClosingPositionBarrier (04 HD-10): from the first usable barrier on no closing head is asked for.
func TestClosingPositionBarrier(t *testing.T) {
	for _, kind := range barrierKinds {
		w := barrierVault(t)
		w.entries = append(w.entries, w.rotateEntry("alice", HeadBinding{}))
		if got := w.vault().ClosingPosition(); got != 4 {
			t.Fatalf("closing position %d", got)
		}
		w.entries = append(w.entries, w.barrierEntry(kind, NoHead()))
		w.add(TypeAnchor, VaultAnchorBody{}, "bob")
		if got := w.vault().ClosingPosition(); got != 0 {
			t.Fatalf("%s: closing position %d with a barrier", kind, got)
		}
	}
}

// TestResolveForkWithHead (VL-10, FR-8): a resolve-fork with head resolves a fork like one without.
func TestResolveForkWithHead(t *testing.T) {
	w, a := forkVault(t)
	for _, h := range []HeadBinding{{}, NoHead(), named(2, 1)} {
		t.Run(fmt.Sprintf("%+v", h), func(t *testing.T) {
			b := w.branch(func() {
				w.add(TypeResolveFork, VaultResolveForkBody{Abandoned: a[3].Ref(), Head: h}, "alice")
				w.entries = append(w.entries, w.draft(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id, Head: h}, "alice"))
				w.entries = append(w.entries, w.rotateEntry("alice", h))
			})
			v := w.replayVault(b)
			fk, forked, err := v.Fork(a)
			ok0(t, err)
			if !forked {
				t.Fatal("no fork")
			}
			r, err := v.Resolve(fk)
			ok0(t, err)
			if r.Resolve != b[3].Ref() || r.Abandoned != a[3].Ref() {
				t.Fatalf("resolution %+v", r)
			}
		})
	}
	// VL-10 is checked with head too.
	bad := w.draft(TypeResolveFork, VaultResolveForkBody{Abandoned: LogRef{Hash: Hash{1}}, Head: NoHead()}, "alice")
	refused(t, w.replayVault(w.entries), bad, "VL-10")
}

// TestBoundHead (04 SY-10): the field head of every kind of entry that has it, and nothing of any other entry.
func TestBoundHead(t *testing.T) {
	w := barrierVault(t)
	for _, kind := range barrierKinds {
		for _, h := range []HeadBinding{{}, NoHead(), named(2, 1)} {
			if got := BoundHead(w.barrierEntry(kind, h)); got != h {
				t.Errorf("%s: %+v, want %+v", kind, got, h)
			}
		}
	}
	for _, e := range slices.Concat(w.entries, w.accts["bob"].entries) {
		if got := BoundHead(e); got != (HeadBinding{}) {
			t.Errorf("%s: %+v", e.Type, got)
		}
	}
	o := newWorld(t, KindOrg, "alice")
	o.add(TypeGenesis, OrgGenesisBody{Org: o.log.ID, Owner: o.accts["alice"].ref(), Threshold: 1}, "alice")
	if got := BoundHead(o.add(TypeAnchor, AnchorBody{}, "alice")); got != (HeadBinding{}) {
		t.Errorf("org log: %+v", got)
	}
}

// TestWholeLog (04 HD-12): the copy uses the entries that wait for an anchor; the log itself still does not.
func TestWholeLog(t *testing.T) {
	w := barrierVault(t)
	carol := w.accts["carol"].id
	pre := w.rotateAccount("bob")
	w.entries = append(w.entries,
		w.draftAt(TypeSetRole, VaultSetRoleBody{Principal: carol, Role: RoleRead, Head: named(2, 2)}, "bob", 0, pre))
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	last := w.entries[len(w.entries)-1].Ref()
	c := v.Whole()
	if role, err := c.RoleAt(carol, last); err != nil || role != RoleRead || c.Head() != last || c.Pending() != nil {
		t.Fatalf("whole log: carol %q (%v) at %v, %v", role, err, c.Head(), c.Pending())
	}
	if got := c.Barriers(); !slices.Equal(got, []Barrier{{last.Seq, named(2, 2)}}) {
		t.Fatalf("barriers %+v", got)
	}
	if _, err := v.RoleAt(carol, last); err == nil || v.Pending() == nil || len(v.Barriers()) != 0 {
		t.Fatal("the log itself uses the waiting entry")
	}
}
