package logs

import (
	"reflect"
	"slices"
	"testing"
)

// memory is what a walk over an original and its copy found: the paths whose memory both use, and the paths at which
// the original holds nothing, so that the walk proves nothing about them.
type memory struct {
	shared, empty map[string]bool
	seen          map[string]bool // paths with a value in at least one place
}

// compareMemory walks an original and its copy in step. A shared pointer, map, slice or interface is reported at its
// path and not followed.
func compareMemory(a, b reflect.Value) memory {
	m := memory{shared: map[string]bool{}, empty: map[string]bool{}, seen: map[string]bool{}}
	m.walk(a, b, "")
	for p := range m.seen {
		delete(m.empty, p)
	}
	return m
}

func (m *memory) walk(a, b reflect.Value, path string) {
	switch a.Kind() {
	case reflect.Struct:
		for i := range a.NumField() {
			f := a.Type().Field(i)
			p := path + "." + f.Name
			if f.Anonymous {
				p = path
			}
			m.walk(a.Field(i), b.Field(i), p)
		}
	case reflect.Array:
		for i := range a.Len() {
			m.walk(a.Index(i), b.Index(i), path)
		}
	case reflect.Interface:
		if m.holds(!a.IsNil(), path) {
			m.shared[path] = true // whatever it holds: no log has an interface that it changes
		}
	case reflect.Pointer:
		if m.holds(!a.IsNil(), path) && !m.shares(a, b, path) {
			m.walk(a.Elem(), b.Elem(), path)
		}
	case reflect.Slice:
		if m.holds(a.Len() > 0, path) && !m.shares(a, b, path) {
			for i := range a.Len() {
				m.walk(a.Index(i), b.Index(i), path+"[]")
			}
		}
	case reflect.Map:
		if m.holds(a.Len() > 0, path) && !m.shares(a, b, path) {
			for _, k := range a.MapKeys() {
				m.walk(a.MapIndex(k), b.MapIndex(k), path+"[]")
			}
		}
	}
}

func (m *memory) holds(some bool, path string) bool {
	if some {
		m.seen[path] = true
	} else {
		m.empty[path] = true
	}
	return some
}

func (m *memory) shares(a, b reflect.Value, path string) bool {
	if a.Pointer() == b.Pointer() {
		m.shared[path] = true
		return true
	}
	return false
}

func paths(m map[string]bool) []string {
	var out []string
	for p := range m {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// checkClone compares a log with its clone: equal, and only the named paths, whose values never change after
// validation, use the same memory. A field that is empty in the log is an error too, except the named ones: a new
// field of a log needs a value here, and Clone a line for it.
func checkClone(t *testing.T, l, c any, shared, empty []string) {
	t.Helper()
	if !reflect.DeepEqual(l, c) {
		t.Fatal("the clone differs")
	}
	m := compareMemory(reflect.ValueOf(l).Elem(), reflect.ValueOf(c).Elem())
	slices.Sort(shared)
	if got := paths(m.shared); !slices.Equal(got, shared) {
		t.Errorf("shared memory:\n got %q\nwant %q", got, shared)
	}
	if got := paths(m.empty); !slices.Equal(got, empty) {
		t.Errorf("no value to compare: %q, want %q", got, empty)
	}
}

// checkIndependent appends entries to c, the clone of l, and compares: l stays what it was, and c becomes the log that
// a replay of all entries gives.
func checkIndependent[L any](t *testing.T, l, c, before L, add func(L) error, replay func() L) {
	t.Helper()
	ok0(t, add(c))
	if !reflect.DeepEqual(l, before) {
		t.Fatal("the original changed with its clone")
	}
	if !reflect.DeepEqual(c, replay()) {
		t.Fatal("the clone is not the log of its entries")
	}
}

func TestCloneAccount(t *testing.T) {
	a := newAcct(t, 700)
	for _, k := range []AuthorityKind{AuthorityDevice, AuthorityPasskey, AuthorityRecovery, AuthorityEmergency} {
		a.addAuthority(string(k), k, "d0")
	}
	a.add(TypeAddCredential, AddCredentialBody{CredentialID: []byte("c1"), Name: nameCT}, "d0")
	l, before := a.replay(), a.replay()
	c := l.Clone()
	checkClone(t, l, c, []string{".entries[]", ".epochs[].Identity", ".auth[].Bundle.B", ".auth[].Bind",
		".auth[].CredentialID", ".auth[].Name", ".auth[].Synced", ".auth[].Set", ".auth[].Index", ".auth[].Emergency",
		".creds[].ID", ".creds[].Name"}, nil)
	n := len(a.entries)
	a.add(TypeRemoveCredential, RemoveCredentialBody{CredentialID: []byte("c1")}, "d0")
	a.remove(string(AuthorityDevice), "d0")
	a.rotate("d0")
	checkIndependent(t, l, c, before, func(l *AccountLog) error { return l.appendAll(a.entries[n:]) }, a.replay)
}

func TestCloneVault(t *testing.T) {
	_, w := orgVault(t)
	temp := w.grantBody("carol", RoleRead, 0)
	temp.Until, temp.Request = 3600, &Hash{0x51}
	w.entries = append(w.entries, w.timed(TypeGrant, temp, "bob", 10))
	m := ID{0xee}
	w.add(TypeGrant, GrantBody{Principal: Principal{Machine: &m}, Bundle: KeyOf(key(77).Bundle()), Role: RoleRead,
		Envelope: Hash{1}, Via: []ID{{1}}}, "bob")
	w.add(TypeBreakGlass, w.setup("dave", RoleRead, 3600, 3600), "bob")
	w.add(TypeAnchor, VaultAnchorBody{Release: []ID{w.accts["carol"].id}, Head: named(1, 1)}, "bob")
	w.rotateAccount("bob") // his entries wait for his anchor (AN-1)
	n := len(w.entries)
	replay := func() *VaultLog {
		v, err := ReplayVault(w.log.ID, w.dir, w.entries)
		if n == len(w.entries) {
			wantRule(t, err, ErrAnchorPending, "AN-1")
		} else {
			ok0(t, err)
		}
		return v
	}
	l, before := replay(), replay()
	c := l.Clone()
	checkClone(t, l, c, []string{".entries[]", ".signers.res", ".genesis.Owner.Org", ".principals[].Principal.Account",
		".principals[].Principal.Machine", ".principals[].Bundle", ".senders[]"}, []string{".genesis.Owner.Account"})
	w.add(TypeAnchor, AnchorBody{}, "bob")
	w.add(TypeEndBreakGlass, EndBreakGlassBody{Responder: w.accts["dave"].id}, "bob")
	w.add(TypeSetRole, VaultSetRoleBody{Principal: w.accts["carol"].id, Role: RoleWrite}, "bob")
	w.add(TypeRevoke, RevokeBody{Principal: m, Head: named(1, 1)}, "bob")
	w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(w.log.ID, 1, ak(1)),
		Envelopes: []EnvelopeRef{{Principal: w.accts["carol"].id}}, Head: named(2, 1)}, "bob")
	w.add(TypeRevoke, RevokeBody{Principal: w.accts["carol"].id, Head: named(2, 1)}, "bob")
	w.add(TypeRotate, VaultRotateBody{Epoch: 2, TKCommit: TKCommit(w.log.ID, 2, ak(2)), Envelopes: []EnvelopeRef{},
		Head: named(2, 1)}, "bob")
	temp = w.grantBody("carol", RoleRead, 2)
	temp.Until, temp.Request = 3600, &Hash{0x52}
	w.entries = append(w.entries, w.timed(TypeGrant, temp, "bob", 10))
	checkIndependent(t, l, c, before, func(l *VaultLog) error { return l.appendAll(w.entries[n:]) }, replay)
}

func TestCloneOrg(t *testing.T) {
	w := sharedOrg(t)
	pid := byte(9)
	quorum := func(typ string, body any, names ...string) {
		pid++
		w.entries = append(w.entries, w.quorum(typ, body, pid, names...))
	}
	quorum(TypeSetPolicy, DefaultPolicy().Body(), "alice")
	w.rotateAccount("alice")
	n := len(w.entries)
	replay := func() *OrgLog {
		o, err := ReplayOrg(w.log.ID, w.dir, w.entries)
		if n == len(w.entries) {
			wantRule(t, err, ErrAnchorPending, "AN-1")
		} else {
			ok0(t, err)
		}
		return o
	}
	l, before := replay(), replay()
	c := l.Clone()
	checkClone(t, l, c, []string{".entries[]", ".signers.res", ".members[].AddedBy", ".groups[][].v", ".policies[].v"}, nil)
	carol, dave := w.accts["carol"].id, w.accts["dave"].id
	w.add(TypeAnchor, AnchorBody{}, "alice")
	w.add(TypeRemoveMember, RemoveMemberBody{Member: dave}, "bob")
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x61}, Members: []ID{carol}, Managers: []ID{carol}}, "carol")
	w.add(TypeSetGroup, SetGroupBody{Group: ID{0x62}, Members: []ID{carol}, Managers: []ID{}}, "bob")
	quorum(TypeSetRole, OrgSetRoleBody{Member: carol, Role: OrgAdmin}, "alice")
	quorum(TypeSetThreshold, SetThresholdBody{Threshold: 2}, "alice")
	quorum(TypeSetPolicy, DefaultPolicy().Body(), "alice", "bob")
	w.add(TypeAddMember, AddMemberBody{Member: w.accts["dave"].ref(), Role: OrgMember}, "bob")
	checkIndependent(t, l, c, before, func(l *OrgLog) error {
		for _, e := range w.entries[n:] {
			if err := l.Append(e); err != nil {
				return err
			}
		}
		return nil
	}, replay)
}
