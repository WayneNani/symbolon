package logs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// vaultEntryTypes returns every entry type that checkTypeAllowed lets into a vault log, and genesis. It tries every
// string constant of this package, so that a type someone adds is found without a list to keep.
func vaultEntryTypes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	ok0(t, err)
	v := NewVaultLog(ID{1}, nil)
	v.genesis = VaultGenesisBody{Kind: VaultShared, Owner: Owner{Org: &OrgRef{}}} // no kind of vault takes more types
	found := map[string]bool{TypeGenesis: true}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		ok0(t, err)
		ast.Inspect(file, func(n ast.Node) bool {
			if l, isLit := n.(*ast.BasicLit); isLit && l.Kind == token.STRING {
				s, err := strconv.Unquote(l.Value)
				ok0(t, err)
				if v.checkTypeAllowed(&Entry{Type: s}) == nil {
					found[s] = true
				}
			}
			return true
		})
	}
	return slices.Sorted(maps.Keys(found))
}

// TestVaultEntryClassification: every entry type of the vault log has an explicit line for each place that treats the
// types differently and lets the ones it does not name pass: closes (VL-11, 04 HD-10), effect (03 FR-8), additions (EV-3) and
// droppableTypes (FR-9). A new type without a line fails here. core/sync has the same test for removes (04 HD-3).
func TestVaultEntryClassification(t *testing.T) {
	_, w := orgVault(t)
	temp := w.grantBody("carol", RoleRead, 0)
	temp.Until = 3600
	w.entries = append(w.entries, w.timed(TypeGrant, temp, "bob", 10))
	setup := w.add(TypeBreakGlass, w.setup("dave", RoleRead, 3600, 3600), "bob").Seq
	v := w.vault()
	carol, dave := w.accts["carol"].id, w.accts["dave"].id
	again := w.grantBody("dave", RoleWrite, 0)
	again.Until = 7200
	read, write := slices.Index(vaultRoles, RoleRead), slices.Index(vaultRoles, RoleWrite)

	type sample struct {
		body   any
		closes bool
		rights map[ID]right  // what effect records of the abandoned branch's rights
		ended  map[ID]uint64 // and of the setups it ended
	}
	lines := map[string]struct {
		added     map[string]uint64 // keys (empty: the type) added after BaseVersion, with their version
		droppable bool
		samples   []sample
	}{
		TypeGenesis: {samples: []sample{{body: VaultGenesisBody{}}}},
		TypeGrant: {added: map[string]uint64{"until": 2, "request": 2}, droppable: true, samples: []sample{
			{body: again, rights: map[ID]right{dave: {rank: write, until: 7200}}, ended: map[ID]uint64{dave: setup}}}},
		TypeSetRole: {added: map[string]uint64{"head": 3}, samples: []sample{
			{body: VaultSetRoleBody{Principal: carol, Role: RoleRead}, closes: true,
				rights: map[ID]right{carol: {rank: read, until: 3600}}},
			{body: VaultSetRoleBody{Principal: carol, Role: RoleRead, Head: NoHead()}, closes: true,
				rights: map[ID]right{carol: {rank: read, until: 3600}}},
			{body: VaultSetRoleBody{Principal: carol, Role: RoleWrite}, rights: map[ID]right{carol: {rank: write, until: 3600}}}}},
		TypeRevoke: {added: map[string]uint64{"head": 3}, samples: []sample{
			{body: RevokeBody{Principal: carol}, closes: true, rights: map[ID]right{carol: {}}},
			{body: RevokeBody{Principal: carol, Head: NoHead()}, closes: true, rights: map[ID]right{carol: {}}}}},
		TypeRotate: {added: map[string]uint64{"head": 3}, droppable: true, samples: []sample{
			{body: VaultRotateBody{Envelopes: []EnvelopeRef{}}, closes: true},
			{body: VaultRotateBody{Envelopes: []EnvelopeRef{}, Head: NoHead()}, closes: true}}},
		TypeAnchor: {added: map[string]uint64{"head": 3}, droppable: true, samples: []sample{{body: VaultAnchorBody{}},
			{body: VaultAnchorBody{Release: []ID{carol}}, closes: true},
			{body: VaultAnchorBody{Release: []ID{carol}, Head: NoHead()}, closes: true}}},
		TypeResolveFork: {added: map[string]uint64{"head": 3}, samples: []sample{
			{body: VaultResolveForkBody{}, closes: true},
			{body: VaultResolveForkBody{Head: NoHead()}, closes: true}}},
		TypeBreakGlass:    {added: map[string]uint64{"": 2}, samples: []sample{{body: BreakGlassBody{}}}},
		TypeEndBreakGlass: {added: map[string]uint64{"": 2}, samples: []sample{{body: EndBreakGlassBody{Responder: dave}, ended: map[ID]uint64{dave: setup}}}},
	}

	types := vaultEntryTypes(t)
	if got := slices.Sorted(maps.Keys(lines)); !slices.Equal(got, types) {
		t.Fatalf("lines for %q, entry types %q", got, types)
	}
	for _, typ := range types {
		line := lines[typ]
		added := map[string]uint64{}
		for _, a := range additions {
			if a.kind == KindVault && a.typ == typ {
				added[a.key] = a.version
			}
		}
		if !maps.Equal(added, line.added) {
			t.Errorf("%s: additions %v, want %v", typ, added, line.added)
		}
		if got := droppableTypes[KindVault][typ]; got != line.droppable {
			t.Errorf("%s: droppable %v", typ, got)
		}
		for i, s := range line.samples {
			e := &Entry{Type: typ, Body: mustMarshal(s.body)}
			if got := closes(e); got != s.closes {
				t.Errorf("%s %d: closes %v", typ, i, got)
			}
			fk := &LogFork{Seq: v.Len(), rights: map[ID]right{}, ended: map[ID]uint64{}}
			want := &LogFork{Seq: v.Len(), rights: map[ID]right{}, ended: map[ID]uint64{}}
			maps.Copy(want.rights, s.rights)
			maps.Copy(want.ended, s.ended)
			v.effect(e, fk)
			if !reflect.DeepEqual(fk, want) {
				t.Errorf("%s %d: effect %+v, want %+v", typ, i, fk, want)
			}
		}
	}
	for _, a := range additions {
		if a.kind == KindVault && !slices.Contains(types, a.typ) {
			t.Errorf("addition for %q, which no vault log takes", a.typ)
		}
	}
}
