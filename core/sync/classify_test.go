package sync_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// vaultEntryTypes reads from the source of core/logs the entry types that VaultLog.checkTypeAllowed names: what a vault
// log takes after its genesis.
func vaultEntryTypes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../logs/*.go")
	ok(t, err)
	values, named := map[string]string{}, []string{}
	for _, f := range files {
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		ok(t, err)
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for i, v := range n.Values {
					if l, isLit := v.(*ast.BasicLit); isLit && l.Kind == token.STRING {
						values[n.Names[i].Name], err = strconv.Unquote(l.Value)
						ok(t, err)
					}
				}
			case *ast.FuncDecl:
				if n.Name.Name == "checkTypeAllowed" {
					ast.Inspect(n, func(n ast.Node) bool {
						if c, isCase := n.(*ast.CaseClause); isCase {
							for _, x := range c.List {
								named = append(named, x.(*ast.Ident).Name)
							}
						}
						return true
					})
				}
			}
			return true
		})
	}
	var out []string
	for _, n := range named {
		out = append(out, values[n])
	}
	slices.Sort(out)
	return out
}

// TestVaultEntryRemoves (04 HD-3): every entry type of the vault log has an explicit line that says whether it takes
// write from an account or releases it, which stands in for that account's anchor. A new type without a line fails
// here; core/logs has the same test for its own tables (TestVaultEntryClassification).
func TestVaultEntryRemoves(t *testing.T) {
	o := newOffice(t)
	a, v, bob := o.a, o.vault, acct(o.bob)
	head, err := a.e.SyncOrg(o.w.ctx, o.org.Org)
	ok(t, err)
	orgRef := head.Head()
	add := func(typ string, body any) {
		t.Helper()
		l := a.d.Log()
		entries := a.e.VaultLog(v).Entries()
		last := entries[len(entries)-1]
		prev := last.Hash()
		e, err := logs.NewEntry(logs.Draft{Log: vaultID(v), Seq: last.Seq + 1, Prev: &prev, Type: typ, Body: body,
			OrgRef: &orgRef, Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}}})
		ok(t, err)
		ok(t, a.e.AppendVault(o.w.ctx, v, []*logs.Entry{e.Sign(a.d.Identity())}))
	}
	a.grant(t, v, logs.RoleWrite, o.bob)
	add(logs.TypeSetRole, logs.VaultSetRoleBody{Principal: bob, Role: logs.RoleRead, Head: a.lastHead(v)})
	add(logs.TypeSetRole, logs.VaultSetRoleBody{Principal: bob, Role: logs.RoleWrite})
	add(logs.TypeAnchor, logs.AnchorBody{})
	add(logs.TypeAnchor, logs.VaultAnchorBody{Release: []logs.ID{bob}, Head: a.lastHead(v)})
	add(logs.TypeBreakGlass, logs.BreakGlassBody{Responder: o.carol.d.Log().Ref(), Role: logs.RoleRead, Wait: 3600, Duration: 3600})
	add(logs.TypeEndBreakGlass, logs.EndBreakGlassBody{Responder: acct(o.carol)})
	add(logs.TypeResolveFork, logs.VaultResolveForkBody{Abandoned: logs.LogRef{Seq: 1, Hash: logs.Hash{1}},
		Head: a.lastHead(v)})
	ok(t, a.e.RotateVault(o.w.ctx, a.d, v))
	add(logs.TypeRevoke, logs.RevokeBody{Principal: bob, Head: a.lastHead(v)})

	lines := map[string][]bool{ // per type, the entries above in their order
		logs.TypeGrant:         {false},
		logs.TypeSetRole:       {true, false},
		logs.TypeAnchor:        {false, true},
		logs.TypeBreakGlass:    {false},
		logs.TypeEndBreakGlass: {false},
		logs.TypeResolveFork:   {false},
		logs.TypeRotate:        {false},
		logs.TypeRevoke:        {true},
	}
	if got, types := slices.Sorted(maps.Keys(lines)), vaultEntryTypes(t); !slices.Equal(got, types) {
		t.Fatalf("lines for %q, entry types %q", got, types)
	}
	l := a.e.VaultLog(v)
	got := map[string][]bool{}
	for _, e := range l.Entries()[1:] {
		got[e.Type] = append(got[e.Type], sync.Removes(l, e, bob))
	}
	if !maps.EqualFunc(got, lines, slices.Equal[[]bool]) {
		t.Fatalf("removes %v, want %v", got, lines)
	}
}
