package mobile

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/api.golden")

// Golden test of the gomobile exports (testing strategy 9, AP 3.1): every exported constant, type, field, function
// and method of the package with its signature, in a stable order. gobind binds exactly these; a change of the
// surface changes testdata/api.golden in the same commit (go test -run API -update ./mobile). The test also checks
// that every exported signature and field uses only types gobind translates, so that nothing is silently left
// out of the Java and Objective-C bindings, and that nothing on the surface hands out all items.

const apiGolden = "testdata/api.golden"

// bindable are the builtin types gobind translates (besides []byte, pointers to exported structs of the package
// and exported interfaces of the package).
var bindable = map[string]bool{"bool": true, "int": true, "int32": true, "int64": true, "float64": true,
	"string": true, "error": true}

type api struct {
	fset    *token.FileSet
	lines   []string
	structs map[string]bool
	ifaces  map[string]bool
	errs    []string
}

func parseAPI(t *testing.T) *api {
	t.Helper()
	a := &api{fset: token.NewFileSet(), structs: map[string]bool{}, ifaces: map[string]bool{}}
	files, err := filepath.Glob("*.go")
	must(t, err)
	var decls []ast.Decl
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		if strings.HasPrefix(f, "gobco") {
			continue // the helpers of gobco's instrumented copy (make condcov)
		}
		af, err := parser.ParseFile(a.fset, f, nil, 0)
		must(t, err)
		decls = append(decls, af.Decls...)
	}
	for _, d := range decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.TYPE {
			continue
		}
		for _, s := range g.Specs {
			ts := s.(*ast.TypeSpec)
			switch ts.Type.(type) {
			case *ast.StructType:
				a.structs[ts.Name.Name] = true
			case *ast.InterfaceType:
				a.ifaces[ts.Name.Name] = true
			}
		}
	}
	for _, d := range decls {
		a.decl(d)
	}
	slices.Sort(a.lines)
	return a
}

func (a *api) expr(e ast.Expr) string {
	var b strings.Builder
	_ = printer.Fprint(&b, a.fset, e)
	return b.String()
}

func (a *api) decl(d ast.Decl) {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if !d.Name.IsExported() {
			return
		}
		name := d.Name.Name
		if d.Recv != nil {
			recv := a.expr(d.Recv.List[0].Type)
			if !ast.IsExported(strings.TrimPrefix(recv, "*")) {
				return
			}
			name = "(" + recv + ")." + name
		}
		a.lines = append(a.lines, "func "+name+a.signature(name, d.Type))
	case *ast.GenDecl:
		for _, s := range d.Specs {
			a.spec(d.Tok, s)
		}
	}
}

func (a *api) spec(tok token.Token, s ast.Spec) {
	switch s := s.(type) {
	case *ast.ValueSpec:
		for i, n := range s.Names {
			if !n.IsExported() {
				continue
			}
			if tok == token.VAR {
				a.errs = append(a.errs, "exported variable "+n.Name)
			}
			a.lines = append(a.lines, fmt.Sprintf("%s %s = %s", tok, n.Name, a.expr(s.Values[i])))
		}
	case *ast.TypeSpec:
		if !s.Name.IsExported() {
			return
		}
		switch ty := s.Type.(type) {
		case *ast.StructType:
			fields := []string{}
			for _, f := range ty.Fields.List {
				for _, n := range f.Names {
					if !n.IsExported() {
						continue
					}
					a.check(s.Name.Name+"."+n.Name, f.Type, false)
					fields = append(fields, n.Name+" "+a.expr(f.Type))
				}
			}
			a.lines = append(a.lines, "type "+s.Name.Name+" struct {"+strings.Join(fields, "; ")+"}")
		case *ast.InterfaceType:
			for _, m := range ty.Methods.List {
				name := s.Name.Name + "." + m.Names[0].Name
				a.lines = append(a.lines, "interface "+name+a.signature(name, m.Type.(*ast.FuncType)))
			}
		default:
			a.errs = append(a.errs, "type "+s.Name.Name+" is neither a struct nor an interface")
		}
	}
}

// signature renders a function type and checks it: bindable parameters, at most one result besides a final
// error.
func (a *api) signature(name string, ft *ast.FuncType) string {
	var in, out []string
	for _, p := range ft.Params.List {
		n := max(len(p.Names), 1)
		for range n {
			a.check(name, p.Type, false)
			in = append(in, a.expr(p.Type))
		}
	}
	if ft.Results != nil {
		for i, r := range ft.Results.List {
			a.check(name, r.Type, true)
			out = append(out, a.expr(r.Type))
			if a.expr(r.Type) == "error" && i != len(ft.Results.List)-1 {
				a.errs = append(a.errs, name+": error is not the last result")
			}
		}
	}
	if len(out) > 2 || (len(out) == 2 && out[1] != "error") {
		a.errs = append(a.errs, name+": more than one result besides an error")
	}
	return "(" + strings.Join(in, ", ") + ") (" + strings.Join(out, ", ") + ")"
}

func (a *api) check(where string, e ast.Expr, result bool) {
	s := a.expr(e)
	switch {
	case bindable[s], s == "[]byte":
	case strings.HasPrefix(s, "*") && a.structs[s[1:]] && ast.IsExported(s[1:]):
	case a.ifaces[s] && ast.IsExported(s):
	default:
		a.errs = append(a.errs, fmt.Sprintf("%s: type %s is not bindable", where, s))
	}
}

func TestAPIGolden(t *testing.T) {
	a := parseAPI(t)
	if len(a.errs) > 0 {
		t.Fatalf("the surface is not bindable:\n%s", strings.Join(a.errs, "\n"))
	}
	got := "# gomobile surface of package mobile (go test -run API -update ./mobile)\n" +
		strings.Join(a.lines, "\n") + "\n"
	if *update {
		must(t, os.MkdirAll(filepath.Dir(apiGolden), 0o755))
		must(t, os.WriteFile(apiGolden, []byte(got), 0o644)) //nolint:gosec // G306: a test fixture
	}
	want, err := os.ReadFile(apiGolden)
	must(t, err)
	if string(want) != got {
		t.Fatalf("the gomobile surface changed; review it and run go test -run API -update ./mobile\n--- got\n%s", got)
	}
	for _, l := range a.lines {
		low := strings.ToLower(l)
		if strings.Contains(low, "export") || strings.Contains(low, "allitems") || strings.Contains(low, "dump") {
			t.Fatalf("%s looks like a bulk export", l)
		}
	}
}

// TestAPICheckerRejects checks the checker itself on declarations gobind cannot translate.
func TestAPICheckerRejects(t *testing.T) {
	src := `package x
type S struct{ L []string; M map[string]int; ok int }
type I interface{ F(ctx context.Context) error }
type N int
var V = 1
func F() (error, int) { return nil, 0 }
func G() (int, int, error) { return 0, 0, nil }
func H(s S) []S { return nil }
func (s *s) Hidden() {}
`
	a := &api{fset: token.NewFileSet(), structs: map[string]bool{"S": true}, ifaces: map[string]bool{"I": true}}
	f, err := parser.ParseFile(a.fset, "x.go", src, 0)
	must(t, err)
	for _, d := range f.Decls {
		a.decl(d)
	}
	want := []string{
		"S.L: type []string is not bindable",
		"S.M: type map[string]int is not bindable",
		"I.F: type context.Context is not bindable",
		"type N is neither a struct nor an interface",
		"exported variable V",
		"F: error is not the last result",
		"F: more than one result besides an error",
		"G: more than one result besides an error",
		"H: type S is not bindable",
		"H: type []S is not bindable",
	}
	for _, w := range want {
		if !slices.Contains(a.errs, w) {
			t.Fatalf("checker misses %q; got %v", w, a.errs)
		}
	}
}
