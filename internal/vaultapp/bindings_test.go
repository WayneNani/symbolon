package vaultapp

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

var update = flag.Bool("update", false, "rewrite the golden files of the binding surface")

// Golden tests of the binding surface (testing strategy 9): the exported methods of Bindings, their signatures and
// the JSON shape of every type that crosses the bridge. A change to the surface changes testdata/bindings.golden
// and the method list the UI reads (ui/src/backend/desktop-methods.json) in the same commit; `go test -update`
// rewrites both.

const (
	goldenFile  = "testdata/bindings.golden"
	methodsFile = "../../ui/src/backend/desktop-methods.json"
	// policyKeysFile lists the policy settings (logs.PolicyKeys); a UI test requires a label for each.
	policyKeysFile = "../../ui/src/backend/policy-keys.json"
	// valuesFile lists the fixed values that the UI and the Android app know by hand; a test of each compares its lists.
	valuesFile = "../../ui/src/backend/values.json"
)

// surface renders the method list with signatures and the JSON shapes of the types they use.
func surface() (string, []string) {
	var b strings.Builder
	t := reflect.TypeFor[*Bindings]()
	var names []string
	types := map[reflect.Type]bool{}
	b.WriteString("# methods\n")
	for i := range t.NumMethod() {
		m := t.Method(i)
		names = append(names, m.Name)
		var in, out []string
		for j := 1; j < m.Type.NumIn(); j++ {
			in = append(in, typeName(m.Type.In(j)))
			collect(m.Type.In(j), types)
		}
		for j := range m.Type.NumOut() {
			out = append(out, typeName(m.Type.Out(j)))
			collect(m.Type.Out(j), types)
		}
		fmt.Fprintf(&b, "%s(%s) (%s)\n", m.Name, strings.Join(in, ", "), strings.Join(out, ", "))
	}
	var shapes []string
	for ty := range types {
		shapes = append(shapes, fmt.Sprintf("%s %s", ty.Name(), shape(ty)))
	}
	sort.Strings(shapes)
	b.WriteString("\n# shapes (JSON field: type; * = null allowed)\n")
	for _, s := range shapes {
		b.WriteString(s + "\n")
	}
	return b.String(), names
}

func typeName(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Pointer:
		return "*" + typeName(t.Elem())
	case reflect.Slice:
		return "[]" + typeName(t.Elem())
	}
	return t.Name()
}

// collect gathers the struct types reachable from t.
func collect(t reflect.Type, seen map[reflect.Type]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	if seen[t] {
		return
	}
	seen[t] = true
	for i := range t.NumField() {
		collect(t.Field(i).Type, seen)
	}
}

// shape renders a struct as its JSON fields in declaration order.
func shape(t reflect.Type) string {
	var fs []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		fs = append(fs, tag+": "+jsonType(f.Type))
	}
	return "{" + strings.Join(fs, ", ") + "}"
}

func jsonType(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Pointer:
		return "*" + jsonType(t.Elem())
	case reflect.Slice:
		return "[]" + jsonType(t.Elem())
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "bool"
	case reflect.Int, reflect.Int64, reflect.Uint64:
		return "number"
	}
	return t.Name()
}

func TestBindingSurfaceGolden(t *testing.T) {
	got, names := surface()
	methods, err := json.MarshalIndent(names, "", "  ")
	must(t, err)
	methods = append(methods, '\n')
	if *update {
		must(t, os.MkdirAll(filepath.Dir(goldenFile), 0o755))
		must(t, os.WriteFile(goldenFile, []byte(got), 0o644))
		must(t, os.WriteFile(methodsFile, methods, 0o644))
	}
	want, err := os.ReadFile(goldenFile)
	must(t, err)
	if string(want) != got {
		t.Fatalf("the binding surface changed; review it and run go test -update\n--- got\n%s", got)
	}
	ui, err := os.ReadFile(methodsFile)
	must(t, err)
	if !bytes.Equal(ui, methods) {
		t.Fatalf("%s is out of date; run go test -update", methodsFile)
	}
	// No method of the surface hands out more than one secret value: nothing returns all items with values. ExportData writes
	// them into a file, after the key store asked for the user, and returns none (TestExportData).
	for _, n := range names {
		if n == "ExportData" {
			continue
		}
		if strings.Contains(strings.ToLower(n), "export") || strings.Contains(strings.ToLower(n), "all") {
			t.Fatalf("method %s looks like a bulk export", n)
		}
	}
}

// TestPolicyKeysFile keeps the list of policy settings that the UI labels in step with the table in core/logs (13 QR-5).
func TestPolicyKeysFile(t *testing.T) {
	want, err := json.MarshalIndent(logs.PolicyKeys(), "", "  ")
	must(t, err)
	want = append(want, '\n')
	if *update {
		must(t, os.WriteFile(policyKeysFile, want, 0o644))
	}
	got, err := os.ReadFile(policyKeysFile)
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date; run go test -update", policyKeysFile)
	}
}

// constants returns the values of the string constants of the package in dir that match selects, sorted.
func constants(t *testing.T, dir string, match func(name string, typ ast.Expr) bool) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	must(t, err)
	var out []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		must(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok || len(spec.Values) != 1 || !match(spec.Names[0].Name, spec.Type) {
				return true
			}
			if lit, ok := spec.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				v, err := strconv.Unquote(lit.Value)
				must(t, err)
				out = append(out, v)
			}
			return true
		})
	}
	slices.Sort(out)
	return out
}

// TestValuesFile keeps the error codes, alert kinds and field kinds that the UI and the Android app know in step with the
// constants here and in core/items.
func TestValuesFile(t *testing.T) {
	prefix := func(p string) func(string, ast.Expr) bool {
		return func(name string, _ ast.Expr) bool { return strings.HasPrefix(name, p) }
	}
	want, err := json.MarshalIndent(map[string][]string{
		"errorCodes": constants(t, ".", func(_ string, typ ast.Expr) bool {
			id, ok := typ.(*ast.Ident)
			return ok && id.Name == "Code"
		}),
		"alertKinds":  constants(t, ".", prefix("alert")),
		"fieldKinds":  constants(t, "../../core/items", prefix("Kind")),
		"signInKinds": constants(t, "../../core/items", prefix("SignIn")),
	}, "", "  ")
	must(t, err)
	want = append(want, '\n')
	if *update {
		must(t, os.WriteFile(valuesFile, want, 0o644))
	}
	got, err := os.ReadFile(valuesFile)
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date; run go test -update", valuesFile)
	}
}

// TestJSONHasNoNullArrays checks that list fields are arrays, never null, in real results (the UI iterates them).
func TestJSONHasNoNullArrays(t *testing.T) {
	_, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	ov, err := x.b.GetOverview()
	must(t, err)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	h, err := x.b.GetHistory(d.ID)
	must(t, err)
	r, err := x.b.GetSecurityReport()
	must(t, err)
	st, err := x.b.GetSyncStatus()
	must(t, err)
	trash, err := x.b.ListTrash()
	must(t, err)
	diff, err := x.b.GetDiff(d.ID, 0, 0)
	must(t, err)
	for _, v := range []any{d, ov, list, h, r, st, trash, diff} {
		b, err := json.Marshal(v)
		must(t, err)
		var generic any
		must(t, json.Unmarshal(b, &generic))
		checkArrays(t, reflect.TypeOf(v), generic)
	}
}

// checkArrays walks a decoded JSON value along its Go type and fails on a null where the type is a slice.
func checkArrays(t *testing.T, ty reflect.Type, v any) {
	t.Helper()
	for ty.Kind() == reflect.Pointer {
		if v == nil {
			return
		}
		ty = ty.Elem()
	}
	switch ty.Kind() {
	case reflect.Slice:
		arr, ok := v.([]any)
		if !ok {
			t.Fatalf("%s is %v, not an array", ty, v)
		}
		for _, e := range arr {
			checkArrays(t, ty.Elem(), e)
		}
	case reflect.Struct:
		obj, _ := v.(map[string]any)
		for i := range ty.NumField() {
			f := ty.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if fv, ok := obj[name]; ok {
				checkArrays(t, f.Type, fv)
			}
		}
	}
}
