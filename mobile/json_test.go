package mobile

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// read decodes a JSON result of the surface.
func read[T any](doc string, err error) (T, error) {
	var v T
	if err != nil {
		return v, err
	}
	return v, json.Unmarshal([]byte(doc), &v)
}

// write encodes a draft for the surface.
func write(draft any) string {
	b, _ := json.Marshal(draft)
	return string(b)
}

func TestJSON(t *testing.T) {
	if s, err := asJSON([]int(nil), nil); err != nil || s != "[]" {
		t.Fatalf("no list: %s %v", s, err)
	}
	if s, err := asJSON([]int{1}, nil); err != nil || s != "[1]" {
		t.Fatalf("list: %s %v", s, err)
	}
	if s, err := asJSON((*int)(nil), nil); err != nil || s != "null" {
		t.Fatalf("nothing: %s %v", s, err)
	}
	if s, err := asJSON([]int{1}, vaultapp.CodeLocked); err != vaultapp.CodeLocked || s != "" {
		t.Fatalf("error: %s %v", s, err)
	}
	if d, err := fromJSON[vaultapp.ItemDraft](` {"title":"a"} `); err != nil || d.Title != "a" {
		t.Fatalf("draft %+v %v", d, err)
	}
	for _, s := range []string{"", "x", `{"title":1}`, `{"title":"a","colour":"red"}`, `{"title":"a"}{}`, `{"title":"a"}x`} {
		d, err := fromJSON[vaultapp.ItemDraft](s)
		wantCode(t, err, vaultapp.CodeInvalid)
		if d.Title != "" {
			t.Fatalf("%q left %+v", s, d)
		}
	}
}

// drafts are the types of fromJSON.
var drafts = []any{vaultapp.AgentSecretView{}, vaultapp.ItemDraft{}, vaultapp.RequestLinkDraft{}, vaultapp.ShareLinkDraft{}}

const samplesFile = "testdata/samples.json"

// TestSamples keeps an example of every JSON document of the surface, by method or draft type: with every field set, then with
// none. The app's SamplesTest decodes them, so that a field renamed on either side fails a test.
func TestSamples(t *testing.T) {
	lines, decoded := []string{}, []string{}
	add := func(name string, ty reflect.Type) {
		full, err := asJSON(sample(ty, true).Interface(), nil)
		must(t, err)
		bare, err := asJSON(sample(ty, false).Interface(), nil)
		must(t, err)
		lines = append(lines, fmt.Sprintf("%q: [%s, %s]", name, full, bare))
	}
	pkgs, err := parser.ParseDir(token.NewFileSet(), ".", func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0) //nolint:staticcheck // SA1019: no build tags here
	must(t, err)
	ast.Inspect(pkgs["mobile"], func(n ast.Node) bool {
		f, ok := n.(*ast.FuncDecl)
		if !ok {
			return true
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "asJSON" {
					add(f.Name.Name, resultOf(t, f))
				}
			case *ast.IndexExpr:
				if id, ok := n.X.(*ast.Ident); ok && id.Name == "fromJSON" {
					decoded = append(decoded, n.Index.(*ast.SelectorExpr).Sel.Name)
				}
			}
			return true
		})
		return false
	})
	names := []string{}
	for _, d := range drafts {
		names = append(names, reflect.TypeOf(d).Name())
		add(reflect.TypeOf(d).Name(), reflect.TypeOf(d))
	}
	slices.Sort(decoded)
	if !slices.Equal(slices.Compact(decoded), names) {
		t.Fatalf("drafts of the surface: %v", decoded)
	}
	slices.Sort(lines)
	got := "{\n" + strings.Join(lines, ",\n") + "\n}\n"
	if *update {
		must(t, os.WriteFile(samplesFile, []byte(got), 0o644))
	}
	want, err := os.ReadFile(samplesFile)
	must(t, err)
	if string(want) != got {
		t.Fatalf("the JSON of the surface changed; run go test -run 'API|Samples' -update ./mobile and adapt Backend.kt\n%s", got)
	}
}

// resultOf returns the type of the vaultapp call x.b.Get…, or of the field of a result of vaultapp, that the method f returns.
func resultOf(t *testing.T, f *ast.FuncDecl) reflect.Type {
	var out reflect.Type
	recv := map[string]reflect.Type{"App": reflect.TypeFor[App](), "PasskeyCreation": reflect.TypeFor[PasskeyCreation]()}[f.Recv.List[0].Type.(*ast.StarExpr).X.(*ast.Ident).Name]
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if layer, ok := s.X.(*ast.SelectorExpr); ok {
				field, _ := recv.FieldByName(layer.Sel.Name)
				if m, ok := field.Type.MethodByName(s.Sel.Name); ok {
					out = m.Type.Out(0)
				} else if v, ok := field.Type.Elem().FieldByName(s.Sel.Name); ok {
					out = v.Type
				}
			}
		}
		return true
	})
	if out == nil {
		t.Fatalf("%s: no call of vaultapp", f.Name.Name)
	}
	return out
}

// sample returns a value of a type: full with every field set and in each list a full and an empty element, or empty.
func sample(ty reflect.Type, full bool) reflect.Value {
	v := reflect.New(ty).Elem()
	switch ty.Kind() {
	case reflect.Struct:
		for i := range ty.NumField() {
			v.Field(i).Set(sample(ty.Field(i).Type, full))
		}
	case reflect.Slice:
		if full {
			empty := sample(ty.Elem(), false)
			if empty.Kind() == reflect.Slice { // a list in a list is never null
				empty = reflect.MakeSlice(ty.Elem(), 0, 0)
			}
			v.Set(reflect.Append(v, sample(ty.Elem(), true), empty))
		}
	case reflect.Pointer:
		if full {
			v.Set(reflect.New(ty.Elem()))
			v.Elem().Set(sample(ty.Elem(), true))
		}
	case reflect.String:
		if full {
			v.SetString("x")
		}
	case reflect.Bool:
		v.SetBool(full)
	default:
		if full {
			v.Set(reflect.ValueOf(1).Convert(ty))
		}
	}
	return v
}
