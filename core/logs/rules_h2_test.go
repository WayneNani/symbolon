package logs

// Named tests of rules that other tests covered without naming them (review note H2 of 2026-12-21).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// SH-8: logs carry no names. No field of a log structure is a name, label or title, except the two account-log
// fields that hold a name sealed under the AK (02 §3: authority and credential names, CAEAD "authority-name"), which
// no other account reads.
func TestRule_SH8_LogsCarryNoNames(t *testing.T) {
	sealed := map[string]bool{"AuthorityRecord.Name": true, "AddCredentialBody.Name": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fields := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			ts, isType := n.(*ast.TypeSpec)
			if !isType {
				return true
			}
			st, isStruct := ts.Type.(*ast.StructType)
			if !isStruct {
				return false
			}
			for _, fl := range st.Fields.List {
				if fl.Tag == nil {
					continue
				}
				tag, _ := strconv.Unquote(fl.Tag.Value)
				key, _, _ := strings.Cut(reflect.StructTag(tag).Get("cbor"), ",")
				fields++
				for _, bad := range []string{"name", "label", "title"} {
					if strings.Contains(key, bad) && !sealed[ts.Name.Name+"."+fl.Names[0].Name] {
						t.Errorf("%s: %s.%s carries %q", f, ts.Name.Name, fl.Names[0].Name, key)
					}
				}
			}
			return false
		})
	}
	if fields < 50 {
		t.Fatalf("only %d tagged fields found", fields)
	}
}
