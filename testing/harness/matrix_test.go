package harness_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// completedPhase is the last phase whose rows must not be skipped (spec/harness.md, review C8).
const completedPhase = 0

// matrixRow matches a table row of spec/06-attack-matrix.md with its Test and Phase columns.
var matrixRow = regexp.MustCompile("^\\|.*`(Test[A-Za-z0-9_]+)`.*\\|\\s*([0-9]+)\\s*\\|\\s*$")

// TestAttackMatrixCoverage is the meta-test of spec/harness.md: every row of the attack matrix has a test of the
// same name in this package, every TestAttack_/TestRule_ test is a row, and a test skips only with the reason
// "phase N" of its row, never for a completed phase.
func TestAttackMatrixCoverage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "06-attack-matrix.md"))
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]int{}
	for _, line := range strings.Split(string(raw), "\n") {
		m := matrixRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		p, _ := strconv.Atoi(m[2])
		rows[m[1]] = p
	}
	if len(rows) < 40 {
		t.Fatalf("only %d matrix rows parsed", len(rows))
	}
	tests := harnessTests(t)
	for name, phase := range rows {
		skip, ok := tests[name]
		if !ok {
			t.Errorf("matrix row %s has no test", name)
			continue
		}
		if skip == "" {
			continue
		}
		if skip != "phase "+strconv.Itoa(phase) {
			t.Errorf("%s skips with %q, its row is phase %d", name, skip, phase)
		}
		if phase <= completedPhase {
			t.Errorf("%s of completed phase %d is still skipped", name, phase)
		}
	}
	for name := range tests {
		if _, ok := rows[name]; !ok {
			t.Errorf("test %s is not a row of the attack matrix", name)
		}
	}
}

// harnessTests returns the TestAttack_/TestRule_ functions of this package and the reason of a top-level t.Skip
// call in their body ("" if they do not skip).
func harnessTests(t *testing.T) map[string]string {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			name := fn.Name.Name
			if !strings.HasPrefix(name, "TestAttack_") && !strings.HasPrefix(name, "TestRule_") {
				continue
			}
			out[name] = skipReason(fn)
		}
	}
	return out
}

func skipReason(fn *ast.FuncDecl) string {
	for _, st := range fn.Body.List {
		es, ok := st.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := es.X.(*ast.CallExpr)
		if !ok {
			continue
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Skip" || len(call.Args) != 1 {
			continue
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); ok {
			s, _ := strconv.Unquote(lit.Value)
			return s
		}
		return "?"
	}
	return ""
}
