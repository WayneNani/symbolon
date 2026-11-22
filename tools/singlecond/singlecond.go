// Package singlecond provides an analyzer that enforces single-condition decisions (docs/engineering.md,
// testing standard 5): in strict packages, the condition of every if, for and switch statement and every case
// expression must not contain the operators && or ||. With single-condition decisions, 100 % condition coverage
// (gobco) implies MC/DC.
//
// Test files (_test.go) and generated files are not checked. Function literals inside a condition are skipped;
// their own statements are checked where they appear.
package singlecond

import (
	"go/ast"
	"go/token"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Analyzer reports && and || inside decisions.
var Analyzer = &analysis.Analyzer{
	Name: "singlecond",
	Doc: "report && and || inside if, for and switch conditions\n\n" +
		"Strict packages use single-condition decisions so that condition coverage equals MC/DC. " +
		"Split a compound condition into sequential checks.",
	URL: "https://github.com/WayneNani/symbolon/blob/main/docs/engineering.md",
	Run: run,
}

func run(pass *analysis.Pass) (any, error) {
	for _, f := range pass.Files {
		name := pass.Fset.File(f.Pos()).Name()
		if strings.HasSuffix(name, "_test.go") || ast.IsGenerated(f) {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.IfStmt:
				check(pass, s.Cond, "if")
			case *ast.ForStmt:
				check(pass, s.Cond, "for")
			case *ast.SwitchStmt:
				check(pass, s.Tag, "switch")
				for _, c := range s.Body.List {
					for _, e := range c.(*ast.CaseClause).List {
						check(pass, e, "case")
					}
				}
			}
			return true
		})
	}
	return nil, nil
}

// check reports the outermost && or || operators in a condition expression (nil for an absent condition).
func check(pass *analysis.Pass, cond ast.Expr, kind string) {
	if cond == nil {
		return
	}
	ast.Inspect(cond, func(n ast.Node) bool {
		switch e := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BinaryExpr:
			if e.Op == token.LAND || e.Op == token.LOR {
				pass.Reportf(e.OpPos, "%s condition contains %s: split it into single-condition decisions", kind, e.Op)
				return false
			}
		}
		return true
	})
}
