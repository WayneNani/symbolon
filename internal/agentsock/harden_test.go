package agentsock

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/internal/agentsock/sysdep"
)

// TestHardenOrWarn: a failure is a warning naming the program, the missing platform support is silent (SA-21).
func TestHardenOrWarn(t *testing.T) {
	defer func(f func() error) { harden = f }(harden)
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"hardened", nil, ""},
		{"unsupported", sysdep.ErrUnsupported, ""},
		{"failed", errors.New("prctl refused"), "symbolon: process hardening failed (core dumps or ptrace possible): prctl refused\n"},
	} {
		harden = func() error { return c.err }
		var b strings.Builder
		HardenOrWarn(&b, "symbolon")
		if b.String() != c.want {
			t.Errorf("%s: %q", c.name, b.String())
		}
	}
}

// TestEveryClientHardens (SA-21): the main.go of every program in cmd/ and of the desktop app calls Harden or
// HardenOrWarn of this package or of sysdep. The server's programs (server/cmd) hold no client secrets.
func TestEveryClientHardens(t *testing.T) {
	mains, err := filepath.Glob(filepath.Join("..", "..", "cmd", "*", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	mains = append(mains, filepath.Join("..", "..", "desktop", "main.go"))
	if len(mains) < 10 {
		t.Fatalf("only %d programs found: %v", len(mains), mains)
	}
	for _, path := range mains {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			if os.IsNotExist(err) {
				continue // a checkout without the desktop module
			}
			t.Fatal(err)
		}
		found := false
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if (pkg.Name == "agentsock" || pkg.Name == "sysdep") && strings.HasPrefix(sel.Sel.Name, "Harden") {
				found = true
			}
			return true
		})
		if !found {
			t.Errorf("%s does not harden the process (spec/09 SA-21)", path)
		}
	}
}
