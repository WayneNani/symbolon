package harness_test

// Notifications without content (spec/17, AP 3.8): a ping is only a trigger for the normal sync (NT-12). The
// server, the push service or another app can send any number of pings, suppress them or send them at the wrong
// time; the client does what it does on every sync and nothing else. In depth: internal/vaultapp (TestPush*), the
// Android app (PushHandlerTest, WebPushTest) and server/internal/push.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// syncOnly are the operations a sync without local changes may call: reads and the device's own gossip record,
// which queues no ping (NT-2).
func syncOnly(op harness.Op) bool {
	s := string(op)
	return strings.HasPrefix(s, "Get") || strings.HasPrefix(s, "List") || strings.HasPrefix(s, "Fetch") ||
		op == harness.OpPutGossip
}

// pushReceived finds the method PushReceived of type App in a package directory.
func pushReceived(t *testing.T, dir string) *ast.FuncDecl {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join("..", "..", dir, "*.go"))
	noErr(t, err)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		noErr(t, err)
		for _, d := range af.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if ok && fn.Name.Name == "PushReceived" && fn.Recv != nil {
				return fn
			}
		}
	}
	t.Fatalf("%s: no PushReceived", dir)
	return nil
}

func TestRule_NT_PingOnlySyncs(t *testing.T) {
	// Static: no part of a message crosses into Go. The mobile surface takes nothing, the app logic only a context,
	// and its body is the sync.
	if fn := pushReceived(t, "mobile"); fn.Type.Params.NumFields() != 0 {
		t.Error("mobile.App.PushReceived takes arguments")
	}
	fn := pushReceived(t, "internal/vaultapp")
	if fn.Type.Params.NumFields() != 1 {
		t.Error("vaultapp.App.PushReceived takes more than a context")
	}
	var calls []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
				calls = append(calls, sel.Sel.Name)
			}
		}
		return true
	})
	if len(calls) != 1 || calls[0] != "resync" { // Sync, of which the UI hears
		t.Errorf("vaultapp.App.PushReceived calls %v, want only resync", calls)
	}

	// Dynamic: a ping is device.sync(). Fifty forged pings without a change call only reads and the gossip upload,
	// so a ping can never cause another (no write of NT-1), and the client state stays as it was.
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	noErr(t, y.sync())
	before := y.e.State()
	start := len(n.srv.Calls())
	for range 50 {
		noErr(t, y.sync())
	}
	// Every save bumps the state counter; nothing else may move.
	b, a := *before, *y.e.State()
	b.Counter, a.Counter = 0, 0
	unchanged(t, "forged pings", &b, &a)
	for _, c := range n.srv.Calls()[start:] {
		if c.Client == "phone" && !syncOnly(c.Op) {
			t.Errorf("a ping made the phone call %s", c.Op)
		}
	}
	// A ping while the server rolls the vault back ends exactly like a manual sync: rejected, state kept.
	x.write(logs.NewID(), loginItem("b"))
	noErr(t, y.sync())
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetHeads}, n.back, 3))
	before = y.e.State()
	wantAny(t, "ping during a rollback", y.sync(), sync.ErrRollback, items.ErrRollback)
	unchanged(t, "ping during a rollback", before, y.e.State())
	// Suppressed pings lose nothing: the next sync on use sees the change.
	n.srv.Reset()
	c := logs.NewID()
	x.write(c, loginItem("c"))
	if titleOf(t, y, c) != "c" {
		t.Fatal("the change after suppressed pings is missing")
	}
}
