package harness_test

// Browser extension (spec/14, AP 2.4): the server is not on the path between extension, host and app (BX-1), and a
// local peer without the pairing key gets nothing (BX-10, BX-11, BX-14, BX-15). The app side is tested in depth in
// internal/vaultapp (real socket, in-memory server), the protocol in core/browserext and in model M10.

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/browserext"
	"github.com/WayneNani/symbolon/core/crypto"
)

// browserForbidden: no transport to the server, no sync engine, no network client.
var browserForbidden = []string{"net/http", module + "core/client", module + "core/sync", module + "api",
	"connectrpc.com/connect", "crypto/tls"}

// browserPackages are the packages of the channel with the imports each must not have besides browserForbidden
// (exact names): the protocol package has no I/O at all (net/url of core/autofill only parses), the host's package
// may use a Unix socket ("net") and nothing more.
var browserPackages = map[string][]string{
	"core/browserext": {"net", "os", "os/exec", "syscall", "unsafe"},
	"internal/nmhost": {"os/exec", "unsafe"},
}

func TestRule_BX_ServerOutOfPath(t *testing.T) {
	for root, extra := range browserPackages {
		seen := map[string]bool{}
		queue := []string{module + root}
		for len(queue) > 0 {
			pkg := queue[0]
			queue = queue[1:]
			if seen[pkg] {
				continue
			}
			seen[pkg] = true
			for _, im := range moduleImports(t, filepath.Join("..", "..", strings.TrimPrefix(pkg, module))) {
				for _, bad := range browserForbidden {
					if im == bad || strings.HasPrefix(im, bad+"/") {
						t.Errorf("%s (from %s) imports %s", pkg, root, im)
					}
				}
				for _, bad := range extra {
					if im == bad {
						t.Errorf("%s (from %s) imports %s", pkg, root, im)
					}
				}
				if strings.HasPrefix(im, module) {
					queue = append(queue, im)
				}
			}
		}
		if !seen[module+"core/browserext"] || !seen[module+"core/crypto"] {
			t.Fatalf("walk of %s incomplete: %v", root, seen)
		}
	}
}

const bxCaller = "symbolon@symbolon.space"

// bxPair pairs a client with the app's side of the protocol and returns id and key.
func bxPair(t *testing.T) ([]byte, crypto.Secret) {
	t.Helper()
	cp, commit := browserext.NewClientPairing(bxCaller)
	ap, keys := browserext.StartPairing(bxCaller, commit)
	reveal, codeE, err := cp.Keys(keys)
	noErr(t, err)
	pend, err := ap.Reveal(reveal)
	noErr(t, err)
	if !pend.Check(codeE) {
		t.Fatal("honest pairing: code_e differs")
	}
	done, err := pend.Done(browserext.NewID())
	noErr(t, err)
	id, key, err := cp.Done(done, pend.CodeA())
	noErr(t, err)
	return id, key
}

func TestRule_BX_LocalPeer(t *testing.T) {
	id, key := bxPair(t)

	// A peer that reveals another key than it committed to: refused before any dialog.
	cp, commit := browserext.NewClientPairing(bxCaller)
	ap, keys := browserext.StartPairing(bxCaller, commit)
	reveal, _, err := cp.Keys(keys)
	noErr(t, err)
	forged := reveal
	forged.PK = crypto.GenerateExtKey().Public()
	if _, err := ap.Reveal(forged); !errors.Is(err, browserext.ErrCommit) {
		t.Fatalf("forged reveal: %v", err)
	}

	// A man in the middle that pairs with both sides: the code the extension shows does not complete the app's
	// pairing (another transcript), and the code the app would show does not complete the extension's.
	victim, vcommit := browserext.NewClientPairing(bxCaller)
	mitmApp, mkeys := browserext.StartPairing(bxCaller, vcommit) // the MITM answers the extension
	vreveal, victimCode, err := victim.Keys(mkeys)
	noErr(t, err)
	mitmExt, mcommit := browserext.NewClientPairing(bxCaller) // and pairs with the real app itself
	app, akeys := browserext.StartPairing(bxCaller, mcommit)
	mreveal, _, err := mitmExt.Keys(akeys)
	noErr(t, err)
	pend, err := app.Reveal(mreveal)
	noErr(t, err)
	if pend.Check(victimCode) {
		t.Fatal("the extension's code completed a pairing of another transcript")
	}
	mp, err := mitmApp.Reveal(vreveal)
	noErr(t, err)
	mdone, err := mp.Done(browserext.NewID())
	noErr(t, err)
	if _, _, err := victim.Done(mdone, pend.CodeA()); !errors.Is(err, browserext.ErrPairing) {
		t.Fatalf("squatter's pair-done completed with the real app's code_a: %v", err)
	}

	// A peer without the key: a hello it cannot follow with a request that opens.
	_, hello := browserext.NewClientSession(id, key, bxCaller)
	ss, _, err := browserext.AcceptHello(hello, key, bxCaller)
	noErr(t, err)
	wrong, whello := browserext.NewClientSession(id, crypto.Secret(bytes.Repeat([]byte{7}, 32)), bxCaller)
	_ = whello
	noErr(t, wrong.Accept(browserext.Outer{T: browserext.THelloOK, Nonce: bytes.Repeat([]byte{1}, 32)}))
	req, err := wrong.Request(browserext.Request{Op: browserext.OpLogin, Origin: "https://example.org", ID: "v:i"})
	noErr(t, err)
	if _, err := ss.Open(req); !errors.Is(err, browserext.ErrBox) {
		t.Fatalf("request without the key: %v", err)
	}

	// Replay and reordering within a session, and replay into another session.
	cs, hello2 := browserext.NewClientSession(id, key, bxCaller)
	ss2, ok, err := browserext.AcceptHello(hello2, key, bxCaller)
	noErr(t, err)
	noErr(t, cs.Accept(ok))
	r1, _ := cs.Request(browserext.Request{Op: browserext.OpStatus})
	r2, _ := cs.Request(browserext.Request{Op: browserext.OpCandidates, Origin: "https://example.org"})
	if _, err := ss2.Open(r2); !errors.Is(err, browserext.ErrCounter) {
		t.Fatalf("reordered request: %v", err)
	}
	if _, err := ss2.Open(r1); err != nil {
		t.Fatal(err)
	}
	if _, err := ss2.Open(r1); !errors.Is(err, browserext.ErrCounter) {
		t.Fatalf("repeated request: %v", err)
	}
	ss3, _, err := browserext.AcceptHello(hello2, key, bxCaller) // a replayed hello gets a fresh app nonce
	noErr(t, err)
	if _, err := ss3.Open(r1); !errors.Is(err, browserext.ErrBox) {
		t.Fatalf("request replayed into another session: %v", err)
	}
}

// TestRule_BX_ReleaseLog (BX-42): a peer with a stolen pairing key gets a login or a TOTP code only after the app
// wrote the release to the pairing's log. Static check of the app's answer to login and totp: browserSecret calls
// logRelease, and every return that hands out an answer comes after that call (the dynamic tests, including a log
// that cannot be written, are TestBrowserReleaseLog and TestBrowserReleaseLogBounds in internal/vaultapp).
func TestRule_BX_ReleaseLog(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "..", "internal", "vaultapp", "browser.go"), nil, 0)
	noErr(t, err)
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "browserSecret" {
			fn = fd
		}
	}
	if fn == nil {
		t.Fatal("browserSecret not found")
	}
	logged := token.NoPos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "logRelease" && logged == token.NoPos {
				logged = c.Pos()
			}
		}
		return true
	})
	if logged == token.NoPos {
		t.Fatal("browserSecret releases without logging (BX-42)")
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		r, ok := n.(*ast.ReturnStmt)
		if !ok || len(r.Results) == 0 {
			return true
		}
		if id, ok := r.Results[0].(*ast.Ident); ok && id.Name == "nil" {
			return true // a refusal releases nothing
		}
		if r.Pos() < logged {
			t.Errorf("%s: an answer is returned before the release is logged", fset.Position(r.Pos()))
		}
		return true
	})
}
