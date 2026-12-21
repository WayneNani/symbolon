package main

import (
	"strings"
	"testing"
)

// TestPairingWindow (05 PR-11): the server takes the new device's request only while a device of the account runs
// 'pair --accept', which opens the pairing window before it asks for the code. A new device that starts first is
// told what to do and can start again; a completed pairing closes the window.
func TestPairingWindow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.noWindow = true
	a := w.cli()
	a.initAccount("alice")
	b := w.cli()
	b.fail("pair --accept", "", "pair", "--server", origin, "--account", "alice")
	// 'pair --accept' opens the window before the prompt (here nothing is typed).
	r := a.fail("no input", "", "pair", "--accept")
	if !strings.Contains(r.out, "Pairing window open") {
		t.Fatalf("accept without the window notice: %q", r.out)
	}
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	if out := b.must("", "pair", "--server", origin, "--account", "alice"); !strings.Contains(out, "Paired") {
		t.Fatalf("pair: %s", out)
	}
	w.cli().fail("pair --accept", "", "pair", "--server", origin, "--account", "alice")
}
