package main

import (
	"strings"
	"testing"
)

// TestMachineWindow (05 MA-7): the server takes a machine's request only while a device of the owner runs
// 'machine approve', which opens the machine window when no machine waits yet and prints the init command. A machine
// that starts first is told what to do and can start again; an answered request closes the window.
func TestMachineWindow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.noWindow = true
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	initArgs := []string{"machine", "init", "--server", origin, "--account", acct, "--trust", fp, "--name", "web-01"}
	m := w.cli()
	if r := m.fail("machine approve", "", initArgs...); !strings.Contains(r.err, "within 10 minutes") {
		t.Fatalf("init without a window: %q", r.err)
	}
	// 'machine approve' opens the window and waits; here no machine comes and it gives up after 10 minutes.
	r := a.fail("timed out", "", "machine", "approve", "--vault", "prod", "web-01")
	if !strings.Contains(r.out, "Machine window open for 10 minutes") ||
		!strings.Contains(r.out, "symbolon machine init --server "+origin+" --account alice --trust "+fp+" --name web-01") {
		t.Fatalf("approve without a request: %q", r.out)
	}
	// The window is still open: the machine asks, the owner's device approves it, the answer closes the window.
	w.onSleep = func() bool {
		a.must(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve", "--vault",
			"prod", "web-01")
		return false
	}
	if out := m.must("", initArgs...); !strings.Contains(out, "Approved") {
		t.Fatalf("init: %s", out)
	}
	w.cli().fail("machine approve", "", initArgs...)
}
