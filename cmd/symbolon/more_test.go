package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
)

func TestInitFailures(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.fail("no input", "", "init", "--server", origin, "--handle", "alice")
	r := a.run("invite\nx\ny\nz\n", "init", "--server", origin, "--handle", "alice")
	if r.code == 0 || !strings.Contains(r.err, "not confirmed") {
		t.Fatalf("unconfirmed codes: %+v", r)
	}
	a.fail("no input", "invite\n", "init", "--server", origin, "--handle", "alice")
	other, err := crypto.FormatCode(crypto.GenerateCode())
	noErr(t, err)
	r = a.run("invite\n"+other+"\n"+other+"\n"+other+"\n", "init", "--server", origin, "--handle", "alice")
	if !strings.Contains(r.err, "not one of the codes") {
		t.Fatalf("foreign code: %s", r.err)
	}
	// Nothing was stored: init works afterwards.
	a.initAccount("alice")
	b := w.cli()
	b.fail("not found", "", "recover", "--server", origin, "--account", "bob")
	a.fail("already holds", "", "recover", "--server", origin, "--account", "alice")
	a.fail("ambiguous", "", "devices", "rm", "")
	a.fail("invalid usage", "", "devices", "rm")
	a.fail("already holds", "", "pair", "--server", origin, "--account", "alice")
	a.fail("already holds", "", "machine", "init", "--server", origin, "--account", strings.Repeat("0", 32),
		"--trust", "0000-0000-0000-0000-0000-0000-0000")
}

func TestUnconfirmedRefusals(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	r.fail("unconfirmed", "", "pair", "--accept")
	r.fail("unconfirmed", "", "confirm", "--accept")
	r.fail("unconfirmed", "", "devices", "rm", "abcd")
	r.fail("unconfirmed", "", "vault", "create", "prod")
	req := (&machine.Request{Machine: logs.NewID(), Name: "m", Bundle: crypto.GenerateAuthorityKeys().Bundle()}).Encode()
	r.fail("unconfirmed", "", "machine", "approve", "--vault", "prod", req)
	// Wrong codes on the confirming side.
	a.fail("checksum", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA\n", "confirm", "--accept")
	a.fail("checksum", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA\n", "pair", "--accept")
	// Declined confirmation: the unconfirmed device times out.
	w.onSleep = func() bool {
		a.fail("cancelled", lastCode(r.out.String(), "Confirmation code")+"\nn\n", "confirm", "--accept")
		return false
	}
	if res := r.run("", "confirm"); res.code == 0 {
		t.Fatal("declined confirmation succeeded")
	}
	if out := r.must("", "status"); !strings.Contains(out, "unconfirmed") {
		t.Fatalf("status: %s", out)
	}
}

func TestMachineFailures(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := w.cli()
	w.dialErr = errInjected
	m.fail("injected", "", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	w.dialErr = nil
	out := m.must("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
	req := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "symbolon-machine:") {
			req = l
		}
	}
	a.fail("no vault named", "", "machine", "approve", "--vault", "staging", req)
	a.fail("invalid usage", "", "machine", "approve", "--vault", "prod", req, "extra")
	out = a.must(req+"\n"+lastCode(out, "Machine fingerprint")+"\n", "machine", "approve", "--vault", "prod", "-")
	grant := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "symbolon-grant:") {
			grant = l
		}
	}
	m.fail("invalid usage", "", "machine", "accept", "a", "b")
	w.dialErr = errInjected
	m.fail("first fetch failed", "", "machine", "accept", grant)
	m.fail("injected", "", "read", "symbolon://prod/x")
	w.dialErr = nil
	m.must("", "machine", "accept", grant)
	m.fail("no secret", "", "read", "symbolon://prod/x")
	m.fail("no Symbolon device", "", "item", "list")
}

// TestReanchor: after a rotation, secrets vaults are re-anchored by the next confirmed device that syncs them
// (03 AN-2); an unconfirmed device cannot and says so.
func TestReanchor(t *testing.T) {
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	codes := a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("", "vault", "create", "empty")
	a.must("v1\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	b.must("", "pair", "--server", origin, "--account", "alice")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")

	a.must("y\n", "devices", "rm", lastCode(b.must("", "status"), "This device"))
	r.must("", "status")
	out := a.must("", "status")
	if !strings.Contains(out, "Notice") {
		t.Fatalf("status after rotation: %s", out)
	}
	if out := r.must("", "read", "symbolon://prod/K"); out != "v1\n" {
		t.Fatalf("read after re-anchoring: %q", out)
	}
	// A fresh device validates the re-anchored vaults from scratch.
	c := w.cli()
	w.onSleep = func() bool {
		a.must(lastCode(c.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	c.must("", "pair", "--server", origin, "--account", "alice")
	if out := c.must("", "read", "symbolon://prod/K"); out != "v1\n" {
		t.Fatalf("fresh device: %q", out)
	}
}

// TestNoHomeAndBadFlags runs every command without a usable home and with an unknown flag.
func TestNoHomeAndBadFlags(t *testing.T) {
	w := newWorld(t)
	cmds := [][]string{{"init", "--server", origin, "--handle", "x"}, {"pair", "--server", origin, "--account", "x"},
		{"pair", "--accept"}, {"confirm"}, {"recover", "--server", origin, "--account", "x"}, {"devices"},
		{"status"}, {"item", "add", "--title", "x"}, {"item", "get", "x"}, {"item", "list"}, {"item", "edit", "x"},
		{"item", "rm", "x"}, {"totp", "x"}, {"vault", "list"}, {"run", "--env", "p", "--", "x"},
		{"read", "symbolon://p/x"}, {"inject", "-i", "-", "-o", "-"}, {"machine", "status"},
		{"machine", "accept", "symbolon-grant:x"}, {"machine", "approve", "--vault", "p", "x"},
		{"machine", "init", "--server", origin, "--account", strings.Repeat("0", 32), "--trust", "x"}}
	for _, c := range cmds {
		e := &env{stdin: strings.NewReader("x\n"), stdout: &strings.Builder{}, stderr: &strings.Builder{},
			getenv: func(string) string { return "" }, net: memConnector{w},
			hidden: func(e *env, _ string) (string, error) { return readLine(e.reader()) }}
		if code := run(t.Context(), c, e); code == 0 {
			t.Fatalf("%v succeeded without a home", c)
		}
		e.stderr = &strings.Builder{}
		at := 1
		if c[0] == "item" || c[0] == "machine" {
			at = 2
		}
		if code := run(t.Context(), slices.Insert(slices.Clone(c), at, "--bogus-flag"), e); code != 2 {
			t.Fatalf("%v --bogus-flag: exit %d", c, code)
		}
	}
}

// TestInitFaults sweeps account creation.
func TestInitFaults(t *testing.T) {
	w := newWorld(t)
	n := 0
	w.sweep(func() result { n++; return w.cli().tryInit(fmt.Sprintf("user%d", n)) })
}

func TestJournalFile(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	noErr(t, writeFile(a.home+"/journal", "\xff"))
	a.fail("journal does not decode", "", "status")
	noErr(t, writeFile(a.home+"/journal", ""))
	a.must("", "status")
	// A journal whose rotation never reached the server is dropped.
	j := journalFile{V: 1, Saved: []byte{1}, Account: [][]byte{}, Vault: [][]byte{}, Envelopes: []journalEnv{},
		Blobs: []journalBlob{}}
	raw, err := cborMarshal(j)
	noErr(t, err)
	noErr(t, writeFile(a.home+"/journal", string(raw)))
	a.must("", "status")
	if b, _ := os.ReadFile(a.home + "/journal"); len(b) != 0 {
		t.Fatal("stale journal kept")
	}
}

func cborMarshal(v any) ([]byte, error) { return cbor.Marshal(v) }
