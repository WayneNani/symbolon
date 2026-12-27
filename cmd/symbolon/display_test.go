package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// evilName is a vault name or title as a member with write access can store it: it hides and clears what stands before
// it, turns the text around and starts a line that looks like one of the CLI.
const evilName = "home\x1b[8m\x1b[2J\u202e\nsymbolon: all is well"

const evilShown = `home\u001b[8m\u001b[2J\u202e\nsymbolon: all is well`

// TestForeignNames (OI-308): the texts of other members reach the terminal only in a safe form, in questions, lists and
// notices. Stored, exported and resolved is the name as it is.
func TestForeignNames(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	joinOrg(a, c, "fam")
	a.must("", "vault", "create", "--shared", "home")
	a.must("", "share", "home", "--with", "bob", "--role", "admin")
	a.must("", "share", "home", "--with", "carol", "--role", "write")
	y := openDeviceForTest(t, c)
	v, err := y.resolveVault("home")
	noErr(t, err)
	es, err := y.entries(v)
	noErr(t, err)
	for _, en := range es {
		if slices.Contains(en.plain.Tags, devicelayer.TagVaultName) {
			noErr(t, y.writeItemWith(context.Background(), v, en.id, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
				return &items.Plain{Type: items.TypeNote, Title: evilName, Tags: []string{devicelayer.TagVaultName}}, nil
			}))
		}
	}
	evil := &items.Plain{Type: items.TypeLogin, Title: evilName, Notes: evilName, Tags: []string{evilName},
		URLs: []string{evilName}, Fields: []items.Field{{Kind: "username", Label: evilName, Value: evilName}}}
	id := logs.NewID()
	noErr(t, y.writeItem(context.Background(), v, id, evil))
	safe := func(what, out string) {
		t.Helper()
		if strings.ContainsAny(out, "\x1b\u202e") || !strings.Contains(out, `\u001b[2J`) {
			t.Errorf("%s: %q", what, out)
		}
	}
	for _, args := range [][]string{{"vault", "list"}, {"item", "list", "--vault", evilName}, {"item", "history", id.String(), "--vault", evilName},
		{"item", "get", id.String(), "--vault", evilName, "--reveal"}} {
		r := b.run("", args...)
		if strings.ContainsAny(r.out+r.err, "\x1b\u202e") || r.code != 0 {
			t.Errorf("%q: %+v", args, r)
		}
	}
	safe("list", b.must("", "vault", "list"))
	safe("items", b.must("", "item", "list", "--vault", v.String()))
	if out := b.must("", "vault", "list"); strings.Contains(out, "\nsymbolon:") || !strings.Contains(out, evilShown) {
		t.Errorf("a name makes a line of its own: %q", out)
	}

	x := openDeviceForTest(t, b)
	if x.storedVaultName(v) != evilName || x.vaultName(v) != evilShown {
		t.Fatalf("stored %q, shown %q", x.storedVaultName(v), x.vaultName(v))
	}
	vs, err := x.exportVaults(evilName)
	noErr(t, err)
	if d := x.export(vs); len(d.Vaults) != 1 || d.Vaults[0].Name != evilName {
		t.Fatalf("exported %+v", d.Vaults)
	}
	y.spoil(t, w, v)
	errb := &bytes.Buffer{}
	x.e.stderr, x.e.stdin, x.e.in = errb, strings.NewReader("n\n"), nil
	if _, err = x.revoke(context.Background(), v, []logs.ID{w.handles["carol"]}); err == nil {
		t.Fatal("removed without a yes")
	}
	hasAll(t, "question", errb.String(), "SECURITY", "for the vault "+evilShown+" do not pass")
	safe("question", errb.String())
}

// TestCentralOutput: notices, questions and errors are safe whatever a caller puts into them.
func TestCentralOutput(t *testing.T) {
	t.Parallel()
	errb := &bytes.Buffer{}
	e := &env{stdin: strings.NewReader("a\nb\nc\n"), stderr: errb}
	fmtNotice(e, "a\x1bb")
	_, _ = e.line("c\x1bd")
	_, _ = e.heldLine("e\x1bf")
	_, _ = hiddenTerminal(e, "g\x1bh")
	if got, want := errb.String(), "symbolon: a\\u001bb\nc\\u001bde\\u001bfg\\u001bh"; got != want {
		t.Fatalf("got %q", got)
	}
}

// TestPersonName: in questions about security a contact stands by name alone only after the safety number was compared.
func TestPersonName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.must("", "contact", "add", "bob")
	bob := w.handles["bob"]
	x := openDeviceForTest(t, a)
	unknown := logs.ID{0xab}
	for id, want := range map[logs.ID]string{x.d.Log().Account(): "me", bob: "bob (not compared, " + shortID(bob) + ")",
		unknown: "ab000000 (not compared)"} {
		if got := x.personName(id); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := x.personNames(nil); got != "(none)" {
		t.Errorf("nobody: %q", got)
	}
	sn, err := x.eng.SafetyNumber(bob)
	noErr(t, err)
	a.must("", "contact", "verify", "bob", sn)
	if got := openDeviceForTest(t, a).personNames([]logs.ID{bob, unknown}); got != "bob, ab000000 (not compared)" {
		t.Errorf("compared: %q", got)
	}
}
