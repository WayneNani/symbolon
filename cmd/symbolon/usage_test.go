package main

import (
	"strings"
	"testing"
)

// TestUsageTable: every malformed command line is refused with exit code 2 and a usage message, before anything
// is read or written. The rows without an account fail at flag parsing or at the required arguments; the rows
// with an account fail at the sub-command and its arguments.
func TestUsageTable(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, help := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		r := w.cli().run("", help...)
		if r.code != 0 || !strings.Contains(r.out, "usage: symbolon") {
			t.Errorf("%v: exit %d, stdout %q", help, r.code, r.out)
		}
	}
	empty := w.cli()
	for _, args := range [][]string{
		{"init", "--bogus"}, {"pair", "--bogus"}, {"confirm", "--bogus"}, {"recover", "--bogus"},
		{"devices", "--bogus"}, {"status", "--bogus"}, {"item", "add", "--bogus"}, {"item", "get", "--bogus"},
		{"item", "list", "--bogus"}, {"item", "edit", "--bogus"}, {"item", "rm", "--bogus"}, {"totp", "--bogus"},
		{"vault", "--bogus"}, {"contact", "--bogus"}, {"org", "--bogus"}, {"group", "--bogus"},
		{"share", "--bogus"}, {"unshare", "--bogus"}, {"run", "--bogus", "--", "true"}, {"read", "--bogus"},
		{"inject", "--bogus"}, {"machine", "init", "--bogus"}, {"machine", "approve", "--bogus"},
		{"machine", "accept", "--bogus"}, {"machine", "status", "--bogus"},
		// required flags and arguments
		{"init", "--server", origin}, {"init", "--handle", "alice"},
		{"pair", "--server", origin}, {"pair", "--account", "alice"},
		{"recover", "--server", origin}, {"recover", "--account", "alice"},
		{"machine", "init", "--server", origin, "--account", "alice"},
		{"machine", "init", "--server", origin, "--trust", "x"},
		{"machine", "init", "--account", "alice", "--trust", "x"},
		{"machine", "approve"}, {"machine", "approve", "--vault", "personal"},
		{"machine", "approve", "--vault", "prod", "a", "b"},
		{"contact"}, {"org", "create"}, {"group", "set", "o"}, {"group", "add", "o", "g", "m"},
		{"share", "prod"}, {"share", "--with", "bob"}, {"share", "a", "b", "--with", "bob"},
		{"unshare", "prod"}, {"unshare", "--with", "bob"}, {"unshare", "a", "b", "--with", "bob"},
		{"vault"}, {"devices", "rm"}, {"devices", "list", "x"}, {"devices", "frob", "x"},
		{"run", "--env", "prod"}, {"run", "--", "true"}, {"run", "--env", "prod", "--"},
		{"run", "--env", "prod", "extra", "--", "true"},
		{"inject", "-o", "x"}, {"inject", "-i", "x"}, {"inject", "-i", "x", "-o", "y", "extra"},
		{"read", "symbolon://prod"}, {"read", "symbolon:///item"}, {"read", "symbolon://prod/"},
		{"read", "symbolon://prod/item@3"}, {"read", "symbolon://prod/item/field@3"}, {"read", "https://prod/item"},
	} {
		r := empty.run("", args...)
		if r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr %q)", args, r.code, r.err)
		}
	}

	a := w.cli()
	a.initAccount("alice")
	for _, args := range [][]string{
		{"contact", "add"}, {"contact", "add", "a", "b"}, {"contact", "verify", "bob"}, {"contact", "list", "x"},
		{"contact", "frob", "x"},
		{"org", "create", "a", "b"}, {"org", "invite", "a", "b"}, {"org", "join", "a", "b"}, {"org", "admit", "a", "b"},
		{"org", "members", "a", "b"}, {"org", "remove", "a"}, {"org", "frob", "a"},
		{"vault", "list", "x"}, {"vault", "create"}, {"vault", "create", "a", "b"}, {"vault", "frob", "a"},
		{"share", "personal", "--with", "bob"}, {"share", "", "--with", "bob"},
		{"unshare", "personal", "--with", "bob"},
		{"item", "add", "--title", "x", "--password", "--generate", "7"},
		{"item", "add", "--title", "x", "--password", "--generate", "257"},
	} {
		r := a.run("", args...)
		if r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr %q)", args, r.code, r.err)
		}
	}
	// A yes/no question takes only "y" or "yes"; no answer at all is no.
	a.must("pw\n", "item", "add", "--title", "gone", "--password")
	if r := a.run("", "item", "rm", "gone", "--purge"); r.code == 0 {
		t.Error("item rm without an answer removed the item")
	}
	a.must("YES\n", "item", "rm", "gone", "--purge")
}
