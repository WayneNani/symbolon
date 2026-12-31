package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestHelpListsCommands: the help names every command of the table once, in its order, except the hidden ones, and
// the guide mentions each. Hidden is only the parser that 'import' starts.
func TestHelpListsCommands(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile("../../docs/cli.md")
	noErr(t, err)
	var want, hidden []string
	for _, c := range commands() {
		if c.hidden {
			hidden = append(hidden, c.name)
			continue
		}
		want = append(want, c.name)
		if c.brief == "" || c.run == nil {
			t.Errorf("%s: incomplete", c.name)
		}
		if !strings.Contains(string(guide), "symbolon "+c.name) {
			t.Errorf("docs/cli.md lacks 'symbolon %s'", c.name)
		}
	}
	if !slices.Equal(hidden, []string{"import-worker"}) {
		t.Errorf("hidden commands %v", hidden)
	}
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^  ([a-z-]+) +\S`).FindAllStringSubmatch(newWorld(t).cli().must("", "help"), -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, want) {
		t.Errorf("help lists %v, commands are %v", got, want)
	}
}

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
		{"vault"}, {"devices", "rm"}, {"devices", "rename", "x"}, {"devices", "rm", "x", "y"}, {"devices", "list", "x"}, {"devices", "frob", "x"},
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

// TestReservedTags (04 IT-15): a tag of the client's own records is refused wherever a tag is given, before a secret
// is asked for or anything is written.
func TestReservedTags(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "item", "add", "--type", "note", "--title", "n", "--tag", "symbolon")
	for _, tag := range []string{"symbolon:vault", "symbolon:anything", " symbolon:org", "symbolon:"} {
		for _, args := range [][]string{
			{"item", "add", "--title", "x", "--password", "--tag", "ok", "--tag", tag},
			{"item", "edit", "n", "--password", "--tag=" + tag},
		} {
			r := a.run("pw\n", args...)
			if r.code != 2 || !strings.Contains(r.err, "are reserved for Symbolon's own records") ||
				strings.Contains(r.err, "Password") {
				t.Errorf("%q: %+v", args, r)
			}
		}
	}
	if out := a.must("", "item", "list"); strings.Count(out, "\n") != 1 || !strings.Contains(out, "n") {
		t.Fatalf("items: %s", out)
	}
	hasAll(t, "item", a.must("", "item", "get", "n"), "Tags:     symbolon\n")
}
