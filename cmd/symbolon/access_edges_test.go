package main

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/sync"
)

// TestBreakGlassEdges (15 BG-1, BG-2, BG-8): break-glass setup without a vault, with an unknown responder, a veto
// naming an unknown account, and a veto of an account whose access was already revoked: nothing to end, nothing to
// revoke, no rotation.
func TestBreakGlassEdges(t *testing.T) {
	t.Parallel()
	tm, _ := opsTeam(t)
	a := tm.a
	a.fail("invalid usage", "", "breakglass", "setup", "--responder", "carol")
	a.fail("invalid usage", "", "breakglass", "setup", "ops", "home", "--responder", "carol")
	a.fail("not found", "", "breakglass", "setup", "ops", "--responder", "nobody")
	a.fail("not found", "", "breakglass", "veto", "ops", "nobody")
	a.must("", "share", "ops", "--with", "carol")
	a.must("", "unshare", "ops", "--with", "carol")
	before := a.must("", "vault", "list")
	if out := a.must("", "breakglass", "veto", "ops", "carol"); strings.Contains(out, "Revoked") ||
		strings.Contains(out, "Ended") {
		t.Fatalf("veto of a revoked account: %s", out)
	}
	if after := a.must("", "vault", "list"); after != before {
		t.Fatalf("the veto changed the vault:\n%s\n%s", before, after)
	}
}

// TestListedAfterRemoval (05 §8, SY-4): a server that keeps listing a vault to an account the vault's log removed
// does not make it a shared vault again: it is not listed, read or written, and no error stops the other vaults.
func TestListedAfterRemoval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob")
	a, b := cs[0], cs[1]
	a.must("", "vault", "create", "--shared", "home")
	a.must("hunter2\n", "item", "add", "--vault", "home", "--title", "wifi", "--password")
	a.must("", "share", "home", "--with", "bob")
	hasAll(t, "shared", b.must("", "vault", "list"), "home")
	m := homeIDRE.FindStringSubmatch(a.must("", "vault", "list"))
	if m == nil {
		t.Fatal("no id of home")
	}
	id, err := parseID(m[1])
	noErr(t, err)
	a.must("", "unshare", "home", "--with", "bob")
	w.listExtra = []sync.Membership{{ID: id, Role: "read"}}
	r := b.run("", "vault", "list")
	if r.code != 0 || strings.Contains(r.out, shortID(id)) || strings.Contains(r.out, "home") {
		t.Fatalf("bob after the removal: %+v", r)
	}
	b.fail("", "", "item", "get", "--vault", shortID(id), "wifi")
	b.must("", "item", "list")
}
