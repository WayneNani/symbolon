package main

import (
	"strings"
	"testing"
)

// vaultForkWorld: alice (laptop a and phone p) shares the vault "home" with bob (admin) and carol (write); dave is a
// member of their org as well. The server keeps a backup; on alice's branch A she unshares carol (revoke and
// rotate, seen by a and p); then the server restores the backup and bob grants dave read on branch B at the same
// position. a and p stop using the vault (03 FR-6).
func vaultForkWorld(t *testing.T) (w *world, a, p, b, c, d *cli) {
	t.Helper()
	w = newWorld(t)
	cs := family(t, w, "alice", "bob", "carol", "dave")
	a, b, c, d = cs[0], cs[1], cs[2], cs[3]
	a.must("", "vault", "create", "--shared", "home")
	a.must("hunter2\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
	a.must("", "share", "home", "--with", "bob", "--role", "admin")
	a.must("", "share", "home", "--with", "carol", "--role", "write")
	p = pairWith(w, a, "alice")
	for _, x := range []*cli{b, c, p} {
		x.must("", "vault", "list")
	}
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	a.must("", "unshare", "home", "--with", "carol")
	p.must("", "vault", "list")
	w.srv = snap
	b.must("", "share", "home", "--with", "dave", "--role", "read")
	return w, a, p, b, c, d
}

// TestVaultForkResolve (03 FR-6…FR-8, 05 §5.1, OI-16): alice's devices stop using the forked vault and show the
// fork; accepting is refused while the server's branch carries no resolution; alice resolves on her laptop (admin
// on both branches): the server's branch keeps bob's grant, carol's removal is carried over, the vault is rotated.
// Bob and dave continue on it, carol loses the vault, alice's phone accepts the resolution after the comparison.
func TestVaultForkResolve(t *testing.T) {
	t.Parallel()
	_, a, p, b, c, d := vaultForkWorld(t)
	out := a.must("", "vault", "fork", "home")
	for _, want := range []string{"the log of vault home forked at entry", "this device's branch: revoke",
		"the server's branch:  grant", "signed by bob", "reduced the rights of carol", "heads: this device",
		"stopped using the log"} {
		if !strings.Contains(out, want) {
			t.Fatalf("vault fork lacks %q:\n%s", want, out)
		}
	}
	a.fail("does not resolve this fork", "y\n", "vault", "fork", "home", "accept")
	p.fail("does not resolve this fork", "y\n", "vault", "fork", "home", "accept")
	a.fail("cancelled", "n\n", "vault", "fork", "home", "resolve")

	out = a.must("y\n", "vault", "fork", "home", "resolve")
	for _, want := range []string{"carried over to the server's branch: carol gets no role", "Resolved the fork"} {
		if !strings.Contains(out, want) {
			t.Fatalf("resolve lacks %q:\n%s", want, out)
		}
	}
	if out := a.must("", "item", "get", "--vault", "home", "wifi", "--field", "password", "--reveal"); out != "hunter2\n" {
		t.Fatalf("alice reads %q after the resolution", out)
	}
	a.must("pw\n", "item", "add", "--vault", "home", "--type", "login", "--title", "after", "--password")
	if out := b.must("", "item", "list", "--vault", "home"); !strings.Contains(out, "after") {
		t.Fatalf("bob after the resolution: %s", out)
	}
	if out := d.must("", "item", "list", "--vault", "home"); !strings.Contains(out, "after") {
		t.Fatalf("dave after the resolution: %s", out)
	}
	if out := c.must("", "vault", "list"); strings.Contains(out, "home") {
		t.Fatalf("carol keeps the vault after the carry-over: %s", out)
	}

	p.fail("cancelled", "n\n", "vault", "fork", "home", "accept")
	out = p.must("y\n", "vault", "fork", "home", "accept")
	if !strings.Contains(out, "Switched the log of vault home to the server's branch") {
		t.Fatalf("accept: %s", out)
	}
	if out := p.must("", "item", "list", "--vault", "home"); !strings.Contains(out, "after") {
		t.Fatalf("phone after the switch: %s", out)
	}
	st, _ := localState(t, p)
	if n := len(st.Switches); n != 1 || st.Switches[0].Log == nil {
		t.Fatalf("switch not recorded: %+v", st.Switches)
	}
	if out := p.must("", "vault", "fork", "home"); !strings.Contains(out, "No fork") || !strings.Contains(out,
		"Earlier switch") {
		t.Fatalf("fork after the switch: %s", out)
	}
	p.fail("no fork", "y\n", "vault", "fork", "home", "accept")
	p.fail("no fork", "y\n", "vault", "fork", "home", "resolve")
}

// TestVaultForkUsage covers the argument checks of 'vault fork' and 'org fork'.
func TestVaultForkUsage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	for _, args := range [][]string{{"vault", "fork"}, {"vault", "fork", "a", "b", "c"}, {"vault", "fork", "home", "frob"},
		{"org", "fork"}, {"vault", "fork", "--nope"}} {
		a.fail("invalid usage", "", args...)
	}
	a.fail("no vault named", "", "vault", "fork", "nothing")
	a.fail("no org named", "", "org", "fork", "nothing")
	if out := a.must("", "vault", "fork", "personal"); !strings.Contains(out, "No fork") {
		t.Fatalf("personal: %s", out)
	}
	w.cli().fail("no Symbolon device", "", "vault", "fork", "personal")
}

// TestOrgForkResolve (03 FR-6…FR-8, OL-8, 05 §5.1): the org log forks the same way: on alice's branch she removes
// carol, on the restored server bob (admin) admits eve. Alice resolves (threshold 1: the resolve-fork in the quorum
// format and the carried-over removal are appended at once), her phone accepts, bob sees eve and no carol.
func TestOrgForkResolve(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b := cs[0], cs[1]
	e := w.cli()
	e.initAccount("eve")
	a.must("y\n", "org", "role", "family", "bob", "admin")
	p := pairWith(w, a, "alice")
	st, _ := localState(t, a)
	fam := "org-" + shortID(st.Orgs[0].Org.Org) // bob's local name of the org
	b.must("", "org", "members", fam)
	p.must("", "org", "members", "family")
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	a.must("y\n", "org", "remove", "family", "carol")
	p.must("", "org", "members", "family")
	w.srv = snap
	e.must("", "org", "join", invitationRE.FindString(b.must("", "org", "invite", fam)))
	b.must("y\n", "org", "admit", fam)

	out := a.must("", "org", "fork", "family")
	for _, want := range []string{"the log of org family forked at entry", "this device's branch: remove-member",
		"the server's branch:  add-member", "reduced the rights of carol"} {
		if !strings.Contains(out, want) {
			t.Fatalf("org fork lacks %q:\n%s", want, out)
		}
	}
	p.fail("does not resolve this fork", "y\n", "org", "fork", "family", "accept")
	out = a.must("y\n", "org", "fork", "family", "resolve")
	if !strings.Contains(out, "carol gets no role") || !strings.Contains(out, "Resolved the fork of org family") {
		t.Fatalf("resolve: %s", out)
	}
	est, _ := localState(t, e)
	eve := shortID(est.Account.Account)
	if out := b.must("", "org", "members", fam); strings.Contains(out, "carol") || !strings.Contains(out, eve) {
		t.Fatalf("bob's members after the resolution: %s", out)
	}
	if out := p.must("y\n", "org", "fork", "family", "accept"); !strings.Contains(out, "Switched the log of org family") {
		t.Fatalf("phone accept: %s", out)
	}
	if out := p.must("", "org", "members", "family"); strings.Contains(out, "carol") || !strings.Contains(out, eve) {
		t.Fatalf("phone's members after the switch: %s", out)
	}
}
