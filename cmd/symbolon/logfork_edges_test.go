package main

import (
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/sync"
)

var homeIDRE = regexp.MustCompile(`home\s+([0-9a-f]{32})`)

// TestVaultForkByID (03 FR-6, FR-8): a forked vault and org are named by an id prefix of at least 8 hex digits; a
// prefix that names no held log falls back to the names; after the phone accepted the resolution of the vault, the
// fork view of another log lists no switch of the vault.
func TestVaultForkByID(t *testing.T) {
	t.Parallel()
	_, a, p, b, _, _ := vaultForkWorld(t)
	m := homeIDRE.FindStringSubmatch(b.must("", "vault", "list"))
	if m == nil {
		t.Fatal("no id of home")
	}
	hasAll(t, "by id", a.must("", "vault", "fork", m[1][:8]), "the log of vault "+m[1][:8]+" forked at entry")
	a.fail("no vault named", "", "vault", "fork", "00000000")
	st, _ := localState(t, a)
	org := st.Orgs[0].Org.Org.String()
	hasAll(t, "org by id", a.must("", "org", "fork", org[:12]), "No fork: the server's log of org "+org[:12])
	a.must("y\n", "vault", "fork", "home", "resolve")
	p.must("y\n", "vault", "fork", "home", "accept")
	out := p.must("", "vault", "fork", "personal")
	hasAll(t, "personal", out, "No fork")
	if strings.Contains(out, "Earlier switch") {
		t.Fatalf("the switch of home is listed for the personal vault:\n%s", out)
	}
	hasAll(t, "home", p.must("", "vault", "fork", "home"), "Earlier switch")
}

// TestVaultForkFaults: every transport call of 'vault fork' show, resolve and accept fails once; each failure ends
// with a message, and the commands succeed when run again (fresh sweeps).
func TestVaultForkFaults(t *testing.T) {
	t.Parallel()
	w, a, p, _, _, _ := vaultForkWorld(t)
	freshSweep(t, faultCall, w, func(w *world) result { return w.of(a).run("", "vault", "fork", "home") })
	freshSweep(t, faultCall, w, func(w *world) result {
		r := w.of(a).run("y\n", "vault", "fork", "home", "resolve")
		if r.code != 0 {
			w.quiet(func() {
				if again := w.of(a).run("y\n", "vault", "fork", "home", "resolve"); again.code != 0 &&
					!strings.Contains(again.err, "no fork") {
					w.t.Fatalf("resolve after %q: %+v", r.err, again)
				}
			})
		}
		return r
	})
	resolved := w.fork(t)
	resolved.of(a).must("y\n", "vault", "fork", "home", "resolve")
	freshSweep(t, faultCall, resolved, func(w *world) result {
		r := w.of(p).run("y\n", "vault", "fork", "home", "accept")
		if r.code != 0 {
			w.quiet(func() {
				if again := w.of(p).run("y\n", "vault", "fork", "home", "accept"); again.code != 0 &&
					!strings.Contains(again.err, "no fork") {
					w.t.Fatalf("accept after %q: %+v", r.err, again)
				}
				hasAll(w.t, "phone reads", w.of(p).must("", "item", "list", "--vault", "home"), "wifi")
			})
		}
		return r
	})
}

// TestVaultForkServerShorter (03 FR-6): a server that restored a backup without writing anything after it serves a
// branch that ends before the device's entry at the fork point; the view says so instead of inventing an entry.
// Without a copy of the log that reaches the fork the device cannot compare and says why (07 CS-16).
func TestVaultForkServerShorter(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b := cs[0], cs[1]
	a.must("", "vault", "create", "--shared", "home")
	a.must("", "share", "home", "--with", "bob", "--role", "admin")
	a.must("", "share", "home", "--with", "carol", "--role", "write")
	b.must("", "vault", "list")
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	a.must("", "unshare", "home", "--with", "carol")
	w.srv = snap
	hasAll(t, "fork", a.must("", "vault", "fork", "home"), "forked at entry", "the server's branch:  ends before this entry",
		"reduced the rights of carol")
	// An account-log switch recorded earlier is not a switch of this vault.
	rewriteState(t, a, func(st *sync.ClientState) {
		st.Switches = append(st.Switches, sync.Switch{At: uint64(w.clock)})
	})
	if out := a.must("", "vault", "fork", "personal"); strings.Contains(out, "Earlier switch") {
		t.Fatalf("an account switch is listed for the personal vault:\n%s", out)
	}
	rewriteState(t, a, func(st *sync.ClientState) { st.Copies = nil })
	a.fail("keeps no copy of the log", "", "vault", "fork", "home")
	a.fail("keeps no copy of the log", "y\n", "vault", "fork", "home", "accept")
}

// TestOrgForkResolveQuorum (03 FR-7, 13 QR-3): in an org with threshold 2 the resolution of a fork is a proposal;
// the device keeps its branch until another admin approved it.
func TestOrgForkResolveQuorum(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b := cs[0], cs[1]
	e := w.cli()
	e.initAccount("eve")
	a.must("y\n", "org", "role", "family", "bob", "admin")
	a.must("y\n", "org", "propose", "family", "threshold", "2")
	st, _ := localState(t, a)
	fam := "org-" + shortID(st.Orgs[0].Org.Org) // bob's local name of the org
	b.must("", "org", "members", fam)
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	a.must("y\n", "org", "remove", "family", "carol")
	w.srv = snap
	e.must("", "org", "join", invitationRE.FindString(b.must("", "org", "invite", fam)))
	b.must("y\n", "org", "admit", fam)
	out := a.must("y\n", "org", "fork", "family", "resolve")
	hasAll(t, "resolve", out, "carol gets no role", "Proposed the resolution (", "1 of 2 approvals")
	hasAll(t, "relay", b.must("", "org", "proposals", fam), "resolve a fork of the org log", "abandon entry", "1/2", "approved by alice")
	a.fail("does not resolve this fork", "y\n", "org", "fork", "family", "accept")
}

// TestOrgForkRoleCarry (03 FR-7, OL-6): a role reduction on the device's branch is carried over to the server's
// branch with its role; an admin demoted on the server's branch cannot sign the resolution, and nothing is appended.
func TestOrgForkRoleCarry(t *testing.T) {
	t.Parallel()
	t.Run("carry", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		cs := family(t, w, "alice", "bob", "carol")
		a, b := cs[0], cs[1]
		e := w.cli()
		e.initAccount("eve")
		a.must("y\n", "org", "role", "family", "bob", "admin")
		a.must("y\n", "org", "role", "family", "carol", "admin")
		st, _ := localState(t, a)
		fam := "org-" + shortID(st.Orgs[0].Org.Org)
		b.must("", "org", "members", fam)
		snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
		a.must("y\n", "org", "role", "family", "carol", "member")
		w.srv = snap
		e.must("", "org", "join", invitationRE.FindString(b.must("", "org", "invite", fam)))
		b.must("y\n", "org", "admit", fam)
		hasAll(t, "resolve", a.must("y\n", "org", "fork", "family", "resolve"),
			"carried over to the server's branch: carol gets member", "Resolved the fork of org family")
		hasAll(t, "members", a.must("", "org", "members", "family"), "carol")
		for _, l := range strings.Split(a.must("", "org", "members", "family"), "\n") {
			if strings.Contains(l, "carol") && !strings.Contains(l, "member") {
				t.Fatalf("carol keeps her role after the carry-over: %q", l)
			}
		}
	})
	t.Run("demoted", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		cs := family(t, w, "alice", "bob", "carol", "dave")
		a, c := cs[0], cs[2]
		a.must("y\n", "org", "role", "family", "carol", "admin")
		st, _ := localState(t, c)
		fam := "org-" + shortID(st.Orgs[0].Org.Org)
		c.must("", "org", "members", fam)
		snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
		c.must("y\n", "org", "remove", fam, "dave")
		w.srv = snap
		a.must("y\n", "org", "role", "family", "carol", "member")
		before := a.must("", "org", "members", "family")
		// refused before the user is asked: carol is no admin at the head of the server's branch (FR-8)
		if r := c.fail("cannot resolve the fork", "y\n", "org", "fork", fam, "resolve"); strings.Contains(r.out,
			"Keep the server's branch") {
			t.Fatalf("asked before the authorisation was checked:\n%s", r.out)
		}
		if after := a.must("", "org", "members", "family"); after != before {
			t.Fatalf("the refused resolution changed the org:\n%s\n%s", before, after)
		}
	})
}
