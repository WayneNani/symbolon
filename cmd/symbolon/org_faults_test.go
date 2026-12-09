package main

import (
	"fmt"
	"strings"
	"testing"
)

// recoveryID returns the id of an active recovery authority of the device's account.
func recoveryID(c *cli) string {
	for _, l := range strings.Split(c.must("", "devices"), "\n") {
		if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
			return strings.Fields(l)[0]
		}
	}
	return ""
}

// The TestOrgFaults* tests sweep the org commands the other sweeps leave out: invite, contact add, org vaults, and
// both sides of joining and admitting. One test per command, each from the same starting point (orgFaultsWorld), so
// that they run in parallel: as one test they took over five minutes under -race (docs/ci.md "Laufzeit").

// orgFaultsWorld returns a world where alice owns the org "family" and bob is an admitted member. After the sweep it
// checks that both accounts are still usable.
func orgFaultsWorld(t *testing.T) (w *world, a *cli) {
	t.Parallel()
	w = newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	t.Cleanup(func() {
		if !t.Failed() {
			a.must("", "status")
			b.must("", "status")
		}
	})
	return w, a
}

// orgNewcomer creates a fresh account and an invitation of alice's org for it.
func orgNewcomer(w *world, a *cli) (*cli, string) {
	c := w.cli()
	c.initAccount(fmt.Sprintf("j%d", len(w.handles)))
	return c, invitationRE.FindString(a.must("", "org", "invite", "family"))
}

func TestOrgFaultsInvite(t *testing.T) {
	w, a := orgFaultsWorld(t)
	w.sweep(func() result { return a.run("", "org", "invite", "family") })
}

func TestOrgFaultsContactAdd(t *testing.T) {
	w, a := orgFaultsWorld(t)
	w.sweep(func() result { return a.run("", "contact", "add", "bob") })
}

func TestOrgFaultsVaultCreate(t *testing.T) {
	w, a := orgFaultsWorld(t)
	n := 0
	w.sweep(func() result { n++; return a.run("", "vault", "create", "--org", "family", fmt.Sprintf("f%d", n)) })
}

func TestOrgFaultsJoin(t *testing.T) {
	w, a := orgFaultsWorld(t)
	w.sweep(func() result {
		var c *cli
		var inv string
		w.quiet(func() { c, inv = orgNewcomer(w, a) })
		return c.run("", "org", "join", inv)
	})
}

func TestOrgFaultsAdmit(t *testing.T) {
	w, a := orgFaultsWorld(t)
	w.sweep(func() result {
		w.quiet(func() {
			c, inv := orgNewcomer(w, a)
			c.must("", "org", "join", inv)
		})
		return a.run("y\n", "org", "admit", "family")
	})
}
