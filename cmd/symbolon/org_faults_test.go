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

// TestOrgFaults sweeps the org commands the other sweeps leave out: invite, contact add, org vaults, and both
// sides of joining and admitting.
func TestOrgFaults(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	n := 0
	w.sweep(func() result { return a.run("", "org", "invite", "family") })
	w.sweep(func() result { return a.run("", "contact", "add", "bob") })
	w.sweep(func() result { n++; return a.run("", "vault", "create", "--org", "family", fmt.Sprintf("f%d", n)) })
	newcomer := func() (*cli, string) {
		c := w.cli()
		c.initAccount(fmt.Sprintf("j%d", len(w.handles)))
		return c, invitationRE.FindString(a.must("", "org", "invite", "family"))
	}
	w.sweep(func() result {
		var c *cli
		var inv string
		w.quiet(func() { c, inv = newcomer() })
		return c.run("", "org", "join", inv)
	})
	w.sweep(func() result {
		w.quiet(func() {
			c, inv := newcomer()
			c.must("", "org", "join", inv)
		})
		return a.run("y\n", "org", "admit", "family")
	})
	a.must("", "status")
	b.must("", "status")
}
