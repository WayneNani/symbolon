package main

import (
	"fmt"
	"strings"
	"testing"
)

// TestStoreFaults fails every save, then every load, of the local data directory during the main device
// commands, one at a time: each run ends with an error message (or succeeds when the failed write was not needed),
// never with a panic, and the device works again afterwards.
func TestStoreFaults(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := 0
	for _, load := range []bool{false, true} {
		w.storeSweep(load, func() result { n++; return w.cli().tryInit(fmt.Sprintf("u%d", n)) })
	}
	a := w.cli()
	codes := a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	for _, load := range []bool{false, true} {
		w.storeSweep(load, func() result { return a.run("", "status") })
		w.storeSweep(load, func() result {
			n++
			return a.run("pw\n", "item", "add", "--title", fmt.Sprintf("t%d", n), "--password")
		})
		w.storeSweep(load, func() result { n++; return a.run("", "vault", "create", fmt.Sprintf("v%d", n)) })
		w.storeSweep(load, func() result { return a.run("", "read", "symbolon://prod/K") })
		w.storeSweep(load, func() result {
			n++
			return w.cli().run("y\n"+codes[n%8]+"\n", "recover", "--server", origin, "--account", "alice")
		})
		w.clock += 3600 // recovery fetches are limited per hour
	}
	a.must("", "status")
}

// TestMoreStoreFaults sweeps the storage of the joining, sharing and machine commands: failing saves and failing
// loads in two worlds that run in parallel.
func TestMoreStoreFaults(t *testing.T) {
	t.Parallel()
	for _, load := range []bool{false, true} {
		t.Run(fmt.Sprintf("load=%v", load), func(t *testing.T) {
			t.Parallel()
			moreStoreFaults(t, load)
		})
	}
}

func moreStoreFaults(t *testing.T, load bool) {
	base := newWorld(t)
	a, b := base.cli(), base.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	a.must("", "vault", "create", "--shared", "x")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	rid := recoveryID(a)
	f := faultSave
	if load {
		f = faultLoad
	}
	// Every sweep starts from base (freshSweep); the operations of opening alice's device are swept by TestStoreFaults.
	skip := openCost(t, f, base, a)
	sweeps := []struct {
		name string
		skip int
		run  func(w *world) result
	}{
		{"org-create", skip, func(w *world) result { return w.of(a).run("", "org", "create", "o1") }},
		{"contact-add", skip, func(w *world) result { return w.of(a).run("", "contact", "add", "bob") }},
		{"group-set", skip, func(w *world) result { return w.of(a).run("", "group", "set", "family", "g1", "bob") }},
		{"share", skip, func(w *world) result { return w.of(a).run("", "share", "x", "--with", "bob") }},
		{"unshare", skip, func(w *world) result {
			w.quiet(func() { w.of(a).must("", "share", "x", "--with", "bob") })
			return w.of(a).run("", "unshare", "x", "--with", "bob")
		}},
		{"item-edit", skip, func(w *world) result { return w.of(a).run("", "item", "edit", "K", "--vault", "prod", "--tag", "t") }},
		{"item-rm", skip, func(w *world) result {
			w.quiet(func() { w.of(a).must("pw\n", "item", "add", "--title", "rm1", "--password") })
			return w.of(a).run("y\n", "item", "rm", "rm1")
		}},
		{"org-join", 0, func(w *world) result {
			c := w.cli()
			var inv string
			w.quiet(func() {
				c.initAccount("joiner")
				inv = invitationRE.FindString(w.of(a).must("", "org", "invite", "family"))
			})
			return c.run("", "org", "join", inv)
		}},
		{"pair", 0, func(w *world) result {
			c := w.cli()
			w.onSleep = func() bool {
				w.quiet(func() { w.of(a).run(lastCode(c.out.String(), "Pairing code")+"\ny\n", "pair", "--accept") })
				return false
			}
			return c.run("", "pair", "--server", origin, "--account", "alice")
		}},
		{"machine", 0, func(w *world) result {
			m := w.cli()
			var r result
			w.onSleep = func() bool {
				w.quiet(func() {
					r = w.of(a).run(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine",
						"approve", "--vault", "prod")
				})
				return false
			}
			ir := m.run("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
			w.onSleep = nil
			if r.code != 0 || ir.code != 0 {
				return ir
			}
			if acc := m.run("", "machine", "accept", "--name", "prod"); acc.code != 0 {
				return acc
			}
			if rd := m.run("", "read", "symbolon://prod/K"); rd.code != 0 {
				return rd
			}
			return m.run("", "machine", "status")
		}},
		{"devices-rm", skip, func(w *world) result { return w.of(a).run("y\n", "devices", "rm", rid) }},
	}
	t.Run("sweeps", func(t *testing.T) {
		for _, sw := range sweeps {
			t.Run(sw.name, func(t *testing.T) {
				t.Parallel()
				freshSweepFrom(t, f, base, sw.skip, sw.run)
			})
		}
	})
	a.must("", "status")
}
