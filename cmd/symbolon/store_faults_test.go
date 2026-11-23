package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// TestStoreFaults fails every save, then every load, of the local data directory during the main device
// commands, one at a time: each run ends with an error message (or succeeds when the failed write was not needed),
// never with a panic, and the device works again afterwards.
func TestStoreFaults(t *testing.T) {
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

// TestMoreStoreFaults sweeps the storage of the joining, sharing and machine commands.
func TestMoreStoreFaults(t *testing.T) {
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	codes := a.initAccount("alice")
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
	n := 0
	for _, load := range []bool{false, true} {
		sweep := func(fn func() result) { t.Helper(); w.storeSweep(load, fn) }
		sweep(func() result { n++; return a.run("", "org", "create", fmt.Sprintf("o%d", n)) })
		sweep(func() result { return a.run("", "contact", "add", "bob") })
		sweep(func() result { n++; return a.run("", "group", "set", "family", fmt.Sprintf("g%d", n), "bob") })
		sweep(func() result {
			w.quiet(func() { a.run("", "unshare", "x", "--with", "bob") })
			return a.run("", "share", "x", "--with", "bob")
		})
		sweep(func() result {
			w.quiet(func() { a.run("", "share", "x", "--with", "bob") })
			return a.run("", "unshare", "x", "--with", "bob")
		})
		sweep(func() result { n++; return a.run("", "item", "edit", "K", "--vault", "prod", "--tag", fmt.Sprint(n)) })
		sweep(func() result {
			n++
			title := fmt.Sprintf("rm%d", n)
			w.quiet(func() { a.must("pw\n", "item", "add", "--title", title, "--password") })
			return a.run("y\n", "item", "rm", title)
		})
		sweep(func() result {
			c := w.cli()
			var inv string
			w.quiet(func() {
				c.initAccount(fmt.Sprintf("j%d", len(w.handles)))
				inv = invitationRE.FindString(a.must("", "org", "invite", "family"))
			})
			return c.run("", "org", "join", inv)
		})
		sweep(func() result {
			c := w.cli()
			w.onSleep = func() bool {
				w.quiet(func() { a.run(lastCode(c.out.String(), "Pairing code")+"\ny\n", "pair", "--accept") })
				return false
			}
			return c.run("", "pair", "--server", origin, "--account", "alice")
		})
		sweep(func() result {
			w.mreqs = map[logs.ID]*memRequest{}
			m := w.cli()
			var r result
			w.onSleep = func() bool {
				w.quiet(func() {
					r = a.run(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve",
						"--vault", "prod")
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
		})
		w.clock += 3600
	}
	// devices rm last: an interrupted rotation leaves the org without its anchor (reported separately).
	for _, load := range []bool{false, true} {
		w.storeSweep(load, func() result {
			var id string
			w.quiet(func() { id = recoveryID(a) })
			if id == "" {
				return result{}
			}
			return a.run("y\n", "devices", "rm", id)
		})
	}
	_ = codes
	a.must("", "status")
}
