package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// TestTransportFaults fails every transport call of the main commands once (fault sweep): every failure ends in an
// error message, and the commands work again afterwards.
func TestTransportFaults(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")

	n := 0
	w.sweep(func() result { return a.run("", "status") })
	w.sweep(func() result {
		n++
		return a.run("pw\n", "item", "add", "--title", fmt.Sprintf("t%d", n), "--password")
	})
	w.sweep(func() result { n++; return a.run("", "vault", "create", fmt.Sprintf("v%d", n)) })
	w.sweep(func() result { return a.run("", "read", "symbolon://prod/K") })
	w.sweep(func() result { return a.run("", "item", "get", "K", "--vault", "prod") })
	w.sweep(func() result {
		n++
		title := fmt.Sprintf("rm%d", n)
		w.quiet(func() { a.must("pw\n", "item", "add", "--title", title, "--password") })
		return a.run("y\n", "item", "rm", title)
	})
	a.must("", "status")
}

// TestJoinFaults sweeps the joining flows (pairing, recovery, confirmation) on both sides.
func TestJoinFaults(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	w.sweep(func() result {
		b := w.cli()
		w.onSleep = func() bool {
			w.quiet(func() { a.run(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept") })
			return false
		}
		return b.run("", "pair", "--server", origin, "--account", "alice")
	})
	w.sweep(func() result {
		b := w.cli()
		w.onSleep = func() bool {
			a.run(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
			return false
		}
		var r result
		w.quiet(func() { r = b.run("", "pair", "--server", origin, "--account", "alice") })
		if r.code != 0 {
			return result{code: 0}
		}
		return r
	})
	i := 0
	w.sweep(func() result {
		i++
		w.clock += 3600 // the server allows 10 recovery fetches per hour; each run is a new hour
		return w.cli().run("y\n"+codes[i%8]+"\n", "recover", "--server", origin, "--account", "alice")
	})
	// Confirmation, both sides. A completed confirmation removes its code, so every run takes the next one.
	j := 0
	w.sweep(func() result {
		r := w.cli()
		var res result
		j++
		code := codes[j%8]
		w.quiet(func() { res = r.run("y\n"+code+"\n", "recover", "--server", origin, "--account", "alice") })
		if res.code != 0 {
			return result{}
		}
		w.onSleep = func() bool {
			w.quiet(func() { a.run(lastCode(r.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept") })
			return false
		}
		return r.run("", "confirm")
	})
}

// TestMoreFaults sweeps the remaining device commands.
func TestMoreFaults(t *testing.T) {
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	a.must("JBSWY3DPEHPK3PXP\n", "item", "add", "--title", "otp", "--totp")
	dir := t.TempDir()
	tpl := dir + "/t"
	noErr(t, writeFile(tpl, "{{ symbolon://prod/K }}"))
	n := 0
	w.sweep(func() result { return a.run("", "vault", "list") })
	w.sweep(func() result { return a.run("", "devices") })
	w.sweep(func() result { return a.run("", "totp", "otp") })
	w.sweep(func() result { return a.run("", "item", "list", "--vault", "prod") })
	w.sweep(func() result { n++; return a.run("", "item", "edit", "K", "--vault", "prod", "--tag", fmt.Sprint(n)) })
	w.sweep(func() result { return a.run("", "run", "--env", "prod", "--", "true") })
	w.sweep(func() result { return a.run("", "inject", "-i", tpl, "-o", dir+"/out") })
	// devices rm: each run removes a fresh recovery code (and rotates, re-anchors, revokes).
	i := 0
	w.sweep(func() result {
		i++
		var id string
		w.quiet(func() {
			out := a.must("", "devices")
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
					id = strings.Fields(l)[0]
				}
			}
		})
		if id == "" {
			return result{}
		}
		return a.run("y\n", "devices", "rm", id)
	})
	_ = codes
	// Machine approve and accept.
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	w.sweep(func() result {
		// The request of an earlier, failed run has expired; without this every later approve would see several
		// waiting machines and stop before the call under test.
		w.mreqs = map[logs.ID]*memRequest{}
		m := w.cli()
		var r result
		w.onSleep = func() bool {
			r = a.run(strings.ToLower(lastCode(m.out.String(), "Machine fingerprint"))+"\n", "machine", "approve",
				"--vault", "prod")
			return false
		}
		ir := m.run("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
		w.onSleep = nil
		if r.code != 0 {
			return r
		}
		if ir.code != 0 {
			w.t.Fatalf("init after approve: %s", ir.err)
		}
		if acc := m.run("", "machine", "accept", "--name", "prod"); acc.code != 0 {
			w.t.Fatalf("accept after approve: %s", acc.err)
		}
		return r
	})
}

func lineWith(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

func writeFile(path, s string) error { return os.WriteFile(path, []byte(s), 0o600) }
