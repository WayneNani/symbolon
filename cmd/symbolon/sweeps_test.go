package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Drift-free fault sweeps (freshSweep): every faulty run starts in a new world, so that the n-th operation is always
// the same operation of the command under test, and checks afterwards what the failure left behind.

// pairWith pairs a new device with the account of an existing device and returns it.
func pairWith(w *world, a *cli, handle string) *cli {
	w.t.Helper()
	b := w.cli()
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
		return false
	}
	b.must("", "pair", "--server", origin, "--account", handle)
	return b
}

// joinOrg lets b join an org of a and admits b.
func joinOrg(a, b *cli, org string) {
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", org)))
	a.must("y\n", "org", "admit", org)
}

// thisDevice returns the short id of a device from its status.
func thisDevice(c *cli) string {
	return strings.Fields(statusField(c.must("", "status"), "This device"))[0]
}

// rotationWorld: bob has a secrets vault with an item, an org of his own, membership in alice's org, a vault alice
// shares with him (write), a second device and a device that joined by recovery and is not confirmed yet.
type rotationWorld struct {
	alice, bob, second, unconfirmed *cli
}

func newRotationWorld(w *world) *rotationWorld {
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	codes := b.initAccount("bob")
	b.must("", "vault", "create", "prod")
	b.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	b.must("", "org", "create", "bobs")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.must("", "vault", "create", "--shared", "x")
	a.must("", "share", "x", "--with", "bob", "--role", "write")
	b2 := pairWith(w, b, "bob")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "bob")
	return &rotationWorld{alice: a, bob: b, second: b2, unconfirmed: r}
}

// TestDeviceRemovalFaults breaks every transport call of 'devices rm' (remove a device, rotate the account,
// re-anchor every vault and org, revoke the device at the server) once, each time in a fresh world. Whatever call
// fails, the next run on the device completes the operation from the journal or completes the pending rotation,
// and the vault data stays readable. A device that is not confirmed reports a pending rotation instead of
// completing it, and a vault that waits for the anchor of the rotated account instead of writing one.
func TestDeviceRemovalFaults(t *testing.T) {
	t.Parallel()
	var pending, anchor atomic.Int32
	base := newWorld(t)
	rw := newRotationWorld(base)
	id := thisDevice(rw.second)
	skip := openCost(t, faultCall, base, rw.bob)
	t.Run("sweep", func(t *testing.T) {
		freshSweepFrom(t, faultCall, base, skip, func(w *world) result {
			r := w.of(rw.bob).run("y\n", "devices", "rm", id)
			if r.code == 0 {
				return r
			}
			// What the failure left behind, without faults: the unconfirmed device first (it must not complete the
			// rotation), then bob, whose next run completes it.
			w.quiet(func() {
				u := w.of(rw.unconfirmed).run("", "status")
				if strings.Contains(u.out, "rotation is pending") {
					pending.Add(1)
				}
				if strings.Contains(u.err, "another device must re-anchor it") {
					anchor.Add(1)
				}
				bob := w.of(rw.bob)
				if st := bob.run("", "status"); st.code != 0 {
					w.t.Errorf("bob after the failure %q: %s", r.err, st.err)
				}
				if out := bob.must("", "item", "get", "K", "--vault", "prod", "--field", "api-key", "--reveal"); out != "v\n" {
					w.t.Errorf("bob reads %q after the failure %q", out, r.err)
				}
				if u := unrevoked(w, bob); len(u) != 0 { // RV-5: removed in the log means revoked at the server
					w.t.Errorf("not revoked at the server after the failure %q: %q", r.err, u)
				}
			})
			return r
		})
	})
	if pending.Load() == 0 {
		t.Error("no failure left a pending rotation that the unconfirmed device reported")
	}
	if anchor.Load() == 0 {
		t.Error("no failure left a vault waiting for the anchor that the unconfirmed device reported")
	}
}

// sharingWorld: alice has a secrets vault with an item, a TOTP item, an org with bob and carol, bob as a contact, a
// group, a shared vault shared with bob, an org vault and an active recovery code; bob reads the shared vault.
type sharingWorld struct {
	alice, bob, carol *cli
	safety            string // bob's safety number as alice sees it
	carolSafety       string // carol's (an org member, no contact yet)
	template          string // an inject template that reads prod/apikey
}

func newSharingWorld(w *world) *sharingWorld {
	a, b, c := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "apikey", "--key")
	a.must("JBSWY3DPEHPK3PXP\n", "item", "add", "--title", "otp", "--totp")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	joinOrg(a, c, "fam")
	sn := safetyRE.FindStringSubmatch(a.must("", "contact", "add", "bob"))[1]
	a.must("", "group", "set", "fam", "g", "bob")
	a.must("", "vault", "create", "--shared", "x")
	a.must("pw\n", "item", "add", "--vault", "x", "--type", "login", "--title", "wifi", "--password")
	a.must("", "share", "x", "--with", "bob", "--role", "write")
	a.must("", "vault", "create", "--org", "fam", "fv")
	b.must("", "item", "list", "--vault", "x")
	csn := safetyRE.FindStringSubmatch(c.must("", "contact", "add", "alice"))[1] // the same number on both sides
	tpl := filepath.Join(w.t.TempDir(), "tpl")
	noErr(w.t, writeFile(tpl, "{{ symbolon://prod/apikey }}"))
	return &sharingWorld{alice: a, bob: b, carol: c, safety: strings.TrimSpace(sn), carolSafety: strings.TrimSpace(csn),
		template: tpl}
}

// sharingCommands are the device commands that read vault items, run in a copy of a sharingWorld.
func sharingCommands(sw *sharingWorld) []struct {
	name string
	run  func(w *world) result
} {
	a := func(w *world, stdin string, args ...string) result { return w.of(sw.alice).run(stdin, args...) }
	return []struct {
		name string
		run  func(w *world) result
	}{
		{"status", func(w *world) result { return a(w, "", "status") }},
		{"item-add", func(w *world) result { return a(w, "pw\n", "item", "add", "--title", "new", "--password") }},
		{"item-get", func(w *world) result { return a(w, "", "item", "get", "apikey", "--vault", "prod") }},
		{"item-list", func(w *world) result { return a(w, "", "item", "list", "--vault", "prod") }},
		{"item-edit", func(w *world) result { return a(w, "", "item", "edit", "apikey", "--vault", "prod", "--tag", "t") }},
		{"item-rm", func(w *world) result { return a(w, "", "item", "rm", "apikey", "--vault", "prod", "--yes") }},
		{"totp", func(w *world) result { return a(w, "", "totp", "otp") }},
		{"vault-list", func(w *world) result { return a(w, "", "vault", "list") }},
		{"vault-create", func(w *world) result { return a(w, "", "vault", "create", "v2") }},
		{"vault-create-org", func(w *world) result { return a(w, "", "vault", "create", "--org", "fam", "v3") }},
		{"read", func(w *world) result { return a(w, "", "read", "symbolon://prod/apikey") }},
		{"run", func(w *world) result { return a(w, "", "run", "--env", "prod", "--", "true") }},
		{"inject", func(w *world) result {
			return a(w, "", "inject", "-i", sw.template, "-o", filepath.Join(w.of(sw.alice).home, "out"))
		}},
		{"org-create", func(w *world) result { return a(w, "", "org", "create", "o2") }},
		{"org-invite", func(w *world) result { return a(w, "", "org", "invite", "fam") }},
		{"org-members", func(w *world) result { return a(w, "", "org", "members", "fam") }},
		{"org-role", func(w *world) result { return a(w, "y\n", "org", "role", "fam", "bob", "admin") }},
		{"org-remove", func(w *world) result { return a(w, "", "org", "remove", "fam", "carol") }},
		{"group-set", func(w *world) result { return a(w, "", "group", "set", "fam", "g2", "bob", "--managers", "bob") }},
		{"share-group", func(w *world) result { return a(w, "", "share", "fv", "--with", "fam/g") }},
		{"share-handle", func(w *world) result { return a(w, "", "share", "x", "--with", "carol") }},
		{"unshare", func(w *world) result { return a(w, "", "unshare", "x", "--with", "bob") }},
		{"contact-add", func(w *world) result { return a(w, "", "contact", "add", "carol") }},
		{"contact-verify", func(w *world) result { return a(w, "", "contact", "verify", "bob", sw.safety) }},
		{"contact-verify-new", func(w *world) result { return a(w, "", "contact", "verify", "carol", sw.carolSafety) }},
		{"contact-list", func(w *world) result { return a(w, "", "contact", "list") }},
		{"bob-shared", func(w *world) result { return w.of(sw.bob).run("", "item", "list", "--vault", "x") }},
	}
}

// TestCommandReadFaults breaks every read of vault items of the device commands once (an item whose revision does
// not open, faultRead) and returns every read once with all plaintexts outside the schema (faultAlien, items a newer
// client wrote): the command ends with success or an error message (the reads for display names fall back to the
// id), and nothing panics.
func TestCommandReadFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	sw := newSharingWorld(base)
	skips := map[*cli]int{sw.alice: openCost(t, faultRead, base, sw.alice), sw.bob: openCost(t, faultRead, base, sw.bob)}
	for _, c := range sharingCommands(sw) {
		skip := skips[sw.alice]
		switch c.name {
		case "status":
			skip = 0 // the reads of opening the device, once
		case "bob-shared":
			skip = skips[sw.bob]
		}
		for _, f := range []fault{faultRead, faultAlien} {
			t.Run(fmt.Sprintf("%s/%d", c.name, f), func(t *testing.T) {
				t.Parallel()
				freshSweepFrom(t, f, base, skip, c.run)
			})
		}
	}
}

// TestCommandTransportFaults breaks every transport call of the sharing commands whose failed runs leave state
// behind (a vault, an org or a grant without its local record) once, each in a fresh copy of the world: the command
// fails with a message, and after a failed vault or org creation the name is either free for the next attempt or,
// when the failure came after the local record reached the server, taken by a usable vault or org.
func TestCommandTransportFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	sw := newSharingWorld(base)
	retry := map[string][]string{
		"vault-create":     {"vault", "create", "v2"},
		"vault-create-org": {"vault", "create", "--org", "fam", "v3"},
		"org-create":       {"org", "create", "o2"},
	}
	skip := openCost(t, faultCall, base, sw.alice)
	for _, c := range sharingCommands(sw) {
		switch c.name {
		case "vault-create", "vault-create-org", "org-create", "org-role", "share-group", "share-handle", "unshare",
			"contact-add", "contact-verify", "contact-verify-new", "org-members":
		default:
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			freshSweepFrom(t, faultCall, base, skip, func(w *world) result {
				r := c.run(w)
				if args, ok := retry[c.name]; ok && r.code != 0 {
					w.quiet(func() {
						again := w.of(sw.alice).run("", args...)
						if again.code != 0 && !strings.Contains(again.err, "exists") {
							w.t.Errorf("retry after %q: %s", r.err, again.err)
						}
						name := args[len(args)-1]
						list := w.of(sw.alice).must("", "vault", "list")
						if args[0] == "org" {
							w.of(sw.alice).must("", "org", "members", name)
						} else if !strings.Contains(list, name+" ") {
							w.t.Errorf("vault %s not listed after the retry: %s", name, list)
						}
					})
				}
				return r
			})
		})
	}
}

// TestKeyChangeFaults: while the server presents another key for a contact, contact add fails with the key change
// whether or not the new safety number can be fetched for the warning.
func TestKeyChangeFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a, b := base.cli(), base.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "fam")
	joinOrg(a, b, "fam")
	a.must("", "contact", "add", "bob")
	base.logTamper = substituteLog(t, base.handles["bob"])
	freshSweep(t, faultCall, base, func(w *world) result {
		r := w.of(a).run("", "contact", "add", "bob")
		if r.code == 0 {
			w.t.Fatal("contact add succeeded with a changed key")
		}
		return result{code: 0} // the failure under test; every run must fail
	})
}

// substituteLog returns a logTamper that serves another genesis as the account log of id (a key change).
func substituteLog(t *testing.T, id logs.ID) func(logs.LogID, [][]byte) [][]byte {
	idk, dk := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: id}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: id, Identity: logs.KeyOf(idk.Bundle()), Authority: logs.AuthorityRecord{
			ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(dk.Bundle()), Name: make([]byte, 100),
			Storage: logs.StorageHardware}, MinVersion: 1}})
	noErr(t, err)
	fake := [][]byte{g.Sign(idk, dk).Encode()}
	return func(l logs.LogID, out [][]byte) [][]byte {
		if l.ID == id {
			return fake
		}
		return out
	}
}

// TestConfirmFaults breaks every transport call, then every save, of the head confirmation of a recovered device
// (both sides run: the confirming device answers while the unconfirmed one waits), and every save of the
// confirmation by history: the device stays unconfirmed (read-only) after a failure, and is confirmed after a
// successful run.
func TestConfirmFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a, r := base.cli(), base.cli()
	codes := a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	confirm := func(w *world) result {
		rr, aa := w.of(r), w.of(a)
		w.onSleep = func() bool {
			aa.run(lastCode(rr.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept")
			return false
		}
		res := rr.run("", "confirm")
		w.onSleep = nil
		return res
	}
	check := func(w *world, res result) {
		w.quiet(func() {
			st := w.of(r).run("", "status")
			confirmed := strings.Contains(st.out, "joined by recovery, confirmed")
			if res.code == 0 && !confirmed {
				w.t.Errorf("confirmed run, status: %s %s", st.out, st.err)
			}
		})
	}
	for _, f := range []fault{faultCall, faultSave} {
		t.Run(fmt.Sprintf("accept/%d", f), func(t *testing.T) {
			t.Parallel()
			freshSweep(t, f, base, func(w *world) result { res := confirm(w); check(w, res); return res })
		})
	}
	t.Run("history", func(t *testing.T) {
		t.Parallel()
		freshSweep(t, faultSave, base, func(w *world) result {
			res := w.of(r).run("I recognise this history\n", "confirm", "--history")
			check(w, res)
			return res
		})
	})
}

// TestRotationStoreFaults breaks every save of 'devices rm' (the journal is written before the upload).
func TestRotationStoreFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	rw := newRotationWorld(base)
	id := thisDevice(rw.second)
	freshSweep(t, faultSave, base, func(w *world) result {
		r := w.of(rw.bob).run("y\n", "devices", "rm", id)
		if r.code != 0 {
			w.quiet(func() { w.of(rw.bob).must("", "status") })
		}
		return r
	})
}

// TestRotationReadFaults breaks every read of vault items of 'devices rm' (the re-anchoring reads the vault
// directory and the org records; one org record is malformed).
func TestRotationReadFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	rw := newRotationWorld(base)
	writeRaw(t, rw.bob, "", &items.Plain{Type: items.TypeNote, Title: "broken", Tags: []string{devicelayer.TagOrg},
		Fields: []items.Field{{Kind: items.KindText, Label: devicelayer.LabelOrg, Value: "zz"}}})
	id := thisDevice(rw.second)
	for _, f := range []fault{faultRead, faultAlien} {
		t.Run(fmt.Sprint(f), func(t *testing.T) {
			t.Parallel()
			freshSweep(t, f, base, func(w *world) result { return w.of(rw.bob).run("y\n", "devices", "rm", id) })
		})
	}
}

// TestInterruptedRotation: a rotation that broke off after its rotate entry reached the server is completed from
// the journal by the next run, and one that broke off between the remove-authority entry and the rotate entry is
// completed as a pending rotation (AL-5). Both completions are swept with failing transport calls and saves; every
// failure ends with a message and the run after it completes the operation.
func TestInterruptedRotation(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	rw := newRotationWorld(base)
	id := thisDevice(rw.second)
	remove := func(w *world) result { return w.of(rw.bob).run("y\n", "devices", "rm", id) }
	skip := openCost(t, faultCall, base, rw.bob)
	journal := stateAfter(t, base, skip, remove, func(w *world) bool {
		return strings.Contains(w.of(rw.bob).run("", "status").err, "an interrupted rotation is completed")
	})
	pending := stateAfter(t, base, skip, remove, func(w *world) bool {
		return strings.Contains(w.of(rw.unconfirmed).run("", "status").out, "rotation is pending")
	})
	// A journal whose entries do not decode: the run fails and leaves the journal for the next run.
	for _, part := range []string{"account", "vault"} {
		w := journal.fork(t)
		path := filepath.Join(w.of(rw.bob).home, fileJournal)
		raw, err := os.ReadFile(path)
		noErr(t, err)
		var j journalFile
		noErr(t, cbor.Unmarshal(raw, &j))
		if part == "account" {
			j.Account = [][]byte{{0xff}}
		} else {
			j.Vault = [][]byte{{0xff}}
		}
		bad, err := cbor.Marshal(j)
		noErr(t, err)
		noErr(t, os.WriteFile(path, bad, 0o600))
		w.of(rw.bob).fail("", "", "status")
		if after, _ := os.ReadFile(path); !bytes.Equal(after, bad) {
			t.Fatalf("%s: the journal changed", part)
		}
	}
	for _, tc := range []struct {
		name string
		st   *world
		f    fault
	}{{"journal-call", journal, faultCall}, {"journal-save", journal, faultSave}, {"pending-call", pending, faultCall}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			freshSweep(t, tc.f, tc.st, func(w *world) result {
				r := w.of(rw.bob).run("", "status")
				if r.code != 0 {
					w.quiet(func() {
						if out := w.of(rw.bob).must("", "devices"); !strings.Contains(lineWith(out, id), "REMOVED") {
							w.t.Errorf("the device is not removed after the completion: %s", out)
						}
					})
				}
				return r
			})
		})
	}
}

// TestMachineFlowFaults breaks every transport call, then every save, of a machine's enrolment (init with the
// approval on the owner's device, then accept), each in a fresh copy of the world. After a failure the machine
// status works (a grant accepted before its first fetch shows no cache).
func TestMachineFlowFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("", "vault", "create", "prod")
	a.must("v\n", "item", "add", "--vault", "prod", "--type", "api-key", "--title", "K", "--key")
	st := a.must("", "status")
	acct := strings.Trim(strings.Fields(statusField(st, "Account"))[1], "()")
	fp := statusField(st, "Account fingerprint")
	m := base.cli()
	enrol := func(w *world) result {
		mm, aa := w.of(m), w.of(a)
		var approve result
		w.onSleep = func() bool {
			approve = aa.run(strings.ToLower(lastCode(mm.out.String(), "Machine fingerprint"))+"\n", "machine",
				"approve", "--vault", "prod")
			return false
		}
		ir := mm.run("", "machine", "init", "--server", origin, "--account", acct, "--trust", fp)
		w.onSleep = nil
		if approve.code != 0 {
			return approve
		}
		if ir.code != 0 {
			return ir
		}
		acc := mm.run("", "machine", "accept", "--name", "prod")
		if acc.code != 0 {
			w.quiet(func() { mm.must("", "machine", "status") })
		}
		return acc
	}
	for _, f := range []fault{faultCall, faultSave} {
		t.Run(fmt.Sprint(f), func(t *testing.T) {
			t.Parallel()
			freshSweep(t, f, base, enrol)
		})
	}
}
