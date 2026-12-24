package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// unsettled reports what the server's data of a vault still owes after a removal: a rotate after the last revoke
// (05 RV-7) that names the last head before it (04 HD-12), so that nothing older can be added.
func unsettled(w *world, v logs.ID) error {
	var last *logs.Entry
	for _, raw := range w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}) {
		e, err := logs.Decode(raw)
		if err != nil {
			return err
		}
		if e.Type == logs.TypeRevoke || e.Type == logs.TypeRotate {
			last = e
		}
	}
	if last == nil || last.Type == logs.TypeRevoke {
		return errors.New("the last removal has no rotation")
	}
	end := logs.NoHead()
	for i, raw := range w.srv.Heads(v) {
		r, err := sync.DecodeHeadRecord(raw)
		if err != nil {
			return err
		}
		sh, err := items.DecodeSignedHead(r.Head)
		if err != nil {
			return err
		}
		if sh.Head.VaultLog.Seq < last.Seq {
			end = logs.BindHead(logs.HeadRef{Seq: uint64(i), Hash: logs.Hash(sh.HeadHash)})
		}
	}
	if got := logs.BoundHead(last); got != end {
		return fmt.Errorf("the rotation names %+v, the last head before it is %+v", got, end)
	}
	return nil
}

// removalSweep breaks every server call of a removal once and lets an admin (by) run a command after it: if the removal
// of the member landed, the vault, which by knows under name, must then be rotated.
func removalSweep(t *testing.T, w *world, v logs.ID, by *cli, name string, removal func(w *world) result) {
	t.Helper()
	before := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}))
	freshSweep(t, faultCall, w, func(w *world) result {
		r := removal(w)
		w.quiet(func() {
			w.of(by).must("", "status")
			if len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v})) == before {
				return // the removal itself did not land
			}
			if err := unsettled(w, v); err != nil {
				w.t.Errorf("exit %d (%s): %v", r.code, strings.TrimSpace(r.err), err)
			}
			hasAll(w.t, "vault", w.of(by).must("", "item", "get", "--reveal", "--vault", name, "db"), "hunter2")
		})
		return r
	})
}

// TestRemovalSweep (05 RV-7, 04 HD-12): whichever server call of a removal fails, the next command of an admin leaves
// the vault rotated, and it stays usable.
func TestRemovalSweep(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*teamCLI, logs.ID) {
		tm, _ := opsTeam(t)
		return tm, vaultIDOf(t, tm.a, "ops")
	}
	t.Run("unshare", func(t *testing.T) {
		tm, v := setup(t)
		tm.a.must("", "share", "ops", "--with", "bob", "--role", "write")
		tm.a.must("", "share", "ops", "--with", "carol", "--role", "admin")
		tm.b.must("", "status")
		tm.c.must("", "status")
		unshare := func(w *world) result { return w.of(tm.a).run("", "unshare", "ops", "--with", "bob") }
		removalSweep(t, tm.w, v, tm.a, "ops", unshare)
		removalSweep(t, tm.w, v, tm.c, v.String()[:12], unshare) // another admin's device completes it
	})
	t.Run("offboarding", func(t *testing.T) {
		tm, v := setup(t)
		tm.a.must("", "share", "ops", "--with", "bob", "--role", "write")
		tm.b.must("", "status")
		removalSweep(t, tm.w, v, tm.a, "ops", func(w *world) result { return w.of(tm.a).run("y\n", "org", "offboard", "team", "bob") })
	})
	t.Run("expired grant", func(t *testing.T) {
		tm, v := setup(t)
		tm.a.must("", "share", "ops", "--with", "bob", "--role", "write", "--until", "1h")
		tm.b.must("", "status")
		tm.w.clock += 3600
		removalSweep(t, tm.w, v, tm.a, "ops", func(w *world) result { return w.of(tm.a).run("", "vault", "list") })
	})
	t.Run("break-glass veto", func(t *testing.T) {
		tm, v := setup(t)
		tm.a.must("", "breakglass", "setup", "ops", "--responder", "dave", "--wait", "0s", "--duration", "15m")
		tm.d.must("", "breakglass", "request", v.String())
		tm.a.must("", "vault", "list") // releases
		tm.d.must("", "status")
		removalSweep(t, tm.w, v, tm.a, "ops", func(w *world) result { return w.of(tm.a).run("", "breakglass", "veto", "ops", "dave") })
	})
}

// TestRotationPendingNotice (05 RV-7): a member who writes but is no admin is told on every command that the vault's
// key was not changed yet, and may still write; the admin's next command changes it.
func TestRotationPendingNotice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b, c := cs[0], cs[1], cs[2]
	a.must("", "vault", "create", "--shared", "team")
	a.must("pw\n", "item", "add", "--vault", "team", "--title", "Router", "--password")
	a.must("", "share", "team", "--with", "carol", "--role", "write")
	a.must("", "share", "team", "--with", "bob", "--role", "read")
	b.must("", "status")
	c.must("", "status")
	v := vaultIDOf(t, a, "team")
	w.appendFail, w.appendPass = logs.KindVault, 1 // the revoke lands, the rotate does not
	a.fail("injected", "", "unshare", "team", "--with", "bob")
	w.appendFail = ""
	for range 2 {
		if r := c.run("", "status"); r.code != 0 || !strings.Contains(r.err, "its key was not changed yet") {
			t.Fatalf("exit %d: %s", r.code, r.err)
		}
	}
	c.must("pw2\n", "item", "add", "--vault", v.String()[:12], "--title", "Printer", "--password")
	hasAll(t, "admin", a.run("", "status").err, "the key of a vault was changed")
	if err := unsettled(w, v); err != nil {
		t.Fatal(err)
	}
	if r := c.run("", "status"); strings.Contains(r.err, "not changed yet") {
		t.Fatalf("after the rotation: %s", r.err)
	}
	hasAll(t, "carol's item", a.must("", "item", "get", "--reveal", "--vault", "team", "Printer"), "pw2")
}
