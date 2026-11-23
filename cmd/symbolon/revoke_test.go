package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// unrevoked returns the lines of 'devices' on c that show an authority removed in the account log but never
// revoked at the server (05 RV-5). Listing the devices opens the device, which resumes pending revocations first.
func unrevoked(w *world, c *cli) []string {
	w.t.Helper()
	var out []string
	w.quiet(func() {
		for _, l := range strings.Split(c.must("", "devices"), "\n") {
			if !strings.Contains(l, "REMOVED") {
				continue
			}
			id := strings.Fields(l)[0]
			if !slices.ContainsFunc(w.revoked, func(r logs.ID) bool { return strings.HasPrefix(r.String(), id) }) {
				out = append(out, l)
			}
		}
	})
	return out
}

// isRevoked reports whether the authority with the short id was revoked at the server.
func isRevoked(w *world, short string) bool {
	return slices.ContainsFunc(w.revoked, func(r logs.ID) bool { return strings.HasPrefix(r.String(), short) })
}

// TestRevokeBeforeReanchor (05 RV-5, OI-140): the server-side revocation of a removed device, of the used recovery
// code and of the emergency authority happens right after the rotation is uploaded, before the re-anchoring of
// other logs; a failing re-anchoring (here: the org anchor's upload) no longer leaves them with their sessions.
func TestRevokeBeforeReanchor(t *testing.T) {
	t.Parallel()
	t.Run("devices rm", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.cli()
		a.initAccount("alice")
		a.must("", "org", "create", "family")
		b := pairWith(w, a, "alice")
		id := thisDevice(b)
		w.appendFail = logs.KindOrg
		a.fail("injected", "y\n", "devices", "rm", id)
		if !isRevoked(w, id) {
			t.Fatal("the removed device was not revoked before the re-anchoring")
		}
		w.appendFail = ""
		if u := unrevoked(w, a); len(u) != 0 {
			t.Fatalf("not revoked: %q", u)
		}
		if out := a.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
			t.Fatalf("the org is not re-anchored by the next command: %s", out)
		}
	})
	t.Run("recovery", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.cli()
		codes := a.initAccount("alice")
		a.must("", "org", "create", "family")
		r := w.cli()
		r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
		w.appendFail = logs.KindOrg
		r.fail("injected", "I recognise this history\n", "confirm", "--history")
		if len(w.revoked) != 1 {
			t.Fatalf("the used recovery code was not revoked before the re-anchoring: %v", w.revoked)
		}
		w.appendFail = ""
		if u := unrevoked(w, r); len(u) != 0 {
			t.Fatalf("not revoked: %q", u)
		}
		// confirm again: the recovery is complete, nothing is revoked twice
		r.must("", "confirm")
		if len(w.revoked) != 1 {
			t.Fatalf("revoked again: %v", w.revoked)
		}
	})
	t.Run("emergency veto", func(t *testing.T) {
		t.Parallel()
		w, a, _, c, id := emergencyBase(t)
		w.appendFail = logs.KindOrg
		a.fail("injected", "y\n", "emergency", "veto", id)
		if len(w.revoked) != 1 {
			t.Fatalf("the emergency authority was not revoked before the re-anchoring: %v", w.revoked)
		}
		w.appendFail = ""
		c.fail("no single emergency request", "y\n", "emergency", "approve", id) // the server dropped the setup
		if u := unrevoked(w, a); len(u) != 0 {
			t.Fatalf("not revoked: %q", u)
		}
	})
}

// TestRevokeResume (05 RV-5, 07 §2 revocations): a revocation the server refuses stays pending in the client state
// and every later command retries it until it is done; the command reports it. A revocation the server answers
// with "not found" (revoked already, an earlier reply lost) is done. A revocation whose removal never reached the
// server (the validated account log shows the authority active) is dropped, never sent.
func TestRevokeResume(t *testing.T) {
	t.Parallel()
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.cli()
		a.initAccount("alice")
		a.must("", "org", "create", "family")
		b := pairWith(w, a, "alice")
		id := thisDevice(b)
		w.revokeErr = sync.ErrForbidden
		a.fail("forbidden", "y\n", "devices", "rm", id)
		// still refused: the next command reports it and keeps the revocation
		if r := a.run("", "status"); r.code != 0 || !strings.Contains(r.err, "revocation") {
			t.Fatalf("status with a refused revocation: %d %s", r.code, r.err)
		}
		w.revokeErr = nil
		r := a.run("", "status")
		if r.code != 0 || !strings.Contains(r.err, "revoked 1 removed authority(ies)") || !isRevoked(w, id) {
			t.Fatalf("status after the server accepts: %d %s %v", r.code, r.err, w.revoked)
		}
		n := len(w.revoked)
		a.must("", "status")
		if len(w.revoked) != n {
			t.Fatal("revoked twice")
		}
		// the re-anchoring that the refused revocation skipped is completed (RV-2a)
		if out := a.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
			t.Fatalf("org after the resume: %s", out)
		}
		b.fail("removed", "", "status")
	})
	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.cli()
		a.initAccount("alice")
		b := pairWith(w, a, "alice")
		w.revokeErr = sync.ErrNotFound
		a.must("y\n", "devices", "rm", thisDevice(b))
		w.revokeErr = nil
		calls := w.calls
		a.must("", "status")
		w.calls = calls
		if len(w.revoked) != 0 {
			t.Fatalf("a revocation the server reported done was sent again: %v", w.revoked)
		}
	})
	t.Run("removal never landed", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.cli()
		a.initAccount("alice")
		b := pairWith(w, a, "alice")
		id := thisDevice(b)
		w.appendFail = logs.KindAccount
		a.fail("injected", "y\n", "devices", "rm", id)
		w.appendFail = ""
		a.must("", "status")
		if len(w.revoked) != 0 {
			t.Fatalf("an authority active in the account log was revoked: %v", w.revoked)
		}
		b.must("", "status") // still a device of the account, with its sessions
		a.must("y\n", "devices", "rm", id)
		if !isRevoked(w, id) {
			t.Fatal("not revoked after the removal")
		}
	})
}

// TestRecoveryRevokeFaults breaks every transport call and every store write of completing a recovery ('confirm
// --history': pre-rotation sync, removal of the used code, rotation, revocation, re-anchoring of the org) once, each
// time in a fresh world. Whatever fails, every authority the account log shows removed is revoked at the server
// once the next command ran, and 'confirm' completes a recovery that did not happen (05 §4 step 9, RV-5).
func TestRecoveryRevokeFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	codes := a.initAccount("alice")
	a.must("", "org", "create", "family")
	r := base.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	for _, f := range []fault{faultCall, faultSave} {
		freshSweep(t, f, base, func(w *world) result {
			res := w.of(r).run("I recognise this history\n", "confirm", "--history")
			if res.code == 0 {
				return res
			}
			if u := unrevoked(w, w.of(r)); len(u) != 0 {
				w.t.Errorf("not revoked at the server after the failure %q: %q", res.err, u)
			}
			w.quiet(func() {
				w.of(r).must("I recognise this history\n", "confirm", "--history")
				if u := unrevoked(w, w.of(r)); len(u) != 0 || len(w.revoked) == 0 {
					w.t.Errorf("after completing the recovery: %q %v", u, w.revoked)
				}
			})
			return res
		})
	}
}
