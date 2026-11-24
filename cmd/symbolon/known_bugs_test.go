package main

import (
	"strings"
	"testing"
)

// Reproductions of bugs this branch found; they are skipped until the production code is fixed (report of the
// branch cli-puffer). Remove the t.Skip line to reproduce.

// TestPairAfterOrgVaultBug (05 §3, PN-4, VL-7): a device paired to an account whose directory holds an org-owned
// vault must work. It does not: 'pair' runs refresh, which validates the org vault, before it merges the handover
// that carries the org pins; the vault fails with "unauthorised signer (VL-7)", the pairing ends with an error after
// the device record was written, and every later command on the new device fails the same way (pinOrgs only pins
// for devices that joined by recovery).
func TestPairAfterOrgVaultBug(t *testing.T) {
	t.Parallel()
	t.Skip("known bug: pairing after an org vault exists bricks the new device (cmd/symbolon/account_cmds.go pairRequest)")
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "org", "create", "team")
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("hunter2\n", "item", "add", "--vault", "ops", "--title", "db", "--password")
	p := pairWith(w, a, "alice")
	hasAll(t, "phone", p.must("", "item", "list", "--vault", "ops"), "db")
}

// TestRotationOrgVaultBug (03 AN-2, 05 RV-5): an account rotation ('devices rm', the completion of a recovery) that
// breaks off after the rotation was uploaded must be completed by the next run. With an org-owned vault it is not:
// from then on every device of the account, also the ones not involved, fails every command with "SECURITY: the
// server presented an older state ... (rollback) (vault ops: ... rollback detected (FR-2, seq 0))" — 39 of the 68
// failure points of 'devices rm' below. Shared vaults without an org are not affected.
func TestRotationOrgVaultBug(t *testing.T) {
	t.Parallel()
	t.Skip("known bug: an interrupted rotation leaves an org vault in a false rollback for every device (re-anchoring of org vaults)")
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("", "org", "create", "team")
	p := pairWith(base, a, "alice") // before the org vault: TestPairAfterOrgVaultBug
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("hunter2\n", "item", "add", "--vault", "ops", "--title", "db", "--password")
	p.must("", "item", "list", "--vault", "ops")
	id := thisDevice(p)
	freshSweep(t, faultCall, base, func(w *world) result {
		r := w.of(a).run("y\n", "devices", "rm", id)
		if r.code != 0 {
			w.quiet(func() {
				w.of(a).run("", "status") // completes the rotation from the journal
				if again := w.of(a).run("", "item", "list", "--vault", "ops"); again.code != 0 ||
					!strings.Contains(again.out, "db") {
					w.t.Errorf("after %q: %q", r.err, again.err)
				}
			})
		}
		return r
	})
}

// TestOffboardRotationListBug (13 OB-1, OB-2): an offboarding interrupted after the vault was revoked
// and rotated, but before the rotation list was recorded, must still name the items to rotate when it is run
// again. It does not: the second run finds the member revoked, records nothing and prints "Nothing to rotate".
func TestOffboardRotationListBug(t *testing.T) {
	t.Parallel()
	t.Skip("known bug: an interrupted 'org offboard' loses the rotation list (cmd/symbolon/team_cmds.go offboardVaults)")
	tm, _ := opsTeam(t)
	a := tm.a
	a.must("", "share", "ops", "--with", "dave")
	// the first failure after which dave holds no role in ops: the revocation went through, the record did not
	w := stateAfter(t, tm.w, 0, func(w *world) result { return w.of(a).run("y\n", "org", "offboard", "team", "dave") },
		func(w *world) bool {
			for _, l := range strings.Split(w.of(a).must("", "org", "access", "team"), "\n") {
				if strings.Contains(l, "dave") && strings.Contains(l, "read") {
					return false
				}
			}
			return true
		})
	hasAll(t, "offboard again", w.of(a).must("y\n", "org", "offboard", "team", "dave"), "ops: db")
}
