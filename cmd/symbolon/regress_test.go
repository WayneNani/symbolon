package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// Regression tests of bugs found by the fault sweeps of the branch cli-puffer (formerly known_bugs_test.go).

// orgVaultAccount: alice with an org "team" that owns the vault "ops" with the item "db".
func orgVaultAccount(t *testing.T) (*world, *cli) {
	t.Helper()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "org", "create", "team")
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("hunter2\n", "item", "add", "--vault", "ops", "--title", "db", "--password")
	return w, a
}

// TestPairAfterOrgVault (05 §3, PN-4, VL-7, 07 HO-3): a device paired to an account whose directory holds an
// org-owned vault works. The handover, which carries the org pins, is merged before any vault is synced.
func TestPairAfterOrgVault(t *testing.T) {
	t.Parallel()
	w, a := orgVaultAccount(t)
	p := pairWith(w, a, "alice")
	hasAll(t, "phone", p.must("", "item", "list", "--vault", "ops"), "db")
}

// TestPairHealsWithoutHandover (05 §3, PN-4, 07 HO-3): a pairing that breaks off after the device record was written
// but before the handover was merged leaves a device without org pins (as an older version did by syncing the
// vaults first). Its next run pins the orgs from the account's org records and reads the org-owned vault.
func TestPairHealsWithoutHandover(t *testing.T) {
	t.Parallel()
	base, a := orgVaultAccount(t)
	phones := map[*world]*cli{}
	pair := func(w *world) result {
		b := w.cli()
		phones[w] = b
		w.onSleep = func() bool {
			w.of(a).run(lastCode(b.out.String(), "Pairing code")+"\ny\n", "pair", "--accept")
			return false
		}
		return b.run("", "pair", "--server", origin, "--account", "alice")
	}
	// the first failure after which the new device has its record: the handover is not merged yet
	w := stateAfter(t, base, 0, pair, func(w *world) bool {
		_, err := os.Stat(filepath.Join(phones[w].home, fileDevice))
		return err == nil
	})
	hasAll(t, "healed", phones[w].must("", "item", "list", "--vault", "ops"), "db")
}

// TestRotationOrgVault (03 AN-1, AN-2, 05 RV-2a, RV-5): an account rotation ('devices rm') that breaks off after the
// rotation was uploaded is completed by the next run, also with an org-owned vault: the org log is anchored before
// the vault, whose entries reference it (VL-7), and a vault that waits for its org's anchor is never taken for a
// rollback. A server that withholds the org vault's log is still a rollback, before and after the completion.
func TestRotationOrgVault(t *testing.T) {
	t.Parallel()
	base, a := orgVaultAccount(t)
	p := pairWith(base, a, "alice")
	id := thisDevice(p)
	freshSweep(t, faultCall, base, func(w *world) result {
		r := w.of(a).run("y\n", "devices", "rm", id)
		if r.code != 0 {
			w.quiet(func() {
				w.logTamper = withholdOrgVaults(w.t)
				if r := w.of(a).run("", "item", "list", "--vault", "ops"); r.code == 0 ||
					!strings.Contains(r.err, "rollback") {
					w.t.Errorf("after %q a withheld org vault log is no rollback: %+v", r.err, r)
				}
				w.logTamper = nil
				w.of(a).run("", "status") // completes the rotation from the journal
				if again := w.of(a).run("", "item", "list", "--vault", "ops"); again.code != 0 ||
					!strings.Contains(again.out, "db") {
					w.t.Errorf("after %q: %q", r.err, again.err)
				}
				w.logTamper = withholdOrgVaults(w.t)
				if r := w.of(a).run("", "item", "list", "--vault", "ops"); r.code == 0 ||
					!strings.Contains(r.err, "rollback") {
					w.t.Errorf("a withheld org vault log after the completion is no rollback: %+v", r)
				}
				w.logTamper = nil
			})
		}
		return r
	})
}

// withholdOrgVaults is a server that serves the logs of org-owned vaults without any entry (FR-2: a rollback for a
// client that validated them).
func withholdOrgVaults(t *testing.T) func(id logs.LogID, out [][]byte) [][]byte {
	return func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind != logs.KindVault || len(out) == 0 {
			return out
		}
		e, err := logs.Decode(out[0])
		noErr(t, err)
		if e.OrgRef == nil {
			return out
		}
		return nil
	}
}

// TestOffboardRotationList (13 OB-1, OB-2): an offboarding interrupted after the vault was revoked and rotated, but
// before the rotation list was recorded, still names the items to rotate when it is run again: the list is derived
// from the validated log, not from whether this run revoked. A third run records nothing twice.
func TestOffboardRotationList(t *testing.T) {
	t.Parallel()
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
	if out := w.of(a).must("y\n", "org", "offboard", "team", "dave"); strings.Count(out, "ops: db") != 1 {
		t.Fatalf("the rotation list was recorded twice:\n%s", out)
	}
	// The record names the vault too, but it is no directory record: the vault must not count twice.
	file := filepath.Join(t.TempDir(), "all.csv")
	w.of(a).must("plaintext\n", "export", "--format", "csv", "--out", file)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), ",login,db,"); n != 1 {
		t.Fatalf("the export holds the item %d times:\n%s", n, raw)
	}
}

// TestShareExistingMember (VL-3): sharing a vault with an account that already holds a role in it is refused with a
// clear message before anything is signed; the CLI offers no role change in place.
func TestShareExistingMember(t *testing.T) {
	t.Parallel()
	tm, _ := opsTeam(t)
	a := tm.a
	a.must("", "share", "ops", "--with", "dave")
	before := a.must("", "org", "access", "team")
	a.fail("dave already holds read in ops", "", "share", "ops", "--with", "dave", "--role", "write")
	if after := a.must("", "org", "access", "team"); after != before {
		t.Fatalf("a refused share changed the vault:\n%s\n%s", before, after)
	}
}
