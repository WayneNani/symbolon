package main

import (
	"os"
	"path/filepath"
	"testing"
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
