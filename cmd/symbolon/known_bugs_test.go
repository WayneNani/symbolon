package main

import (
	"strings"
	"testing"
)

// Reproductions of bugs this branch found; they are skipped until the production code is fixed (report of the
// branch cli-puffer). Remove the t.Skip line to reproduce.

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
