package main

import (
	"testing"
)

// TestVaultForkBreakGlassCarry (03 FR-7, FR-8, 15 BG-2): alice's veto of dave's break-glass setup is only on her
// branch; the fork view lists it with the entries the server's branch lacks, the resolution carries it over, and no
// setup is in force afterwards.
func TestVaultForkBreakGlassCarry(t *testing.T) {
	t.Parallel()
	tm, vault := opsTeam(t)
	a, b, d := tm.a, tm.b, tm.d
	a.must("", "share", "ops", "--with", "bob", "--role", "admin")
	a.must("", "breakglass", "setup", "ops", "--responder", "dave", "--wait", "1h", "--duration", "4h")
	requestID(t, d.must("", "breakglass", "request", vault))
	a.must("", "breakglass", "status", "ops")
	b.must("", "vault", "list")
	snap := tm.w.srv.CloneWithClock(func() uint64 { return uint64(tm.w.clock) })
	a.must("", "breakglass", "veto", "ops", "dave")
	tm.w.srv = snap
	b.must("", "share", "ops", "--with", "carol", "--role", "read")
	hasAll(t, "fork view", a.must("", "vault", "fork", "ops"), "entries only on this device's branch (1):",
		"end-breakglass", "this device's branch ended the break-glass setup of dave (not compared, ")
	hasAll(t, "resolve", a.must("y\n", "vault", "fork", "ops", "resolve"),
		"carried over to the server's branch: the break-glass setup of dave (not compared, ", "Resolved the fork of vault ops")
	hasAll(t, "status", a.must("", "breakglass", "status", "ops"), "no break-glass setup in force")
}

// TestOrgForkRestrictionCarry (03 FR-7, FR-8, 13 PO-10): alice's branch removed carol from a group, tightened the
// policy and raised the threshold; the server's branch made dave an admin with bob's signature alone. The fork
// view shows all of it; the resolution needs alice's raised quorum and becomes a proposal carrying the group and
// the policy.
func TestOrgForkRestrictionCarry(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	a, b := tm.a, tm.b
	a.must("", "group", "set", "team", "g", "carol")
	b.must("", "org", "members", "team")
	snap := tm.w.srv.CloneWithClock(func() uint64 { return uint64(tm.w.clock) })
	a.must("", "group", "set", "team", "g", "dave")
	a.must("y\n", "org", "propose", "team", "policy", "export=false")
	a.must("y\n", "org", "propose", "team", "threshold", "2")
	tm.w.srv = snap
	b.must("y\n", "org", "role", "team", "dave", "admin")
	hasAll(t, "fork view", a.must("", "org", "fork", "team"), "entries only on this device's branch (3):",
		"set-group", "set-policy", "set-threshold", "this device's branch raised the quorum threshold to 2",
		"fewer owners or admins than 2", "this device's branch tightened the org policy: export",
		"(member)")
	hasAll(t, "resolve", a.must("y\n", "org", "fork", "team", "resolve"),
		"carried over to the server's branch: group", "keeps the members (none) and the managers (none)", "carried over to the server's branch: quorum threshold 2",
		"carried over to the server's branch: the tightened org policy:", "export = false  (was true)", "Proposed the resolution (", "1 of 2 approvals")
}
