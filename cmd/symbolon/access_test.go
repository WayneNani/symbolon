package main

import (
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

var (
	vaultIDRE   = regexp.MustCompile(`ops\s+([0-9a-f]{32})`)
	requestIDRE = regexp.MustCompile(`Request ([0-9a-f]{8}) stored`)
)

// opsTeam is the team of newTeamCLI with an org vault "ops" of alice holding one secret.
func opsTeam(t *testing.T) (*teamCLI, string) {
	t.Helper()
	tm := newTeamCLI(t)
	tm.a.must("", "vault", "create", "--org", "team", "ops")
	tm.a.must("hunter2\n", "item", "add", "--vault", "ops", "--title", "db", "--password")
	m := vaultIDRE.FindStringSubmatch(tm.a.must("", "vault", "list"))
	if m == nil {
		t.Fatal("no vault id")
	}
	return tm, m[1]
}

func requestID(t *testing.T, out string) string {
	t.Helper()
	m := requestIDRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no request id in %q", out)
	}
	return m[1]
}

// TestTemporaryGrantCLI (spec/15 TG-1…TG-6): share --until, the grantee's view, expiry on the grantee's clock,
// revocation by the admin's next run, and the usage errors.
func TestTemporaryGrantCLI(t *testing.T) {
	t.Parallel()
	tm, _ := opsTeam(t)
	a, b := tm.a, tm.b
	a.must("", "group", "set", "team", "g", "carol")
	out := a.must("", "share", "ops", "--with", "bob", "--until", "2h")
	hasAll(t, "share --until", out, "Shared ops with bob (read until ")
	hasAll(t, "vault list", a.must("", "vault", "list"), "bob (read until ")
	hasAll(t, "bob lists", b.must("", "vault", "list"), "(shared with me until ")
	b.must("", "item", "get", "--vault", "ops", "db")
	tm.w.clock += 2 * 3600
	r := b.run("", "vault", "list")
	hasAll(t, "bob after until", r.err, "temporary access to this vault has expired")
	if strings.Contains(r.out, "shared with me") {
		t.Fatal("an expired vault is listed as shared")
	}
	// alice's next run revokes and rotates; 'vault expire' then finds nothing.
	r = a.run("", "vault", "list")
	hasAll(t, "alice's run", r.err, "revoked the expired temporary access of bob")
	// vault grant with an absolute time.
	until := "2027-01-15T10:00:00Z"
	tm.w.clock = 1_800_000_000
	hasAll(t, "vault grant", a.must("", "vault", "grant", "ops", "--with", "carol", "--until", until), "until 2027-01-15")
	tm.w.clock = 1_800_000_000 + 400*24*3600
	r = a.run("", "vault", "list")
	hasAll(t, "expire carol", r.err, "revoked the expired temporary access of carol")

	for _, tc := range [][]string{
		{"invalid --until", "share", "ops", "--with", "bob", "--until", "soon"},
		{"in the future", "share", "ops", "--with", "bob", "--until", "2020-01-01T00:00:00Z"},
		{"within 365 days", "share", "ops", "--with", "bob", "--until", "400d"},
		{"in the future", "share", "ops", "--with", "bob", "--until", "1ms"},
		{"invalid --until", "share", "ops", "--with", "bob", "--until", "-1h"},
		{"never admin", "share", "ops", "--with", "bob", "--role", "admin", "--until", "1h"},
		{"never admin", "vault", "grant", "ops", "--with", "team/g", "--role", "admin", "--until", "1h"},
		{"not to a group", "share", "ops", "--with", "team/g", "--until", "1h"},
		{"no group", "share", "ops", "--with", "team/h", "--until", "1h"},
		{"invalid usage", "vault", "grant", "ops"},
	} {
		a.fail(tc[0], "", tc[1:]...)
	}
}

// TestAccessRequestCLI (spec/15 AR-2…AR-6): a member requests, sees its own request, the admin lists, approves
// with the requested terms or denies; usage errors.
func TestAccessRequestCLI(t *testing.T) {
	t.Parallel()
	tm, vault := opsTeam(t)
	a, c, d := tm.a, tm.c, tm.d
	hasAll(t, "no own requests", d.must("", "vault", "requests"), "No open requests of yours")
	hasAll(t, "no requests", a.must("", "vault", "requests", "ops"), "No requests.")
	id := requestID(t, d.must("", "vault", "request", vault, "--role", "write", "--until", "3d", "--reason", "migration"))
	hasAll(t, "own", d.must("", "vault", "requests"), "request "+id, "request, write until ", "waiting since")
	r := a.run("", "vault", "list")
	hasAll(t, "notice", r.err, "request "+id+" by dave", "write until", `"migration"`, "open; 'symbolon vault approve ops")
	hasAll(t, "list", a.must("", "vault", "requests", "ops"), "request "+id+" by dave")
	a.fail("cancelled", "n\n", "vault", "approve", "ops", id)
	hasAll(t, "approve", a.must("y\n", "vault", "approve", "ops", id), "Granted dave (not compared, "+shortID(tm.w.handles["dave"])+") role write until ")
	d.must("", "item", "get", "--vault", "ops", "db")
	hasAll(t, "gone", a.must("", "vault", "requests", "ops"), "No requests.")
	// Carol: approved with other terms, permanent.
	id = requestID(t, c.must("", "vault", "request", vault, "--until", "1d"))
	hasAll(t, "approve terms", a.must("y\n", "vault", "approve", "ops", id, "--role", "read", "--permanent"),
		"Granted carol (not compared, ")
	// Bob: denied.
	id = requestID(t, tm.b.must("", "vault", "request", vault))
	hasAll(t, "deny", a.must("", "vault", "deny", "ops", id), "Denied request "+id)
	hasAll(t, "denied", tm.b.must("", "vault", "requests"), "No open requests of yours")
	// Bob again: approved with an explicit until.
	id = requestID(t, tm.b.must("", "vault", "request", vault))
	hasAll(t, "approve until", a.must("y\n", "vault", "approve", "ops", id, "--until", "1h"), "Granted bob (not compared, ")

	// The server lists something that is not a request of bob's.
	tm.w.accessTamper = func(l []sync.AccessRecord) []sync.AccessRecord {
		return append(l, sync.AccessRecord{ID: logs.NewID(), Request: []byte{1}})
	}
	hasAll(t, "unreadable own", tm.b.must("", "vault", "requests"), "not readable")
	tm.w.accessTamper = nil

	for _, tc := range [][]string{
		{"invalid usage", "vault", "request"},
		{"32-digit id", "vault", "request", "nope"},
		{"invalid request", "vault", "request", vault, "--role", "admin"},
		{"invalid --until", "vault", "request", vault, "--until", "x"},
		{"invalid usage", "vault", "requests", "a", "b"},
		{"no vault named", "vault", "requests", "nope"},
		{"invalid usage", "vault", "approve", "ops"},
		{"no single request", "vault", "approve", "ops", "ffffffff"},
		{"no vault named", "vault", "deny", "nope", "ffffffff"},
	} {
		a.fail(tc[0], "", tc[1:]...)
	}
	id = requestID(t, tm.b.must("", "vault", "request", vault))
	a.fail("role must be", "", "vault", "approve", "ops", id, "--role", "boss")
	a.fail("invalid --until", "", "vault", "approve", "ops", id, "--until", "x")
}

// TestBreakGlassCLI (spec/15 BG-1…BG-9): setup, request, status, release on the admin's run after the waiting
// period on its clock, the veto, and the usage errors.
func TestBreakGlassCLI(t *testing.T) {
	t.Parallel()
	tm, vault := opsTeam(t)
	a, b, d := tm.a, tm.b, tm.d
	hasAll(t, "setup", a.must("", "breakglass", "setup", "ops", "--responder", "dave", "--wait", "1h", "--duration", "4h"),
		"dave may get read access to ops", "1h0m0s", "4h0m0s")
	hasAll(t, "status setup", a.must("", "breakglass", "status"), "ops: dave may break the glass (read")
	hasAll(t, "vault list", a.must("", "vault", "list"), "break-glass: dave (read)")
	id := requestID(t, d.must("", "breakglass", "request", vault, "--reason", "outage"))
	r := a.run("", "breakglass", "status", "ops")
	hasAll(t, "first sight", r.out, "BREAK-GLASS request "+id+" by dave", "released automatically from",
		"symbolon breakglass veto ops dave")
	tm.w.clock += 3600
	r = a.run("", "vault", "list")
	hasAll(t, "release", r.err, "BREAK-GLASS: released access to dave until")
	d.must("", "item", "get", "--vault", "ops", "db")
	// The veto after the release revokes and rotates.
	hasAll(t, "veto", a.must("", "breakglass", "veto", "ops", "dave"), "Revoked the temporary access of dave")
	// A veto before the release: bob is designated, requests, alice vetoes; no release.
	a.must("", "breakglass", "setup", "ops", "--responder", "bob", "--wait", "1h", "--duration", "15m", "--role", "write")
	b.must("", "breakglass", "request", vault, "--role", "write")
	hasAll(t, "veto before", a.must("", "breakglass", "veto", "ops", "bob"), "Ended the break-glass setup of bob")
	hasAll(t, "no setup", a.must("", "breakglass", "status", "ops"), "no break-glass setup in force")
	hasAll(t, "veto nothing", a.must("", "breakglass", "veto", "ops", "bob"), "")
	// The fast path: the admin approves a break-glass request at once with the setup's terms.
	a.must("", "breakglass", "setup", "ops", "--responder", "bob", "--wait", "1d", "--duration", "15m")
	id = requestID(t, b.must("", "breakglass", "request", vault))
	hasAll(t, "fast path", a.must("y\n", "vault", "approve", "ops", id), "Granted bob (not compared, "+shortID(tm.w.handles["bob"])+") role read until ")

	for _, tc := range [][]string{
		{"invalid usage", "breakglass"},
		{"invalid usage", "breakglass", "frob"},
		{"invalid usage", "breakglass", "setup", "ops"},
		{"invalid --wait", "breakglass", "setup", "ops", "--responder", "carol", "--wait", "x"},
		{"invalid --duration", "breakglass", "setup", "ops", "--responder", "carol", "--duration", "x"},
		{"no vault named", "breakglass", "setup", "nope", "--responder", "carol"},
		{"invalid usage", "breakglass", "request"},
		{"invalid usage", "breakglass", "status", "a", "b"},
		{"no vault named", "breakglass", "status", "nope"},
		{"invalid usage", "breakglass", "veto", "ops"},
		{"no vault named", "breakglass", "veto", "nope", "bob"},
	} {
		a.fail(tc[0], "", tc[1:]...)
	}
	a.must("", "vault", "create", "--shared", "home")
	a.fail("break-glass needs a vault of an org", "", "breakglass", "setup", "home", "--responder", "carol")
}

// TestAccessCLIStatuses: requests that are forged, granted already, of a principal or expired are shown as such.
func TestAccessCLIStatuses(t *testing.T) {
	t.Parallel()
	tm, vault := opsTeam(t)
	a, c := tm.a, tm.c
	id := requestID(t, c.must("", "vault", "request", vault))
	var stored []sync.AccessRecord
	tm.w.vaultAccessTamper = func(l []sync.AccessRecord) []sync.AccessRecord {
		stored = append(stored[:0], l...)
		return l
	}
	a.must("", "vault", "requests", "ops")
	a.must("y\n", "vault", "approve", "ops", id)
	tm.w.vaultAccessTamper = func(l []sync.AccessRecord) []sync.AccessRecord {
		return append(append(l, stored...), sync.AccessRecord{ID: logs.NewID(), Request: []byte{1}})
	}
	hasAll(t, "statuses", a.must("", "vault", "requests", "ops"), ": granted", "INVALID")
	tm.w.vaultAccessTamper = nil
	requestID(t, c.must("", "vault", "request", vault))
	hasAll(t, "member", a.must("", "vault", "requests", "ops"), "carol has access already")
	requestID(t, tm.d.must("", "vault", "request", vault))
	tm.w.clock += 7 * 24 * 3600
	hasAll(t, "expired", a.must("", "vault", "requests", "ops"), "by dave", ": expired")
	hasAll(t, "veto of a stranger to the vault", a.must("", "breakglass", "veto", "ops", "dave"), "")

	for _, cmd := range [][]string{
		{"vault", "request", vault, "--bogus"}, {"vault", "approve", "--bogus"}, {"breakglass", "setup", "--bogus"},
		{"breakglass", "request", "--bogus"}, {"share", "--bogus"},
	} {
		a.fail("flag provided but not defined", "", cmd...)
	}
}

// TestAccessCLISweeps: every transport failure of the commands ends with success or a message; each faulty run
// starts in its own copy of the world.
func TestAccessCLISweeps(t *testing.T) {
	t.Parallel()
	tm, vault := opsTeam(t)
	a, b, d := tm.a, tm.b, tm.d
	a.must("", "breakglass", "setup", "ops", "--responder", "dave", "--wait", "0s", "--duration", "15m")
	a.must("", "breakglass", "setup", "ops", "--responder", "carol", "--wait", "1h")
	d.must("", "breakglass", "request", vault)
	id := requestID(t, b.must("", "vault", "request", vault))
	runs := map[string]struct {
		c     *cli
		stdin string
		args  []string
	}{
		"breakglass request": {d, "", []string{"breakglass", "request", vault}},
		"followups":          {a, "", []string{"vault", "list"}},
		"vault request":      {b, "", []string{"vault", "request", vault, "--until", "1h"}},
		"own requests":       {b, "", []string{"vault", "requests"}},
		"vault requests":     {a, "", []string{"vault", "requests", "ops"}},
		"status":             {a, "", []string{"breakglass", "status"}},
		"approve":            {a, "y\n", []string{"vault", "approve", "ops", id}},
		"deny":               {a, "", []string{"vault", "deny", "ops", id}},
		"setup":              {a, "", []string{"breakglass", "setup", "ops", "--responder", "bob", "--wait", "1h"}},
		"veto":               {a, "", []string{"breakglass", "veto", "ops", "carol"}},
		"share --until":      {a, "", []string{"share", "ops", "--with", "bob", "--until", "1h"}},
	}
	for name, r := range runs {
		t.Run(name, func(t *testing.T) {
			freshSweep(t, faultCall, tm.w, func(w *world) result { return w.of(r.c).run(r.stdin, r.args...) })
		})
	}
	// A veto after the release revokes (dave was released at once on the first run of an admin).
	freshSweep(t, faultCall, tm.w, func(w *world) result { return w.of(a).run("", "breakglass", "veto", "ops", "dave") })
}
