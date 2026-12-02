package main

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// TestOrgRelease (OI-272, spec/03 AN-4, 05 RV-2b): an owner that set its own role to member and then rotated left the
// org log waiting for an anchor it may not append, for every member. The other owner sees the entries, releases the
// account, and the org works again for both; the released account then re-anchors on its own.
func TestOrgRelease(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, d := w.cli(), w.cli()
	a.initAccount("alice")
	d.initAccount("dave")
	d.must("", "org", "create", "club")
	a.must("", "org", "join", "--name", "club", invitationRE.FindString(d.must("", "org", "invite", "club")))
	d.must("y\n", "org", "admit", "club")
	d.must("", "contact", "add", "alice")
	d.must("y\n", "org", "role", "club", "alice", "owner")
	a.must("y\n", "org", "role", "club", "alice", "member")
	var id string
	for _, l := range strings.Split(a.must("", "devices"), "\n") {
		if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
			id = strings.Fields(l)[0]
		}
	}
	a.must("y\n", "devices", "rm", id)

	// Stuck for both, with the way out named.
	r := a.fail("anchor pending", "", "org", "members", "club")
	hasAll(t, "member's hint", r.err, "symbolon org release <org>")
	d.fail("anchor pending", "", "org", "members", "club")
	d.fail("no org named", "", "org", "release", "nope")
	d.fail("usage", "", "org", "release", "club", "extra")
	// alice cannot release herself; nothing changes.
	a.fail("unauthorised", "y\n", "org", "release", "club")
	// dave sees the entry, declines once, then releases.
	out := d.fail("cancelled", "n\n", "org", "release", "club").out
	hasAll(t, "shown entries", out, "set-role", "alice", "no longer owner or admin")
	hasAll(t, "release", d.must("y\n", "org", "release", "club"), "Released alice in club.")
	hasAll(t, "dave's members", d.must("", "org", "members", "club"), "alice", "member")
	hasAll(t, "alice's members", a.must("", "org", "members", "club"), "me")
	hasAll(t, "nothing left", d.must("", "org", "release", "club"), "Nothing in club waits")
	// The org is usable: dave makes alice admin again.
	d.must("y\n", "org", "role", "club", "alice", "admin")
	a.must("", "status")
	hasAll(t, "admin again", a.must("", "org", "members", "club"), "admin")
}

// TestOrgReleaseStillWaiting: the release lands while the org log also waits for the anchor of an admin that can
// append it (its re-anchoring failed). The command reports the release and that the log still waits; the admin's
// next command anchors, and the org is usable again.
func TestOrgReleaseStillWaiting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, c, d := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	c.initAccount("carol")
	d.initAccount("dave")
	d.must("", "org", "create", "club")
	a.must("", "org", "join", "--name", "club", invitationRE.FindString(d.must("", "org", "invite", "club")))
	d.must("y\n", "org", "admit", "club")
	c.must("", "org", "join", "--name", "club", invitationRE.FindString(d.must("", "org", "invite", "club")))
	d.must("y\n", "org", "admit", "club")
	d.must("", "contact", "add", "alice")
	d.must("", "contact", "add", "carol")
	d.must("y\n", "org", "role", "club", "alice", "owner")
	d.must("y\n", "org", "role", "club", "carol", "admin")
	c.must("", "group", "set", "club", "helpers", "carol") // an entry signed by carol's identity
	a.must("y\n", "org", "role", "club", "alice", "member")
	a.must("y\n", "devices", "rm", recoveryID(a))
	// carol rotates, but her anchor does not reach the server.
	w.appendFail = logs.KindOrg
	c.fail("injected", "y\n", "devices", "rm", recoveryID(c))
	w.appendFail = ""

	r := d.run("y\n", "org", "release", "club")
	if r.code != 0 {
		t.Fatalf("org release: exit %d: %s", r.code, r.err)
	}
	hasAll(t, "release", r.out, "Released alice in club.")
	hasAll(t, "still waiting", r.err, "club still waits for the anchor of an owner or admin", "anchor pending")
	d.fail("anchor pending", "", "org", "members", "club")
	hasAll(t, "nothing more to release", d.must("", "org", "release", "club"), "Nothing in club waits")
	c.must("", "status") // carol's re-anchoring is resumed (RV-2a)
	hasAll(t, "usable", d.must("", "org", "members", "club"), "alice", "carol")
}
