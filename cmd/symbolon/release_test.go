package main

import (
	"strings"
	"testing"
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
