package main

import (
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/testing/harness"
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
	hasAll(t, "release", d.must("y\n", "org", "release", "club"), "Released alice (not compared, ")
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
	hasAll(t, "release", r.out, "Released alice (not compared, ")
	hasAll(t, "still waiting", r.err, "club still waits for the anchor of an owner or admin", "anchor pending")
	d.fail("anchor pending", "", "org", "members", "club")
	hasAll(t, "nothing more to release", d.must("", "org", "release", "club"), "Nothing in club waits")
	c.must("", "status") // carol's re-anchoring is resumed (RV-2a)
	hasAll(t, "usable", d.must("", "org", "members", "club"), "alice", "carol")
}

// selfDemoteVault appends, with c's own client, a vault-log entry that sets c's own role in vault to read (03 VL-4).
// The CLI has no command for it; another client, or a log-fork resolution, may sign one (OI-297).
func selfDemoteVault(t *testing.T, c *cli, vault string) {
	t.Helper()
	ctx := context.Background()
	x := openDeviceForTest(t, c)
	v, err := x.resolveVault(vault)
	noErr(t, err)
	l := x.eng.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: l.Len(), Prev: &h, Type: logs.TypeSetRole,
		Body: logs.VaultSetRoleBody{Principal: x.d.Log().Account(), Role: logs.RoleRead,
			Head: harness.EndOf(c.w.srv.Heads(v), logs.NoHead())},
		Signers: []logs.Signer{{Account: x.d.Log().Account(), Ref: x.d.Log().Head()}}})
	noErr(t, err)
	noErr(t, x.eng.AppendVault(ctx, v, []*logs.Entry{en.Sign(x.d.Identity())}))
	noErr(t, x.save())
}

// TestVaultRelease (OI-297, spec/03 AN-4, 04 HD-3, 05 RV-2b): bob, an admin of alice's shared vault, wrote an item,
// set his own role to read and then rotated. His set-role waits for an anchor he may no longer append, for alice as
// well. alice sees the entry and the item, which her device accepted before (OI-340), releases bob, and the vault with
// bob's item is usable again for both.
func TestVaultRelease(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob")
	a, b := cs[0], cs[1]
	a.must("", "vault", "create", "--shared", "team")
	a.must("", "share", "team", "--with", "bob", "--role", "admin")
	b.must("", "status")
	b.must("pw-router\n", "item", "add", "--vault", "team", "--title", "Router", "--password")
	a.must("", "item", "get", "--vault", "team", "Router")
	selfDemoteVault(t, b, "team")
	b.must("y\n", "devices", "rm", recoveryID(b))
	var id string
	for _, l := range strings.Split(a.must("", "vault", "list"), "\n") {
		if strings.HasPrefix(l, "team ") {
			id = strings.Fields(l)[1]
		}
	}

	// Stuck for alice, with the way out named; nothing to show to a wrong name or a short prefix.
	r := a.fail("anchor pending", "", "item", "get", "--reveal", "--vault", "team", "Router")
	hasAll(t, "hint", r.err, "vault team:", "symbolon vault release <vault>")
	a.fail("no vault named", "", "vault", "release", "nope")
	a.fail("usage", "", "vault", "release", "team", "extra")
	// bob's copy of the vault is stuck as well: he finds it by its id only, and cannot release himself.
	b.fail("no vault named", "", "vault", "release", id[:7])
	b.fail("no vault named", "", "vault", "release", "ffffffff")
	b.fail("unauthorised", "y\n", "vault", "release", id[:8])
	// alice sees the entry, declines once, then releases.
	out := a.fail("cancelled", "n\n", "vault", "release", "team").out
	hasAll(t, "shown entries", out, "set-role", "bob", "no longer admin of the vault",
		"by bob, already accepted by this device")
	hasAll(t, "release", a.must("y\n", "vault", "release", "team"), "Released bob in team.")
	hasAll(t, "alice reads bob's item", a.must("", "item", "get", "--reveal", "--vault", "team", "Router"), "pw-router")
	hasAll(t, "nothing left", a.must("", "vault", "release", "team"), "Nothing in team waits")
	hasAll(t, "bob reads", b.must("", "item", "get", "--reveal", "--vault", "team", "Router"), "pw-router")
}

// TestVaultReleaseStillWaiting: the release lands while the vault log also waits for the anchor of an admin that can
// append it (carol, who created the vault, rotated and her re-anchoring did not reach the server). alice, for whom the
// vault is shared and stuck, names it by its id; the command reports the release and that the vault still waits.
// carol's next command anchors (its own directory's vault waits for her), and the vault is usable again.
func TestVaultReleaseStillWaiting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b, c := cs[0], cs[1], cs[2]
	c.must("", "vault", "create", "--shared", "team")
	c.must("", "share", "team", "--with", "alice", "--role", "admin")
	c.must("", "share", "team", "--with", "bob", "--role", "admin")
	var id string
	for _, l := range strings.Split(c.must("", "vault", "list"), "\n") {
		if strings.HasPrefix(l, "team ") {
			id = strings.Fields(l)[1][:12]
		}
	}
	b.must("", "status")
	selfDemoteVault(t, b, "team")
	b.must("y\n", "devices", "rm", recoveryID(b))
	w.appendFail = logs.KindVault
	c.fail("injected", "y\n", "devices", "rm", recoveryID(c))
	w.appendFail = ""

	r := a.run("y\n", "vault", "release", id)
	if r.code != 0 {
		t.Fatalf("vault release: exit %d: %s", r.code, r.err)
	}
	hasAll(t, "release", r.out, "set-role", "Released bob in "+id+".")
	hasAll(t, "still waiting", r.err, id+" still waits for the anchor of an admin", "anchor pending")
	c.must("", "status") // carol's interrupted rotation is completed: her anchor
	hasAll(t, "usable", a.must("", "vault", "list"), "team")
	hasAll(t, "nothing more to release", a.must("", "vault", "release", "team"), "Nothing in team waits")
}
