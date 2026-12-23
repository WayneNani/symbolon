package main

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// vaultIDOf returns the id of a vault as c's 'vault list' shows it.
func vaultIDOf(t *testing.T, c *cli, name string) logs.ID {
	t.Helper()
	for _, l := range strings.Split(c.must("", "vault", "list"), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == name {
			id, err := parseID(f[1])
			noErr(t, err)
			return id
		}
	}
	t.Fatalf("no vault %s", name)
	return logs.ID{}
}

// TestRotationWithVaultWaitingForRelease (03 AN-2, AN-4, 05 RV-2b, OI-297): an admin who wrote into a vault rotates
// the account while the vault waits for bob, an admin who set his own role to read and rotated before. The rotation
// appends the own vault rotate and completes for everything else; the vault is reported with the way out ('vault
// release'), not rotated again on the next commands. After the other admin releases bob, the rotating admin's next
// command writes the empty head, and the vault is usable for all. carol created the vault (it is in her directory);
// for alice it is shared.
func TestRotationWithVaultWaitingForRelease(t *testing.T) {
	t.Parallel()
	for _, rotating := range []string{"carol", "alice"} {
		t.Run(rotating, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			cs := family(t, w, "alice", "bob", "carol")
			a, b, c := cs[0], cs[1], cs[2]
			c.must("", "vault", "create", "--shared", "team")
			c.must("", "share", "team", "--with", "alice", "--role", "admin")
			c.must("", "share", "team", "--with", "bob", "--role", "admin")
			v := vaultIDOf(t, c, "team")
			r, other := c, a
			if rotating == "alice" {
				r, other = a, c
			}
			r.must("pw-router\n", "item", "add", "--vault", "team", "--title", "Router", "--password")
			b.must("", "status")
			selfDemoteVault(t, b, "team")
			b.must("y\n", "devices", "rm", recoveryID(b))

			out := r.run("y\n", "devices", "rm", recoveryID(r))
			if out.code != 0 {
				t.Fatalf("rotation: exit %d: %s", out.code, out.err)
			}
			_, rot, _ := strings.Cut(out.err, "[y/N]")
			// The vault's name for carol, its id for alice, who cannot sync it (its title is not known to her).
			hasAll(t, "reported by the rotation", rot, "it waits for accounts that cannot anchor it",
				"symbolon vault release <vault>")
			if n := strings.Count(rot, "it waits for accounts that cannot anchor it"); n != 1 {
				t.Fatalf("reported %d times: %s", n, rot)
			}
			n := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}))
			next := r.run("", "status")
			if next.code != 0 || !strings.Contains(next.err, "it waits for accounts that cannot anchor it") {
				t.Fatalf("next command: exit %d: %s", next.code, next.err)
			}
			if got := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v})); got != n {
				t.Fatalf("the waiting vault was rotated again: %d entries, was %d", got, n)
			}

			out = other.run("y\n", "vault", "release", v.String()[:12])
			if out.code != 0 {
				t.Fatalf("vault release: exit %d: %s", out.code, out.err)
			}
			hasAll(t, "released", out.out, "Released bob")
			if strings.Contains(out.err, "still waits") {
				t.Fatalf("the rotating admin's anchor is missing: %s", out.err)
			}
			// The rotating admin's own heads still wait for the empty head, which its next sync writes without
			// another rotation.
			n = len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}))
			for _, x := range []*cli{r, a, b, c} {
				hasAll(t, "usable", x.must("", "item", "get", "--reveal", "--vault", "team", "Router"), "pw-router")
			}
			if got := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v})); got != n {
				t.Fatalf("the vault was rotated again after the release: %d entries, was %d", got, n)
			}
		})
	}
}

// TestRotationResumesSharedVault (03 AN-2, 05 §6 step 5, RV-2a): carol administers a vault alice shared with her and
// signed an entry there. Her rotation breaks off before it reaches the vaults; on her next command the vault, which
// waits for her anchor, cannot be synced at the start, yet the resumed rotation anchors it: alice and dave read it
// again, and carol too.
func TestRotationResumesSharedVault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "carol", "dave")
	a, c, d := cs[0], cs[1], cs[2]
	a.must("", "vault", "create", "--shared", "team")
	a.must("pw-router\n", "item", "add", "--vault", "team", "--title", "Router", "--password")
	a.must("", "share", "team", "--with", "carol", "--role", "admin")
	c.must("", "status")
	c.must("", "share", "team", "--with", "dave") // an entry signed by carol's identity
	w.appendFail = logs.KindVault
	c.fail("injected", "y\n", "devices", "rm", recoveryID(c))
	w.appendFail = ""

	r := c.run("", "item", "get", "--reveal", "--vault", "team", "Router") // usable in the run that resumes
	if r.code != 0 || strings.Contains(r.err, "shared vault") {
		t.Fatalf("resumed rotation: exit %d: %s", r.code, r.err)
	}
	hasAll(t, "resumed", r.out+r.err, "pw-router", "an interrupted rotation is completed")
	for _, x := range []*cli{a, c, d} {
		hasAll(t, "usable", x.must("", "item", "get", "--reveal", "--vault", "team", "Router"), "pw-router")
	}
}

// TestPairWhileVaultWaits (07 HO-1, XC-2): a device can be added while a shared vault waits for another member's anchor.
// The comparison with the account's other devices names that vault and leaves it out, on every device, and everything
// else works. Once carol anchored the vault, it is compared.
func TestPairWhileVaultWaits(t *testing.T) {
	t.Parallel()
	const left = "not compared with your other devices yet"
	w := newWorld(t)
	cs := family(t, w, "alice", "carol", "dave")
	a, c := cs[0], cs[1]
	a.must("", "vault", "create", "--shared", "team")
	a.must("pw-router\n", "item", "add", "--vault", "team", "--title", "Router", "--password")
	a.must("pw-mail\n", "item", "add", "--title", "mail", "--password")
	a.must("", "share", "team", "--with", "carol", "--role", "admin")
	c.must("", "status")
	c.must("", "share", "team", "--with", "dave")
	w.clock += 2 * 3600
	a.must("", "status") // its gossip names the vault
	w.appendFail = logs.KindVault
	c.fail("injected", "y\n", "devices", "rm", recoveryID(c))
	w.appendFail = ""

	p := pairWith(w, a, "alice")
	r := p.run("", "item", "get", "--reveal", "mail")
	hasAll(t, "the new device", r.out, "pw-mail")
	hasAll(t, "notice", r.err, left)
	c.must("", "status")
	r = p.run("", "item", "get", "--reveal", "--vault", "team", "Router")
	hasAll(t, "after the anchor", r.out, "pw-router")
	if strings.Contains(r.err, left) {
		t.Fatalf("still left out: %s", r.err)
	}
}
