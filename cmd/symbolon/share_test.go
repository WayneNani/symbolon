package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

var (
	invitationRE = regexp.MustCompile(`symbolon-org:[a-z2-7]+`)
	safetyRE     = regexp.MustCompile(`safety number: ([0-9 ]+)`)
)

// TestSharingCommands: an org with an invitation, admission after the safety-number comparison, contacts, groups,
// a shared vault read and written by a member, unshare with rotation and the list of items to change.
func TestSharingCommands(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c := w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")

	a.fail("invalid usage", "", "org")
	a.fail("invalid name", "", "org", "create", "a b")
	a.must("", "org", "create", "family")
	a.fail("exists", "", "org", "create", "family")
	a.fail("no org named", "", "org", "invite", "nope")
	out := a.must("", "org", "invite", "family")
	inv := invitationRE.FindString(out)
	if inv == "" {
		t.Fatalf("no invitation in %q", out)
	}
	b.fail("not an invitation", "", "org", "join", "hello")
	out = b.must("", "org", "join", inv, "--name", "fam")
	if !strings.Contains(out, "safety number") {
		t.Fatalf("join: %s", out)
	}
	if out := a.must("", "org", "members", "family"); !strings.Contains(out, "1 account(s) waiting") {
		t.Fatalf("members: %s", out)
	}
	out = a.must("n\n", "org", "admit", "family") // declined
	if strings.Contains(out, "Admitted") {
		t.Fatalf("admitted without consent: %s", out)
	}
	out = a.must("y\n", "org", "admit", "family")
	if !strings.Contains(out, "Admitted") {
		t.Fatalf("admit: %s", out)
	}
	if out := a.must("", "org", "admit", "family"); !strings.Contains(out, "Nobody is waiting") {
		t.Fatalf("admit again: %s", out)
	}
	inv = invitationRE.FindString(a.must("", "org", "invite", "family"))
	c.must("", "org", "join", inv)
	a.must("y\n", "org", "admit", "family")

	// Contacts: add (tofu) and verify with the safety number.
	out = a.must("", "contact", "add", "bob")
	sn := safetyRE.FindStringSubmatch(out)
	if sn == nil || !strings.Contains(out, "pin tofu") {
		t.Fatalf("contact add: %s", out)
	}
	a.fail("differ", "", "contact", "verify", "bob", "12345")
	a.must("", "contact", "verify", "bob", sn[1])
	if out := a.must("", "contact", "list"); !strings.Contains(out, "bob") || !strings.Contains(out, "verified") {
		t.Fatalf("contact list: %s", out)
	}
	a.fail("not found", "", "contact", "add", "nobody")
	a.fail("invalid usage", "", "contact", "frob")
	if out := a.must("", "org", "members", "family"); !strings.Contains(out, "bob") || !strings.Contains(out, "owner") {
		t.Fatalf("members: %s", out)
	}

	// A shared vault: share, the member reads and writes, list shows it.
	a.must("", "vault", "create", "--shared", "home")
	a.must("hunter2\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
	a.fail("cannot be shared", "", "share", "personal", "--with", "bob")
	a.fail("role must be", "", "share", "home", "--with", "bob", "--role", "owner")
	a.fail("invalid usage", "", "share", "home")
	out = a.must("", "share", "home", "--with", "bob", "--role", "write")
	if !strings.Contains(out, "Shared home with bob (write)") {
		t.Fatalf("share: %s", out)
	}
	if out := b.must("", "vault", "list"); !strings.Contains(out, "home") || !strings.Contains(out, "shared with me") {
		t.Fatalf("bob's vaults: %s", out)
	}
	if out := b.must("", "item", "get", "--vault", "home", "wifi", "--field", "password", "--reveal"); out != "hunter2\n" {
		t.Fatalf("bob reads %q", out)
	}
	b.must("pw\n", "item", "add", "--vault", "home", "--type", "login", "--title", "tv", "--password")
	if out := a.must("", "item", "list", "--vault", "home"); !strings.Contains(out, "tv") {
		t.Fatalf("alice lists %s", out)
	}
	if out := a.must("", "vault", "list"); !strings.Contains(out, "members: bob (write)") {
		t.Fatalf("alice's vaults: %s", out)
	}

	// Groups.
	a.fail("no group", "", "share", "home", "--with", "family/kids")
	a.must("", "group", "set", "family", "kids", "carol", "me")
	a.fail("invalid usage", "", "group", "frob")
	out = a.must("", "share", "home", "--with", "family/kids")
	if !strings.Contains(out, "1 member(s)") {
		t.Fatalf("group share: %s", out)
	}
	if out := c.must("", "item", "list", "--vault", "home"); !strings.Contains(out, "wifi") {
		t.Fatalf("carol lists %s", out)
	}
	if out := a.must("", "org", "members", "family"); !strings.Contains(out, "group kids") {
		t.Fatalf("members with groups: %s", out)
	}

	// Unshare bob: rotation, items to change; bob loses the vault.
	out = a.must("", "unshare", "home", "--with", "bob")
	if !strings.Contains(out, "rotated") || !strings.Contains(out, "wifi") || !strings.Contains(out, "tv") {
		t.Fatalf("unshare: %s", out)
	}
	a.fail("no access", "", "unshare", "home", "--with", "bob")
	if out := b.must("", "vault", "list"); strings.Contains(out, "home") {
		t.Fatalf("bob still lists the vault: %s", out)
	}
	a.must("new\n", "item", "add", "--vault", "home", "--type", "login", "--title", "after", "--password")
	if out := c.must("", "item", "list", "--vault", "home"); !strings.Contains(out, "after") {
		t.Fatalf("carol after the rotation: %s", out)
	}
	a.must("", "unshare", "home", "--with", "family/kids")
	for _, tc := range [][]string{
		{"no org named", "org", "remove", "nope", "bob"},
		{"not found", "org", "remove", "family", "nobody"},
		{"invalid name", "group", "set", "family", "a b", "bob"},
		{"no org named", "group", "set", "nope", "g", "bob"},
		{"not found", "group", "set", "family", "g", "nobody"},
		{"no org named", "share", "home", "--with", "nope/g"},
		{"not found", "share", "home", "--with", "nobody"},
		{"no vault named", "share", "nope", "--with", "bob"},
		{"invalid usage", "unshare", "home"},
		{"cannot be shared", "unshare", "personal", "--with", "bob"},
		{"no org named", "org", "members", "nope"},
		{"no org named", "org", "admit", "nope"},
		{"invalid name", "org", "join", inv, "--name", "a b"},
		{"not found", "contact", "verify", "nobody", "1"},
		{"invalid usage", "vault", "create", "--org", "nope"},
		{"no org named", "vault", "create", "--org", "nope", "v"},
	} {
		a.fail(tc[0], "", tc[1:]...)
	}
	a.must("", "org", "remove", "family", "bob")
	if out := a.must("", "org", "members", "family"); strings.Contains(out, "bob") {
		t.Fatalf("bob still a member: %s", out)
	}
}

// TestSharingKeyChange: the server substitutes a contact's account log; sharing stops with a key-change warning
// that shows the new safety number, until the user accepts it after a comparison.
func TestSharingKeyChange(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	a.must("", "contact", "add", "bob")
	a.must("", "vault", "create", "--shared", "home")

	// The server serves another account log as bob's: sharing stops and the new safety number is shown.
	bob := w.handles["bob"]
	idk, dk := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: bob}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: bob, Identity: logs.KeyOf(idk.Bundle()), Authority: logs.AuthorityRecord{
			ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(dk.Bundle()), Name: make([]byte, 100),
			Storage: logs.StorageHardware}, MinVersion: 1}})
	noErr(t, err)
	fake := [][]byte{g.Sign(idk, dk).Encode()}
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == bob {
			return fake
		}
		return out
	}
	r := a.fail("different key", "", "share", "home", "--with", "bob")
	sn := regexp.MustCompile(`would be:\s+([0-9 ]+)`).FindStringSubmatch(r.err)
	if sn == nil {
		t.Fatalf("no new safety number: %s", r.err)
	}
	a.fail("differ", "", "contact", "verify", "--accept-change", "bob", "1")
	a.must("", "contact", "verify", "--accept-change", "bob", sn[1])
	w.logTamper = nil
	a.fail("different key", "", "contact", "add", "bob") // the genuine log is now the changed key
}

// TestSharingFaults sweeps the sharing commands with a failure at every transport call, and runs the re-anchoring
// of shared vaults and orgs after an account rotation (devices rm).
func TestSharingFaults(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	a.must("", "vault", "create", "--org", "family", "fam")
	a.must("pw\n", "item", "add", "--vault", "fam", "--type", "login", "--title", "wifi", "--password")
	a.must("", "share", "fam", "--with", "bob", "--role", "write")
	if out := a.must("", "vault", "list"); !strings.Contains(out, "org family") {
		t.Fatalf("org vault: %s", out)
	}
	if out := b.must("", "vault", "list"); !strings.Contains(out, "fam") {
		t.Fatalf("bob's org vault: %s", out)
	}
	sn := safetyRE.FindStringSubmatch(a.must("", "contact", "add", "bob"))[1]
	a.must("", "vault", "create", "--shared", "x")
	// Every sweep starts from this state (freshSweep); the calls of opening alice's device are swept by
	// TestTransportFaults.
	skip := openCost(t, faultCall, w, a)
	alice := func(stdin string, args ...string) func(w *world) result {
		return func(w *world) result { return w.of(a).run(stdin, args...) }
	}
	newMember := func(w *world, handle string) *cli {
		c := w.cli()
		c.initAccount(handle)
		c.must("", "org", "join", invitationRE.FindString(w.of(a).must("", "org", "invite", "family")))
		w.of(a).must("y\n", "org", "admit", "family")
		return c
	}
	sweeps := []struct {
		name string
		skip int
		run  func(w *world) result
	}{
		{"contact-verify", skip, alice("", "contact", "verify", "bob", sn)},
		{"org-members", skip, alice("", "org", "members", "family")},
		{"group-set", skip, alice("", "group", "set", "family", "g", "bob", "me")},
		{"share", skip, alice("", "share", "x", "--with", "bob")},
		{"unshare-group", skip, func(w *world) result {
			w.quiet(func() {
				w.of(a).must("", "group", "set", "family", "g", "bob", "me")
				w.of(a).must("", "share", "x", "--with", "family/g")
			})
			return w.of(a).run("", "unshare", "x", "--with", "family/g")
		}},
		{"org-create", skip, alice("", "org", "create", "o1")},
		{"contact-list", skip, alice("", "contact", "list")},
		{"org-join", 0, func(w *world) result {
			c := w.cli()
			var inv string
			w.quiet(func() {
				c.initAccount("carol")
				inv = invitationRE.FindString(w.of(a).must("", "org", "invite", "family"))
			})
			r := c.run("", "org", "join", inv)
			w.quiet(func() { w.of(a).run("y\n", "org", "admit", "family") })
			return r
		}},
		{"org-remove", skip, func(w *world) result {
			w.quiet(func() { newMember(w, "dave") })
			return w.of(a).run("", "org", "remove", "family", "dave")
		}},
	}
	t.Run("sweeps", func(t *testing.T) {
		for _, sw := range sweeps {
			t.Run(sw.name, func(t *testing.T) {
				t.Parallel()
				freshSweepFrom(t, faultCall, w, sw.skip, sw.run)
			})
		}
	})
	// Re-anchoring: removing a recovery code rotates the account; the org vault shared with bob is rotated (new TK
	// for bob), the org gets an anchor, and bob keeps reading and writing.
	a.must("y\n", "devices", "rm", recoveryID(a))
	a.must("new\n", "item", "add", "--vault", "fam", "--type", "login", "--title", "after", "--password")
	if out := b.must("", "item", "list", "--vault", "fam"); !strings.Contains(out, "after") {
		t.Fatalf("bob after alice's rotation: %s", out)
	}
	b.must("pw\n", "item", "add", "--vault", "fam", "--type", "login", "--title", "bob2", "--password")
	if out := a.must("", "item", "list", "--vault", "fam"); !strings.Contains(out, "bob2") {
		t.Fatalf("alice after bob wrote: %s", out)
	}
	if out := a.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
		t.Fatalf("org after the anchor: %s", out)
	}
}

// TestOrgRolesCommands (05 SH-10, OI-43): an admin made with org role, who admits a member; a group manager who
// changes the members of its group by the id prefix 'org members' shows; removing an admin.
func TestOrgRolesCommands(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c, d := w.cli(), w.cli(), w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	c.initAccount("carol")
	d.initAccount("dave")
	a.must("", "org", "create", "family")
	for _, x := range []*cli{b, c} {
		x.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")), "--name", "family")
		a.must("y\n", "org", "admit", "family")
	}
	a.fail("role must be", "", "org", "role", "family", "bob", "boss")
	a.fail("cancelled", "n\n", "org", "role", "family", "bob", "admin")
	a.fail("no org named", "", "org", "role", "nope", "bob", "admin")
	a.fail("not found", "", "org", "role", "family", "nobody", "admin")
	if out := a.must("y\n", "org", "role", "family", "bob", "admin"); !strings.Contains(out, "bob is now admin") {
		t.Fatalf("role: %s", out)
	}
	// The admin bob invites and admits dave.
	d.must("", "org", "join", invitationRE.FindString(b.must("", "org", "invite", "family")))
	if out := b.must("y\n", "org", "admit", "family"); !strings.Contains(out, "Admitted") {
		t.Fatalf("bob admits: %s", out)
	}
	// carol manages kids and adds dave by the group's id prefix; the managers stay.
	a.must("", "group", "set", "family", "kids", "carol", "--managers", "carol")
	out := c.must("", "org", "members", "family")
	m := regexp.MustCompile(`group ([0-9a-f]{8}): me`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("carol's view: %s", out)
	}
	if out := c.must("", "group", "set", "family", m[1], "carol", "dave"); !strings.Contains(out, "2 member(s)") {
		t.Fatalf("manager sets: %s", out)
	}
	c.fail("unauthorised", "", "group", "set", "family", m[1], "carol", "--managers", "carol,dave")
	if out := a.must("", "org", "members", "family"); !regexp.MustCompile(`group kids: \S+, \S+\n`).MatchString(out) ||
		!strings.Contains(out, "admin") {
		t.Fatalf("members: %s", out)
	}
	a.must("y\n", "org", "role", "family", "carol", "admin")
	a.must("", "org", "remove", "family", "carol") // an admin: quorum format
	if out := a.must("", "org", "members", "family"); strings.Contains(out, shortID(w.handles["carol"])) {
		t.Fatalf("carol still a member: %s", out)
	}
}

// TestShareResume (05 SH-9, OI-45): a share whose envelope upload failed is completed by the next command.
func TestShareResume(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	a.must("", "vault", "create", "--shared", "home")
	a.must("pw\n", "item", "add", "--vault", "home", "--type", "login", "--title", "wifi", "--password")
	w.envFail = true
	a.fail("injected", "", "share", "home", "--with", "bob")
	r := a.run("", "vault", "list")
	if !strings.Contains(r.err, "pending sharing steps remain") {
		t.Fatalf("no notice: %q", r.err)
	}
	w.envFail = false
	r = a.run("", "vault", "list")
	if !strings.Contains(r.err, "completed 1 pending sharing step") {
		t.Fatalf("no resume: %q", r.err)
	}
	if out := b.must("", "item", "list", "--vault", "home"); !strings.Contains(out, "wifi") {
		t.Fatalf("bob after the resume: %s", out)
	}
}

// TestOrgAnchorResume: a failure while the rotation of 'devices rm' re-anchors the org leaves the org log waiting for
// the anchor (AN-1); the next command completes the re-anchoring, and the org is usable again.
func TestOrgAnchorResume(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "org", "create", "family")
	var id string
	for _, l := range strings.Split(a.must("", "devices"), "\n") {
		if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
			id = strings.Fields(l)[0]
		}
	}
	w.appendFail = logs.KindOrg
	a.fail("injected", "y\n", "devices", "rm", id)
	w.appendFail = ""
	// A server that serves garbage when the client looks for its own missing anchor: nothing is anchored.
	orgReads := 0
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind != logs.KindOrg {
			return out
		}
		orgReads++
		if orgReads == 2 {
			return [][]byte{{0xff}}
		}
		return out
	}
	a.fail("anchor pending", "", "org", "members", "family")
	w.logTamper = nil
	if out := a.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
		t.Fatalf("members: %s", out)
	}
	a.must("", "org", "invite", "family")
}

// TestOrgAnchorResumeFaults sweeps the resumed re-anchoring of an org with a failure at every transport call.
func TestOrgAnchorResumeFaults(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.sweep(func() result {
		a := w.cli()
		w.quiet(func() {
			a.initAccount(fmt.Sprintf("a%d", len(w.handles)))
			a.must("", "org", "create", "family")
			var id string
			for _, l := range strings.Split(a.must("", "devices"), "\n") {
				if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
					id = strings.Fields(l)[0]
				}
			}
			w.appendFail = logs.KindOrg
			a.run("y\n", "devices", "rm", id)
			w.appendFail = ""
		})
		return a.run("", "org", "members", "family")
	})
}
