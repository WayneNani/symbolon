package main

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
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
	b.must("", "org", "join", "--name", "family", invitationRE.FindString(a.must("", "org", "invite", "family")))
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
	b.must("", "org", "join", "--name", "family", invitationRE.FindString(a.must("", "org", "invite", "family")))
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
	b.must("", "org", "join", "--name", "family", invitationRE.FindString(a.must("", "org", "invite", "family")))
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
	if !strings.Contains(r.err, "completed 1 pending sharing step") { // the envelope; the role was settled by the run before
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

// TestOrgAnchorSelfDemoted: an owner that set its own role to member and then rotated leaves an object of its
// superseded identity in the org log (AN-1) that it may no longer anchor (SR-4). Its client tries the re-anchoring
// once per command and stays quiet about the refusal (it is not a failure the user can repair from this device);
// the org log keeps waiting for the anchor.
func TestOrgAnchorSelfDemoted(t *testing.T) {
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
	hasAll(t, "self-demotion", a.must("y\n", "org", "role", "club", "alice", "member"), "alice is now member of club")
	var id string
	for _, l := range strings.Split(a.must("", "devices"), "\n") {
		if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
			id = strings.Fields(l)[0]
		}
	}
	a.must("y\n", "devices", "rm", id)
	r := a.fail("anchor pending", "", "org", "members", "club")
	if strings.Contains(r.err, "re-anchoring failed") {
		t.Fatalf("a member is told to repair an anchor it may not append: %s", r.err)
	}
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

// TestRecoverReanchorsOrg (OI-83, 03 AN-2, 05 §4 step 9): a device that joins with a recovery code on an account that
// owns an org with entries after its genesis pins the org from its record (PN-4), reads the org-owned vault, syncs
// the org log before the recovery rotation and anchors it after the rotation, with CF-5 and with head confirmation.
// An org the account was removed from does not stop the recovery.
func TestRecoverReanchorsOrg(t *testing.T) {
	t.Parallel()
	for _, history := range []bool{true, false} {
		w := newWorld(t)
		a, b, d := w.cli(), w.cli(), w.cli()
		codes := a.initAccount("alice")
		b.initAccount("bob")
		d.initAccount("dave")
		a.must("", "org", "create", "family")
		b.must("", "org", "join", "--name", "family", invitationRE.FindString(a.must("", "org", "invite", "family")))
		a.must("y\n", "org", "admit", "family")
		a.must("", "vault", "create", "--org", "family", "fam")
		a.must("v1\n", "item", "add", "--vault", "fam", "--type", "api-key", "--title", "K", "--key")
		// dave's org, which alice joins and is removed from: its record stays in her directory
		d.must("", "org", "create", "club")
		a.must("", "org", "join", "--name", "club", invitationRE.FindString(d.must("", "org", "invite", "club")))
		d.must("y\n", "org", "admit", "club")
		d.must("y\n", "org", "remove", "club", "alice")

		r := w.cli()
		r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
		if out := r.must("", "read", "symbolon://fam/K"); out != "v1\n" {
			t.Fatalf("org-owned vault on the recovered device: %q", out)
		}
		var out string
		if history {
			out = r.must("I recognise this history\n", "confirm", "--history")
		} else {
			w.onSleep = func() bool {
				a.must(lastCode(r.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept")
				return false
			}
			out = r.must("", "confirm")
		}
		if !strings.Contains(out, "Recovery completed") {
			t.Fatalf("confirm: %s", out)
		}
		if out := b.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
			t.Fatalf("bob after the recovery: %s", out)
		}
		r.must("", "org", "invite", "family")
		if out := r.must("", "read", "symbolon://fam/K"); out != "v1\n" {
			t.Fatalf("after the rotation: %q", out)
		}
	}
}

// TestRecoverReanchorResume (OI-83, RV-2a): the pre-rotation sync of the org log fails, and the recovery stops
// before the rotation; run again it completes. The anchor's upload after the rotation fails; the next command
// completes the re-anchoring.
func TestRecoverReanchorResume(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	codes := a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", "--name", "family", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")

	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return [][]byte{{0xff}}
		}
		return out
	}
	r.fail("org family", "I recognise this history\n", "confirm", "--history")
	w.logTamper = nil
	if out := r.must("", "status"); statusField(out, "Recovery codes") != "8 active" {
		t.Fatalf("rotated after a failed pre-rotation sync: %s", out)
	}
	w.appendFail = logs.KindOrg
	r.fail("injected", "", "confirm", "--history")
	w.appendFail = ""
	// The resumed re-anchoring (RV-2a): a garbled read where it looks for its own missing anchor leaves the log
	// waiting; the next command anchors it.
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
	r.fail("anchor pending", "", "org", "members", "family")
	w.logTamper = nil
	if out := r.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
		t.Fatalf("members: %s", out)
	}
	if out := r.must("", "status"); statusField(out, "Recovery codes") != "7 active" {
		t.Fatalf("not rotated: %s", out)
	}
	if out := b.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
		t.Fatalf("bob after the resume: %s", out)
	}
}

// TestRecoverOrgEdges (OI-83): org records the recovery passes over: a record without an org id, records whose
// genesis is missing (written before records carried it: not pinned), garbled or short, an org whose log the server
// does not serve, and another account's org whose log waits for that account's anchor (AN-1).
func TestRecoverOrgEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, d := w.cli(), w.cli()
	codes := a.initAccount("alice")
	d.initAccount("dave")
	d.must("", "org", "create", "club")
	a.must("", "org", "join", "--name", "club", invitationRE.FindString(d.must("", "org", "invite", "club")))
	d.must("y\n", "org", "admit", "club")
	writeRaw(t, a, "", &items.Plain{Type: items.TypeNote, Title: "no-id", Tags: []string{devicelayer.TagOrg}})
	ctx := context.Background()
	x, err := openDevice(ctx, a.env("", &bytes.Buffer{}, &bytes.Buffer{}))
	noErr(t, err)
	x.e.unlock() // other commands run beside this one
	legacy, err := x.eng.CreateOrg(ctx, x.d)
	noErr(t, err)
	for name, genesis := range map[string]string{"legacy": "", "garbled": "zz", "short": "abcd"} {
		f := map[string]string{devicelayer.LabelOrg: legacy.Org.String()}
		if genesis != "" {
			f[devicelayer.LabelGenesis] = genesis
		}
		noErr(t, x.addRecord(ctx, devicelayer.TagOrg, name, f))
	}
	gone, err := x.eng.CreateOrg(ctx, x.d)
	noErr(t, err)
	noErr(t, x.addRecord(ctx, devicelayer.TagOrg, "gone", orgFields(gone)))
	// dave's rotation stops before his anchor: club waits for it
	var rc string
	for _, l := range strings.Split(d.must("", "devices"), "\n") {
		if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
			rc = strings.Fields(l)[0]
		}
	}
	w.appendFail = logs.KindOrg
	d.fail("injected", "y\n", "devices", "rm", rc)
	w.appendFail = ""
	w.hidden = []logs.ID{gone.Org}

	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	if out := r.must("I recognise this history\n", "confirm", "--history"); !strings.Contains(out, "Recovery completed") {
		t.Fatalf("confirm: %s", out)
	}
	y, err := openDevice(ctx, r.env("", &bytes.Buffer{}, &bytes.Buffer{}))
	noErr(t, err)
	y.e.unlock() // other commands run beside this one
	if _, pinned := y.eng.OrgPin(legacy.Org); pinned {
		t.Fatal("an org pinned from a record without its genesis")
	}
	if p, pinned := y.eng.OrgPin(gone.Org); !pinned || p.Org != gone {
		t.Fatalf("pin %+v %v", p, pinned)
	}
}

// TestRejoinOrg (OI-338, 05 SH-3): a removed member that joins the org again is told that it waits, on that run and on
// every later one until an admin admits it; nothing speaks of a rollback, and the org keeps its one record.
func TestRejoinOrg(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob")
	a, b := cs[0], cs[1]
	st, _ := localState(t, b)
	fam := "org-" + shortID(st.Orgs[0].Org.Org)
	b.must("", "org", "members", fam)
	a.must("y\n", "org", "remove", "family", "bob")
	hasAll(t, "join", b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")), "--name", "new"),
		"Joined org "+fam+" again", "still has to admit you")
	r := b.run("", "status")
	if r.code != 0 || strings.Count(r.err, "org "+fam+": the server says that you are only invited") != 1 ||
		strings.Contains(r.err, "SECURITY") {
		t.Fatalf("status while waiting: exit %d\n%s", r.code, r.err)
	}
	if r := b.fail("only invited", "", "org", "members", fam); strings.Contains(r.err, "SECURITY") {
		t.Fatalf("members while waiting: %s", r.err)
	}
	a.must("y\n", "org", "admit", "family")
	if r := b.run("", "org", "members", fam); r.code != 0 || strings.Contains(r.err, "invited") {
		t.Fatalf("members after the admission: exit %d\n%s", r.code, r.err)
	}
}
