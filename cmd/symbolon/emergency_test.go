package main

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

var requestRE = regexp.MustCompile(`request ([0-9a-f]{8})`)

// family creates accounts in one org whose members verified each other's safety numbers.
func family(t *testing.T, w *world, handles ...string) []*cli {
	t.Helper()
	cs := make([]*cli, len(handles))
	for i, h := range handles {
		cs[i] = w.cli()
		cs[i].initAccount(h)
	}
	cs[0].must("", "org", "create", "family")
	for _, c := range cs[1:] {
		inv := invitationRE.FindString(cs[0].must("", "org", "invite", "family"))
		c.must("", "org", "join", inv)
		cs[0].must("y\n", "org", "admit", "family")
	}
	for i, a := range cs {
		for j, b := range cs {
			if i == j {
				continue
			}
			sn := safetyRE.FindStringSubmatch(a.must("", "contact", "add", handles[j]))
			a.must("", "contact", "verify", handles[j], sn[1])
			_ = b
		}
	}
	return cs
}

// TestEmergencyCommands: setup with verified trustees, a request, the owner's warning, approval only after the
// waiting period on the trustee's clock and after the out-of-band question, combination into a new unconfirmed
// device of the owner's account (12 EA-11…EA-25).
func TestEmergencyCommands(t *testing.T) {
	w := newWorld(t)
	// alice owns the org: her heir's device re-anchors its log after the recovery rotation (OI-83)
	cs := family(t, w, "alice", "dave", "bob", "carol")
	a, d, b, c := cs[0], cs[1], cs[2], cs[3]

	a.fail("invalid usage", "", "emergency")
	a.fail("invalid usage", "", "emergency", "frob")
	a.fail("invalid usage", "", "emergency", "status", "extra")
	a.fail("key escrow", "", "emergency", "setup", "--trustee", "bob", "--threshold", "1")
	a.fail("at least --threshold", "", "emergency", "setup", "--trustee", "bob")
	for _, wait := range []string{"2d", "91d", "x", "", "99999999999"} {
		a.fail("--wait", "", "emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", wait)
	}
	a.fail("not found", "", "emergency", "setup", "--trustee", "bob", "--trustee", "nobody")
	// an unverified trustee: eve is only a tofu contact
	e := w.cli()
	e.initAccount("eve")
	inv := invitationRE.FindString(a.must("", "org", "invite", "family"))
	e.must("", "org", "join", inv)
	a.must("y\n", "org", "admit", "family")
	a.must("", "contact", "add", "eve")
	a.fail("verify every trustee", "y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "eve")
	a.fail("declined", "n\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol")
	out := a.must("y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", "3d")
	if !strings.Contains(out, "2 of 2 trustees") || !strings.Contains(out, "set up") {
		t.Fatalf("setup: %s", out)
	}
	a.fail("already set up", "", "emergency", "setup", "--trustee", "bob", "--trustee", "carol")
	if out := a.must("", "emergency", "status"); !strings.Contains(out, "Your emergency access: 2 of ") ||
		!strings.Contains(out, "bob") || !strings.Contains(out, "carol") || !strings.Contains(out, "waiting period 3 days") {
		t.Fatalf("owner status: %s", out)
	}
	if out := b.must("", "emergency", "status"); !strings.Contains(out, "You are a trustee of alice") ||
		!strings.Contains(out, "You have not set up") {
		t.Fatalf("trustee status: %s", out)
	}
	if out := d.must("", "emergency", "status"); strings.Contains(out, "trustee") {
		t.Fatalf("non-trustee status: %s", out)
	}

	// requests: dave is no trustee; bob requests
	d.fail("not a trustee", "y\n", "emergency", "request", "alice")
	b.fail("declined", "n\n", "emergency", "request", "alice")
	out = b.must("y\n", "emergency", "request", "alice")
	id := requestRE.FindStringSubmatch(out)
	if id == nil {
		t.Fatalf("request: %s", out)
	}
	r := a.run("", "emergency", "status")
	if !strings.Contains(r.out, "OPEN against YOUR account") || !strings.Contains(r.err, "WARNING") {
		t.Fatalf("owner warning: %+v", r)
	}
	if out := b.must("", "emergency", "status"); !strings.Contains(out, "yours; combine") {
		t.Fatalf("requester status: %s", out)
	}
	if r := c.run("", "item", "list"); !strings.Contains(r.err, "you may approve from") {
		t.Fatalf("trustee notice: %+v", r)
	}
	c.fail("no single emergency request", "", "emergency", "approve", "ffffffff")
	c.fail("not against your account", "", "emergency", "veto", id[1])
	c.fail("waiting period", "", "emergency", "approve", id[1])
	b.fail("shares do not reconstruct", "", "emergency", "combine", id[1], "--into", t.TempDir())
	w.clock += 3*day - 5
	c.fail("waiting period", "", "emergency", "approve", id[1])
	w.clock += 5
	c.fail("declined", "n\n", "emergency", "approve", id[1])
	out = c.must("y\n", "emergency", "approve", id[1])
	if !strings.Contains(out, "reach alice in person or by phone") || !strings.Contains(out, "released") {
		t.Fatalf("approve: %s", out)
	}
	if out := c.must("", "emergency", "status"); !strings.Contains(out, "you released your share") {
		t.Fatalf("released status: %s", out)
	}
	// A second approval is refused before the out-of-band question (EA-18), not after it.
	if r := c.fail("already released", "", "emergency", "approve", id[1]); strings.Contains(r.out, "reach alice") ||
		strings.Contains(r.err, "Did you check") {
		t.Fatalf("asked again: %+v", r)
	}

	// combine into a new directory
	b.fail("invalid usage", "", "emergency", "combine", id[1])
	b.fail("needs --into", "", "emergency", "combine", id[1], "--name", "x")
	b.fail("already", "", "emergency", "combine", id[1], "--into", b.home)
	b.fail("names another account", "", "emergency", "combine", id[1], "--into", t.TempDir(), "--handle", "carol")
	into := t.TempDir()
	out = b.must("", "emergency", "combine", id[1], "--into", into, "--name", "heir")
	if !strings.Contains(out, "Emergency access to alice activated") || !strings.Contains(out, "UNCONFIRMED") {
		t.Fatalf("combine: %s", out)
	}
	heir := &cli{w: w, home: into}
	out = heir.must("I recognise this history\n", "confirm", "--history")
	if !strings.Contains(out, "emergency") || !strings.Contains(out, "Recovery completed") {
		t.Fatalf("history: %s", out)
	}
	if out := heir.must("", "org", "members", "family"); !strings.Contains(out, "owner") {
		t.Fatalf("heir org: %s", out)
	}
	if out := heir.must("", "devices"); !strings.Contains(out, "heir") {
		t.Fatalf("heir devices: %s", out)
	}
	if r := a.run("", "devices"); !strings.Contains(r.out, "emergency") || !strings.Contains(r.err, "emergency access to your account was used") {
		t.Fatalf("owner devices: %+v", r)
	}
}

// TestEmergencyVeto: the owner vetoes a request: the emergency authority is removed and the keys rotate; the
// trustees cannot approve or combine any more, and the owner can set it up again.
func TestEmergencyVeto(t *testing.T) {
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b, c := cs[0], cs[1], cs[2]
	a.fail("no emergency access", "y\n", "emergency", "revoke")
	a.must("y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", "3d")
	id := requestRE.FindStringSubmatch(b.must("y\n", "emergency", "request", "alice"))[1]
	a.fail("declined", "n\n", "emergency", "veto", id)
	out := a.must("y\n", "emergency", "veto", id)
	if !strings.Contains(out, "Emergency access removed and account keys rotated") {
		t.Fatalf("veto: %s", out)
	}
	if out := a.must("", "emergency", "status"); !strings.Contains(out, "You have not set up") {
		t.Fatalf("status after veto: %s", out)
	}
	w.clock += 4 * day
	c.fail("no single emergency request", "y\n", "emergency", "approve", id) // the server dropped the setup
	b.fail("", "", "emergency", "combine", id, "--into", t.TempDir())
	if out := b.must("", "emergency", "status"); strings.Contains(out, "You are a trustee of alice") {
		t.Fatalf("trustee status after veto: %s", out)
	}
	a.must("y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", "90d")
	sh, err := w.srv.Session(w.handles["bob"]).ListEmergencyShares(context.Background(), logs.ID{})
	if err != nil || len(sh.Shares) != 1 {
		t.Fatalf("shares %v %v", sh, err)
	}
	// the server lost the setup: revoking still removes the authority
	if err := w.srv.Session(w.handles["alice"]).DeleteEmergencySetup(context.Background(), sh.Shares[0].Authority); err != nil {
		t.Fatal(err)
	}
	a.must("y\n", "emergency", "revoke")
	l := a.must("", "devices")
	if strings.Count(l, "REMOVED") < 2 {
		t.Fatalf("devices: %s", l)
	}
	_ = logs.MinEmergencyWait
}

// TestEmergencyOldServer (12 EA-23, 04 HD-12): at a server that cannot store the vault rotations that follow, emergency
// access is not removed, but the server is told of a veto all the same.
func TestEmergencyOldServer(t *testing.T) {
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b := cs[0], cs[1]
	a.must("", "vault", "create", "prod")
	a.must("y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", "3d")
	id := requestRE.FindStringSubmatch(b.must("y\n", "emergency", "request", "alice"))[1]
	w.oldServer = true
	a.fail("the server is too old", "y\n", "emergency", "revoke")
	if out := a.must("", "emergency", "status"); !strings.Contains(out, id) {
		t.Fatalf("the request is gone: %s", out)
	}
	a.fail("the server is too old", "y\n", "emergency", "veto", id)
	if out := a.must("", "emergency", "status"); !strings.Contains(out, id+" by bob for me: vetoed") {
		t.Fatalf("status after the veto: %s", out)
	}
	w.oldServer = false
	a.must("y\n", "emergency", "revoke")
}

// TestEmergencySetupBrokenOff (12 EA-7): the shares do not reach the server. The status says so instead of claiming the
// access is set up, and the same command completes it later.
func TestEmergencySetupBrokenOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob", "carol")
	a, b := cs[0], cs[1]
	setup := []string{"emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", "3d"}
	w.setupErr = errInjected
	for range 2 {
		hasAll(t, "setup", a.fail("injected", "y\n", setup...).err, "not ready yet", "same command again", "emergency revoke'")
		out := a.must("", "emergency", "status")
		hasAll(t, "status", out, "NOT ready: 2 of ", "bob", "waiting period 3 days", "do not hold their shares")
		if strings.Contains(out, "Your emergency access: ") {
			t.Fatalf("claimed as set up: %s", out)
		}
	}
	w.setupErr = nil
	hasAll(t, "finished", a.must("", "emergency", "setup"), "Finished the emergency access", "2 of ", "waiting period 3 days")
	hasAll(t, "status", a.must("", "emergency", "status"), "Your emergency access: 2 of ")
	hasAll(t, "trustee", b.must("", "emergency", "status"), "You are a trustee of alice")
	a.fail("already set up", "", setup...)

	// The kept setup does not open: what is set up stays visible, and only a new one is certain.
	store := sync.FileStore{Dir: filepath.Join(a.home, "sync")}
	if err := store.Save("emergency-setup", []byte{0xff}); err != nil {
		t.Fatal(err)
	}
	hasAll(t, "damaged", a.must("", "emergency", "status"), "cannot be told", "Your emergency access: 2 of ")
	a.fail("emergency revoke", "", setup...)

	// Revoked instead of finished.
	a.must("y\n", "emergency", "revoke")
	w.setupErr = errInjected
	a.fail("not ready yet", "y\n", setup...)
	w.setupErr = nil
	a.must("y\n", "emergency", "revoke")
	hasAll(t, "revoked", a.must("", "emergency", "status"), "You have not set up")
	a.must("y\n", setup...)
}

// TestEmergencyLogUnreachable: the server does not serve the log of another account. That is no verdict on its request or
// share, and the status says so.
func TestEmergencyLogUnreachable(t *testing.T) {
	t.Parallel()
	w, a, _, c, id := emergencyBase(t)
	w.hidden = []logs.ID{w.handles["alice"], w.handles["bob"]}
	out := c.must("", "emergency", "status")
	hasAll(t, "trustee", out, "trustee of alice; that could not be checked", "request "+id, "NOT CHECKED")
	if strings.Contains(out, "INVALID") {
		t.Fatalf("a verdict without the log: %s", out)
	}
	w.hidden = []logs.ID{w.handles["bob"]}
	out = a.must("", "emergency", "status")
	hasAll(t, "owner", out, "NOT CHECKED", "YOUR account", "symbolon emergency veto "+id)
	w.hidden = nil
	hasAll(t, "again", c.must("", "emergency", "status"), "You are a trustee of alice (2 needed", "you may approve from")
}

// emergencyBase is a world with alice's setup (trustees bob and carol, 3 days) and bob's request, the waiting
// period passed for carol. alice owns the org.
func emergencyBase(t *testing.T) (w *world, a, b, c *cli, id string) {
	t.Helper()
	w = newWorld(t)
	cs := family(t, w, "alice", "dave", "bob", "carol")
	a, b, c = cs[0], cs[2], cs[3]
	a.must("y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", "3d")
	id = requestRE.FindStringSubmatch(b.must("y\n", "emergency", "request", "alice"))[1]
	c.must("", "emergency", "status") // first sight
	w.clock += 3 * day
	return w, a, b, c, id
}

// TestEmergencyFaults: every transport call and every store write of the emergency commands fails once; each
// failure is reported, and the operation succeeds when run again (fresh sweeps, docs/engineering.md 5).
func TestEmergencyFaults(t *testing.T) {
	base, a, b, c, id := emergencyBase(t)
	for _, f := range []fault{faultCall, faultSave} {
		freshSweep(t, f, base, func(w *world) result { return w.of(a).run("", "emergency", "status") })
		freshSweep(t, f, base, func(w *world) result { return w.of(c).run("y\n", "emergency", "approve", id) })
		freshSweep(t, f, base, func(w *world) result {
			r := w.of(a).run("y\n", "emergency", "veto", id)
			if u := unrevoked(w, w.of(a)); r.code != 0 && len(u) != 0 { // RV-5
				w.t.Errorf("not revoked at the server after the failure %q: %q", r.err, u)
			}
			return r
		})
		freshSweep(t, f, base, func(w *world) result { return w.of(b).run("y\n", "emergency", "request", "alice") })
	}
	approved := base.fork(t)
	approved.of(c).must("y\n", "emergency", "approve", id)
	for _, f := range []fault{faultCall, faultSave} {
		freshSweep(t, f, approved, func(w *world) result {
			return w.of(b).run("", "emergency", "combine", id, "--into", t.TempDir())
		})
	}
	fresh := newWorld(t)
	cs := family(t, fresh, "alice", "dave", "bob", "carol")
	for _, f := range []fault{faultCall, faultSave} {
		freshSweep(t, f, fresh, func(w *world) result {
			return w.of(cs[0]).run("y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol", "--wait", "3d")
		})
	}
}

// TestEmergencyEdges: argument errors, an unconfirmed device, a server-side veto, a failing or lying recovery
// fetch during the combination.
func TestEmergencyEdges(t *testing.T) {
	w, a, b, c, id := emergencyBase(t)
	a.fail("flag provided but not defined", "", "emergency", "setup", "--bogus")
	a.fail("flag provided but not defined", "", "emergency", "status", "--bogus")
	b.fail("flag provided but not defined", "", "emergency", "combine", "--bogus")
	b.fail("invalid usage", "", "emergency", "combine", "--into", t.TempDir())
	b.fail("not found", "y\n", "emergency", "request", "nobody")
	c.must("y\n", "emergency", "approve", id)

	w.anonErr = errInjected
	b.fail("injected", "", "emergency", "combine", id, "--into", t.TempDir())
	w.anonErr = nil
	w.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Entries = append(m.Entries, []byte{0xff}) }
	b.fail("", "", "emergency", "combine", id, "--into", t.TempDir())
	w.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Entries = m.Entries[1:] }
	b.fail("", "", "emergency", "combine", id, "--into", t.TempDir())
	w.recoveryTamper = nil

	into := t.TempDir()
	b.must("", "emergency", "combine", id, "--into", into)
	heir := &cli{w: w, home: into}
	heir.fail("unconfirmed", "y\n", "emergency", "setup", "--trustee", "bob", "--trustee", "carol")
	heir.fail("unconfirmed", "y\n", "emergency", "revoke")

	// a veto the server records without the owner's removal (shown, and not warned about)
	alice := w.handles["alice"]
	rs, err := w.srv.Session(alice).ListEmergencyRequests(context.Background())
	if err != nil || len(rs.Requests) != 1 {
		t.Fatalf("requests: %v %v", rs, err)
	}
	if err := w.srv.Session(alice).VetoEmergencyRequest(context.Background(), rs.Requests[0].ID); err != nil {
		t.Fatal(err)
	}
	r := c.run("", "emergency", "status")
	if !strings.Contains(r.out, ": vetoed") || strings.Contains(r.err, "approve") {
		t.Fatalf("vetoed status: %+v", r)
	}
}

// TestEmergencyNoticeInvalid (12 EA-22, EA-32): a sync reports requests against the own account that do not verify and
// an incomplete list instead of skipping them; unverifiable requests for other accounts are only counted, so that
// they cannot bury the rest; a request for a revoked authority is no news.
func TestEmergencyNoticeInvalid(t *testing.T) {
	t.Parallel()
	w, a, _, c, id := emergencyBase(t)
	garble := func(l sync.EmergencyRequestList) sync.EmergencyRequestList {
		for i := range l.Requests {
			l.Requests[i].Request = []byte{0xff}
		}
		return l
	}
	w.emergencyTamper = garble
	hasAll(t, "owner", a.run("", "item", "list").err, "WARNING: request "+id, "INVALID", "YOUR account", "symbolon emergency veto "+id)
	r := c.run("", "item", "list")
	hasAll(t, "trustee", r.err, "1 emergency requests for other accounts could not be verified")
	if strings.Contains(r.err, id) {
		t.Fatalf("the unverified request is shown in full: %s", r.err)
	}
	hasAll(t, "owner's status", a.must("", "emergency", "status"), "INVALID", "it names YOUR account")
	hasAll(t, "trustee's status", c.must("", "emergency", "status"), "INVALID, not shown as genuine")

	many := func(l sync.EmergencyRequestList) sync.EmergencyRequestList {
		for range 9 {
			l.Requests = append(l.Requests, l.Requests[0])
		}
		l.OwnTruncated, l.Truncated = true, true
		return l
	}
	w.emergencyTamper = many
	r = a.run("", "item", "list")
	hasAll(t, "many", r.err, "2 more emergency requests against YOUR account", "requests against YOUR account may be missing",
		"for other accounts is incomplete")
	if n := strings.Count(r.err, "OPEN against YOUR account"); n != 8 {
		t.Fatalf("%d requests shown", n)
	}
	hasAll(t, "many as a trustee", c.run("", "item", "list").err, "2 more emergency requests of your contacts")
	w.emergencyCut = true
	hasAll(t, "status", a.must("", "emergency", "status"), "may be missing", "for other accounts is incomplete", "than this version reads")
	w.emergencyCut, w.emergencyTamper = false, nil

	// The setup stays at the server although the log shows the authority removed (a lost deletion).
	keep, err := w.srv.Session(w.handles["alice"]).ListEmergencyRequests(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a.must("y\n", "emergency", "revoke")
	w.emergencyTamper = func(sync.EmergencyRequestList) sync.EmergencyRequestList { return keep }
	if r := a.run("", "item", "list"); r.code != 0 || strings.Contains(r.err, "request "+id) {
		t.Fatalf("after the revocation: %d %s", r.code, r.err)
	}
}
