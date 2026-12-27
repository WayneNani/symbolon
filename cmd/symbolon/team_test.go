package main

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

var proposalRE = regexp.MustCompile(`Proposal ([0-9a-f]{8}) created`)

// teamCLI is an org "team" of alice (owner) with bob and carol admins and dave a member, at threshold 1.
type teamCLI struct {
	w          *world
	a, b, c, d *cli
}

func newTeamCLI(t *testing.T) *teamCLI {
	t.Helper()
	w := newWorld(t)
	tm := &teamCLI{w: w, a: w.cli(), b: w.cli(), c: w.cli(), d: w.cli()}
	tm.a.initAccount("alice")
	tm.b.initAccount("bob")
	tm.c.initAccount("carol")
	tm.d.initAccount("dave")
	tm.a.must("", "org", "create", "team")
	for _, x := range []*cli{tm.b, tm.c, tm.d} {
		x.must("", "org", "join", invitationRE.FindString(tm.a.must("", "org", "invite", "team")), "--name", "team")
		tm.a.must("y\n", "org", "admit", "team")
	}
	for _, name := range []string{"bob", "carol", "dave"} {
		tm.a.must("", "contact", "add", name)
	}
	tm.a.must("y\n", "org", "role", "team", "bob", "admin")
	tm.a.must("y\n", "org", "role", "team", "carol", "admin")
	return tm
}

// proposal returns the id prefix of the proposal a command created.
func proposal(t *testing.T, out string) string {
	t.Helper()
	m := proposalRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no proposal in %q", out)
	}
	return m[1]
}

func hasAll(t *testing.T, what, out string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(out, s) {
			t.Fatalf("%s: %q lacks %q", what, out, s)
		}
	}
}

// TestTeamCommands (spec/13): threshold, policy proposals through the relay, approvals, proposals, withdraw, the
// policy view and its failures.
func TestTeamCommands(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	a, b, c := tm.a, tm.b, tm.c
	a.fail("cancelled", "n\n", "org", "propose", "team", "threshold", "2")
	out := a.must("y\n", "org", "propose", "team", "threshold", "2")
	hasAll(t, "threshold", out, "The threshold of team is now 2.")
	hasAll(t, "policy view", a.must("", "org", "policy", "team"), "Quorum of team: 2 of 3", "export = true")

	// A policy change is a proposal now; bob sees and approves it.
	out = a.must("y\n", "org", "propose", "team", "policy", "export=false", "share_links=password",
		"share_link_max_days=2")
	hasAll(t, "policy proposal", out, "export = false", "1 of 2 approvals")
	id := proposal(t, out)
	hasAll(t, "proposals", b.must("", "org", "proposals", "team"), id, "open", "1/2", "set the policy:", "export = false  (was true)",
		"share_links = password  (was allow)", "share_link_max_days = 2  (was 30)", "unchanged: ", "icons = allow",
		"approved by ")
	b.fail("cancelled", "n\n", "org", "approve", "team", id)
	hasAll(t, "approve", b.must("y\n", "org", "approve", "team", id), "the quorum is complete")
	hasAll(t, "no proposals", a.must("", "org", "proposals", "team"), "No proposals.")
	hasAll(t, "policy view", c.must("", "org", "policy", "team"), "export = false", "share_links = password")

	// A role change: one approval of three needed by now, then a second.
	out = a.must("y\n", "org", "role", "team", "dave", "admin")
	idRole := proposal(t, out)
	hasAll(t, "proposal list", c.must("", "org", "proposals", "team"), "set the role of", "from member to admin")
	out = c.must("y\n", "org", "propose", "team", "threshold", "3")
	idThr := proposal(t, out)
	hasAll(t, "approve role", b.must("y\n", "org", "approve", "team", idRole), "the quorum is complete")
	// The threshold proposal was made at the old head: stale now.
	hasAll(t, "stale listed", a.must("", "org", "proposals", "team"), idThr, "stale")
	a.fail("stale", "", "org", "approve", "team", idThr)
	hasAll(t, "withdraw", a.must("", "org", "withdraw", "team", idThr), "Withdrew "+idThr)

	// A pending approval count, then a cancel in the log.
	out = a.must("y\n", "org", "propose", "team", "threshold", "3")
	idA := proposal(t, out)
	hasAll(t, "threshold 3", c.must("y\n", "org", "approve", "team", idA), "complete")
	out = b.must("y\n", "org", "propose", "team", "threshold", "1")
	idB := proposal(t, out)
	hasAll(t, "cancel", b.must("", "org", "withdraw", "team", idB, "--cancel"), "appended an anchor")

	// A removal of an admin needs the quorum (now three of four) as well.
	out = a.must("", "org", "remove", "team", "dave")
	idRm := proposal(t, out)
	hasAll(t, "remove pending", c.must("y\n", "org", "approve", "team", idRm), "Approved: 2 of 3 approvals.")
	hasAll(t, "remove done", b.must("y\n", "org", "approve", "team", idRm), "complete")

	for _, tc := range [][]string{
		{"invalid usage", "org", "propose", "team", "frob", "x"},
		{"a number", "org", "propose", "team", "threshold", "x"},
		{"invalid usage", "org", "propose", "team", "threshold", "1", "2"},
		{"key=value", "org", "propose", "team", "policy", "export"},
		{"unknown policy key", "org", "propose", "team", "policy", "nokey=1"},
		{"true or false", "org", "propose", "team", "policy", "export=maybe"},
		{"takes a number", "org", "propose", "team", "policy", "min_client=x"},
		{"invalid policy value", "org", "propose", "team", "policy", "share_link_max_days=99"},
		{"no org named", "org", "propose", "nope", "threshold", "1"},
		{"no org named", "org", "proposals", "nope"},
		{"no org named", "org", "approve", "nope", "ab"},
		{"no org named", "org", "withdraw", "nope", "ab"},
		{"no org named", "org", "policy", "nope"},
		{"no org named", "org", "invitations", "nope"},
		{"no org named", "org", "access", "nope"},
		{"no org named", "org", "reconcile", "nope"},
		{"no org named", "org", "offboard", "nope", "bob"},
		{"0 proposals match", "org", "approve", "team", "ffffffff"},
		{"0 proposals match", "org", "withdraw", "team", "ffffffff"},
		{"invalid usage", "org", "frob", "team"},
	} {
		a.fail(tc[0], "", tc[1:]...)
	}
	a.fail("cancelled", "n\n", "org", "propose", "team", "policy", "export=true")
	tm.d.fail("forbidden", "", "org", "proposals", "team") // a member does not see the relay
}

// TestTeamViews (spec/13 §4): members with devices, invitations, the access matrix, reconcile with admin_access and
// offboarding with its rotation list.
func TestTeamViews(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	a, b, c, d := tm.a, tm.b, tm.c, tm.d
	hasAll(t, "members", a.must("", "org", "members", "team"), "1 device(s) (hardware", "recovery code(s)")
	hasAll(t, "used invitations", a.must("", "org", "invitations", "team"), "No invitations.")
	a.must("", "org", "invite", "team")
	e := tm.w.cli()
	e.initAccount("erin")
	e.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "team")), "--name", "team")
	hasAll(t, "invitations", a.must("", "org", "invitations", "team"), "open", "waiting: symbolon org admit team")
	hasAll(t, "member invitations", d.must("", "org", "invitations", "team"), "No invitations.")

	// An org vault shared with dave; carol's own org vault.
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("hunter2\n", "item", "add", "--vault", "ops", "--type", "login", "--title", "db", "--password")
	a.must("", "share", "ops", "--with", "dave")
	c.must("", "vault", "create", "--org", "team", "carols")
	c.must("", "share", "carols", "--with", "dave")
	c.must("", "share", "carols", "--with", "alice")
	hasAll(t, "access", a.must("", "org", "access", "team"), "vault ops", "dave", "read", "cannot read are not listed")

	// admin_access: reconcile grants bob and carol admin in ops (threshold 1).
	a.must("y\ny\n", "org", "propose", "team", "policy", "admin_access=true")
	hasAll(t, "reconcile", a.must("", "org", "reconcile", "team"), "Granted bob admin in ops", "2 grant(s)")
	hasAll(t, "reconcile again", a.must("", "org", "reconcile", "team"), "0 grant(s)")
	hasAll(t, "vault list", a.must("", "vault", "list"), "the org's admins can read it")
	hasAll(t, "policy view", b.must("", "org", "policy", "team"), "can read every vault of the org")
	if out := b.must("", "vault", "create", "--org", "team", "bobs"); strings.Count(out, "Granted ") != 2 {
		t.Fatalf("new org vault: %s", out)
	}

	// Offboarding dave: removed from the org, revoked from ops; carols stays with carol.
	a.fail("cancelled", "n\n", "org", "offboard", "team", "dave")
	a.fail("yourself", "", "org", "offboard", "team", "alice")
	out := a.must("y\n", "org", "offboard", "team", "dave")
	hasAll(t, "offboard", out, "Removed dave from team.", "Revoked dave from ops", "keeps access to carols",
		"could read these items", "ops: db")
	hasAll(t, "access after", a.must("", "org", "access", "team"), "not an org member")
	// Again (another device of alice would do the same): nothing left to remove in ops, the list is kept.
	hasAll(t, "offboard again", a.must("", "org", "offboard", "team", "dave"), "ops: db")
	c.must("", "org", "offboard", "team", "dave")
	hasAll(t, "nothing", b.must("", "org", "offboard", "team", "dave"), "Nothing to rotate for dave.")
}

// teamDevice opens alice's device of a team for engine-level setup in tests.
func (tm *teamCLI) teamDevice(t *testing.T, c *cli) *device {
	t.Helper()
	x, err := openDevice(context.Background(), c.env("", &bytes.Buffer{}, &bytes.Buffer{}))
	if err != nil {
		t.Fatal(err)
	}
	x.e.unlock() // the commands of the test run beside this open device
	return x
}

// setRawPolicy appends a set-policy with raw values signed by x alone (threshold 1).
func setRawPolicy(t *testing.T, x *device, org logs.ID, kv map[string]any) {
	t.Helper()
	ctx := context.Background()
	o, err := x.eng.SyncOrg(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]logs.RawCBOR{}
	for k, v := range kv {
		b, _ := cbor.Marshal(v)
		m[k] = b
	}
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	l := x.d.Log()
	s := logs.Signer{Account: l.Account(), Ref: l.Head()}
	e, err := logs.NewEntry(logs.Draft{Log: o.ID(), Seq: o.Len(), Prev: &h, Type: logs.TypeSetPolicy,
		Body: logs.SetPolicyBody{Policy: m, Optional: []string{}}, Signers: []logs.Signer{s},
		Proposal: &logs.ProposalRef{ID: logs.NewID(), Expiry: 1 << 40}})
	if err != nil {
		t.Fatal(err)
	}
	e = logs.SignQuorum(e, x.d.Identity(), s)
	if err := x.conn.AppendLog(ctx, o.ID(), sync.Append{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash(), Bytes: e.Encode()}); err != nil {
		t.Fatal(err)
	}
}

// TestTeamPolicyEnforcement (spec/13 PO-4…PO-6): share links, export, the breach check and the SSH agent under the
// org's policy, and an unsupported policy that stops the org's vaults without stopping the rest.
func TestTeamPolicyEnforcement(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "org", "create", "team")
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("password\n", "item", "add", "--vault", "ops", "--type", "login", "--title", "db", "--password")
	a.must("y\ny\n", "org", "propose", "team", "policy", "share_links=password", "share_link_max_days=1",
		"share_link_max_views=2", "export=false", "breach_check=false", "ssh_confirm=true")
	a.fail("forbidden by the org policy", "", "share-link", "create", "db", "--vault", "ops")
	a.fail("forbidden by the org policy", "pw\npw\n", "share-link", "create", "db", "--vault", "ops", "--password",
		"--expires", "2d")
	a.fail("forbidden by the org policy", "pw\npw\n", "share-link", "create", "db", "--vault", "ops", "--password",
		"--views", "3")
	a.must("pw\npw\n", "share-link", "create", "db", "--vault", "ops", "--password", "--expires", "1d", "--views", "2")
	r := a.run("plaintext\n", "account", "export", "--plaintext", "--out", a.home+"/export.json")
	hasAll(t, "export", r.err, "vault ops is left out of the export")
	r = a.run("plaintext\n", "export", "--format", "csv", "--out", a.home+"/export.csv")
	hasAll(t, "csv export", r.err, "vault ops is left out of the export")
	w.pwned.counts["password"] = 5
	r = a.run("", "health")
	if strings.Contains(r.out, "exposed") {
		t.Fatalf("breach check of an org vault: %s", r.out)
	}
	x := (&teamCLI{w: w}).teamDevice(t, a)
	org, err := x.resolveOrg("team")
	if err != nil {
		t.Fatal(err)
	}
	ops, err := x.resolveVault("ops")
	if err != nil {
		t.Fatal(err)
	}
	if note := x.policyNote(ops); note != "" {
		t.Fatalf("note %q", note)
	}
	// The SSH agent forces a confirmation for keys of org vaults (ssh_confirm).
	a.must("", "ssh-key", "generate", "--vault", "ops", "--title", "deploy")
	a.must("", "ssh-key", "load", "deploy", "--vault", "ops", "--no-confirm")
	x = (&teamCLI{w: w}).teamDevice(t, a)
	_, notes, err := x.agentKeys(false)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "needs a confirmation") {
		t.Fatalf("agent notes %v %v", notes, err)
	}

	// An unsupported policy: the org vault is not used (notice), the personal vault still is.
	setRawPolicy(t, x, org, map[string]any{"require_idp": true})
	r = a.run("", "vault", "list")
	hasAll(t, "unsupported", r.err, "vault ops", "unsupported org policy")
	hasAll(t, "list", r.out, "not usable")
	a.fail("unsupported org policy", "pw\npw\n", "share-link", "create", "db", "--vault", "ops", "--password")
	hasAll(t, "policy view", a.must("", "org", "policy", "team"), "require_idp = true  (not known", "does not support")
	a.fail("unsupported org policy", "", "org", "propose", "team", "policy", "export=true")
	r = a.run("plaintext\n", "account", "export", "--plaintext", "--out", a.home+"/export2.json")
	hasAll(t, "export unsupported", r.err, "left out of the export")
	a.must("", "health")
	x = (&teamCLI{w: w}).teamDevice(t, a)
	_, notes, err = x.agentKeys(true)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "unsupported") {
		t.Fatalf("agent notes %v %v", notes, err)
	}
}

// TestTeamApproveShown (13 QU-4): a server that swaps the change of a proposal between the display and the signature
// gets no approval; the CLI signs only the proposal it showed.
func TestTeamApproveShown(t *testing.T) {
	tm := newTeamCLI(t)
	tm.a.must("y\n", "org", "propose", "team", "threshold", "2")
	id := proposal(t, tm.a.must("y\n", "org", "propose", "team", "policy", "export=false"))
	listings := 0
	tm.w.relayTamper = func(list []sync.RelayedProposal) []sync.RelayedProposal {
		listings++
		if listings < 2 {
			return list // the listing that is shown
		}
		for i := range list {
			p, err := logs.DecodeProposal(list[i].Payload)
			noErr(t, err)
			pol := logs.DefaultPolicy()
			pol.AdminAccess = true
			body, err := cbor.Marshal(pol.Body())
			noErr(t, err)
			p.Body = body
			list[i].Payload = p.Encode()
		}
		return list
	}
	tm.b.fail("another proposal under this id", "y\n", "org", "approve", "team", id)
	tm.w.relayTamper = nil
	hasAll(t, "approve", tm.b.must("y\n", "org", "approve", "team", id), "the quorum is complete")
	hasAll(t, "policy", tm.a.must("", "org", "policy", "team"), "export = false", "admin_access = false")
}

// TestAuthoritySummary (13 AV-1): removed authorities do not count, and an emergency access is no recovery code.
func TestAuthoritySummary(t *testing.T) {
	t.Parallel()
	auth := func(kind logs.AuthorityKind, storage string, removed bool) *logs.Authority {
		a := &logs.Authority{Removed: removed}
		a.Kind, a.Storage = kind, storage
		return a
	}
	as := []*logs.Authority{auth(logs.AuthorityDevice, logs.StorageHardware, false),
		auth(logs.AuthorityDevice, logs.StorageHardware, true), auth(logs.AuthorityDevice, logs.StorageSoftware, false),
		auth(logs.AuthorityDevice, logs.StorageSoftware, false), auth(logs.AuthorityPasskey, "", false),
		auth(logs.AuthorityRecovery, "", false), auth(logs.AuthorityRecovery, "", true)}
	want := "3 device(s) (hardware 1, software 2), 1 passkey(s), 1 recovery code(s)"
	if got := authoritySummary(as); got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := authoritySummary(append(as, auth(logs.AuthorityEmergency, "", false))); got != want+", emergency access" {
		t.Errorf("%q", got)
	}
}
