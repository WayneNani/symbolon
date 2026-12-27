package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestTeamUsageCounts: every team subcommand of 'org' with one argument too few or too many is a usage error, not
// another subcommand and not a server call.
func TestTeamUsageCounts(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	for _, args := range [][]string{
		{"org", "propose", "team"},
		{"org", "propose", "team", "threshold"},
		{"org", "proposals", "team", "x"},
		{"org", "approve", "team"},
		{"org", "approve", "team", "ab", "cd"},
		{"org", "withdraw", "team"},
		{"org", "policy", "team", "x"},
		{"org", "invitations", "team", "x"},
		{"org", "access", "team", "x"},
		{"org", "reconcile", "team", "x"},
		{"org", "offboard", "team"},
		{"org", "offboard", "team", "bob", "carol"},
	} {
		r := tm.a.fail("invalid usage", "y\n", args...)
		if !strings.Contains(r.err, "propose <org> threshold <n>") {
			t.Fatalf("%v: the usage lacks the team commands: %q", args, r.err)
		}
	}
	hasAll(t, "threshold unchanged", tm.a.must("", "org", "policy", "team"), "Quorum of team: 1 of 3")
}

// TestUnconfirmedTeamWrites (UC-2): a device that joined by recovery and is not confirmed yet refuses every team,
// access and import write before it touches the server; the org and its vault stay as they were.
func TestUnconfirmedTeamWrites(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	codes := a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "team")
	joinOrg(a, b, "team")
	a.must("", "vault", "create", "--org", "team", "ops")
	a.must("hunter2\n", "item", "add", "--vault", "ops", "--title", "db", "--password")
	r := w.cli()
	r.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	csv := tempFile(t, "in.csv", []byte(importCSV))
	for _, args := range [][]string{
		{"org", "propose", "team", "threshold", "2"},
		{"org", "approve", "team", "abcdef12"},
		{"org", "withdraw", "team", "abcdef12"},
		{"org", "reconcile", "team"},
		{"org", "offboard", "team", "bob"},
		{"vault", "approve", "ops", "abcdef12"},
		{"breakglass", "setup", "ops", "--responder", "bob"},
		{"breakglass", "veto", "ops", "bob"},
		{"import", csv},
		{"vault", "fork", "personal", "resolve"},
	} {
		r.fail("unconfirmed", "y\ny\n", args...)
	}
	hasAll(t, "org unchanged", a.must("", "org", "policy", "team"), "Quorum of team: 1 of 1")
	hasAll(t, "no proposals", a.must("", "org", "proposals", "team"), "No proposals.")
	if out := a.must("", "item", "list"); strings.Contains(out, "GitHub") {
		t.Fatalf("the unconfirmed device imported: %s", out)
	}
}

// TestTeamRelayLies (13 QR-4, QU-4): a relay that lists garbage, approvals that do not verify, a proposal of an
// unknown type, an add-member proposal and a policy proposal whose body does not decode. The listing shows each for
// what it is, and none of them can be approved.
func TestTeamRelayLies(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	tm.a.must("y\n", "org", "propose", "team", "threshold", "2")
	id := proposal(t, tm.a.must("y\n", "org", "propose", "team", "threshold", "3"))
	garbage := logs.NewID()
	var lies []sync.RelayedProposal
	tm.w.relayTamper = func(list []sync.RelayedProposal) []sync.RelayedProposal {
		out := append([]sync.RelayedProposal{}, list...)
		for i := range out {
			out[i].Approvals = append(append([]sync.RelayedApproval{}, out[i].Approvals...),
				sync.RelayedApproval{Account: tm.w.handles["carol"], Payload: []byte{0xa0}})
		}
		return append(out, lies...)
	}
	// Variants of the real proposal under fresh ids: an unknown type, add-member, an undecodable policy body.
	base := tm.w.srv.Session(tm.w.handles["alice"])
	orgs, err := base.ListOrgs(t.Context())
	noErr(t, err)
	list, err := base.ListOrgProposals(t.Context(), orgs[0].ID)
	noErr(t, err)
	if len(list) != 1 {
		t.Fatalf("relay: %d proposals", len(list))
	}
	variant := func(typ string, body any) sync.RelayedProposal {
		p, err := logs.DecodeProposal(list[0].Payload)
		noErr(t, err)
		p.Proposal = logs.NewID()
		p.Type = typ
		raw, err := cbor.Marshal(body)
		noErr(t, err)
		p.Body = raw
		return sync.RelayedProposal{ID: p.Proposal, Payload: p.Encode()}
	}
	lies = []sync.RelayedProposal{
		{ID: garbage, Payload: []byte("not a proposal")},
		variant("frobnicate\x1b[2J", map[string]any{}),
		variant(logs.TypeAddMember, logs.AddMemberBody{Member: logs.AccountRef{Account: tm.w.handles["dave"]},
			Role: logs.OrgAdmin}),
		variant(logs.TypeSetPolicy, map[string]any{"policy": 7}),
	}
	out := tm.b.must("", "org", "proposals", "team")
	hasAll(t, "listing", out, id, "(1 approval(s) did not verify and are ignored)", shortID(garbage)+"  invalid",
		`a change this version cannot show: "frobnicate\x1b[2J" (`,
		"add "+shortID(tm.w.handles["dave"])+" (not compared, "+tm.w.handles["dave"].String()+") as admin",
		`a change this version cannot show: "set-policy" (`)
	if strings.Contains(out, "\x1b") {
		t.Fatalf("text of the relay reaches the terminal: %q", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, shortID(garbage)) && strings.Contains(l, "expires") {
			t.Fatalf("garbage shown with a decoded change: %q", l)
		}
	}
	hasAll(t, "forged approval not counted", out, id+"  open     1/2")
	tm.b.fail("the proposal is invalid", "y\n", "org", "approve", "team", shortID(garbage))
	tm.b.fail("the proposal is invalid", "y\n", "org", "approve", "team", shortID(lies[1].ID))
	tm.w.relayTamper = nil
	hasAll(t, "real approval", tm.b.must("y\n", "org", "approve", "team", id), "the quorum is complete")
	hasAll(t, "threshold", tm.a.must("", "org", "policy", "team"), "Quorum of team: 3 of 3")
}

// TestTeamFaults: every transport call and read of the team commands after the opening of the device (which the
// sweeps of 'status' cover) fails once; each failure ends with a message (fresh sweeps). An interrupted offboarding
// is continued by running it again (13 OB-2): afterwards the member reads nothing of the org vault.
func TestTeamFaults(t *testing.T) {
	t.Parallel()
	tm, _ := opsTeam(t)
	a, b, d := tm.a, tm.b, tm.d
	a.must("", "share", "ops", "--with", "dave")
	a.must("y\ny\n", "org", "propose", "team", "policy", "admin_access=true")
	base := tm.w
	pending := base.fork(t)
	pending.of(a).must("y\n", "org", "propose", "team", "threshold", "2")
	id := proposal(t, pending.of(a).must("y\n", "org", "propose", "team", "threshold", "3"))
	sweep := func(name string, f fault, w *world, c *cli, check func(w *world, r result), stdin string, args ...string) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			freshSweepFrom(t, f, w, openCost(t, f, w, c), func(w *world) result {
				r := w.of(c).run(stdin, args...)
				if r.code != 0 && check != nil {
					w.quiet(func() { check(w, r) })
				}
				return r
			})
		})
	}
	sweep("threshold", faultCall, base, a, nil, "y\n", "org", "propose", "team", "threshold", "2")
	sweep("policy", faultCall, base, a, nil, "y\n", "org", "propose", "team", "policy", "export=false")
	sweep("view", faultCall, base, a, nil, "", "org", "policy", "team")
	sweep("invitations", faultCall, base, a, nil, "", "org", "invitations", "team")
	reconciled := func(w *world, _ result) {
		hasAll(w.t, "reconcile again", w.of(a).must("", "org", "reconcile", "team"), "grant(s).")
	}
	offboarded := func(w *world, r result) {
		// The rotation list is not checked here: an interruption between the revocation and the record loses it
		// (TestOffboardRotationListBug).
		w.of(a).must("y\n", "org", "offboard", "team", "dave")
		if r := w.of(d).run("", "item", "get", "--vault", "ops", "db", "--reveal"); r.code == 0 {
			w.t.Fatalf("dave reads ops after the offboarding was continued: %q", r.out)
		}
	}
	for _, f := range []fault{faultCall, faultRead} {
		sweep(fmt.Sprint("access/", f), f, base, a, nil, "", "org", "access", "team")
		sweep(fmt.Sprint("reconcile/", f), f, base, a, reconciled, "", "org", "reconcile", "team")
		sweep(fmt.Sprint("offboard/", f), f, base, a, offboarded, "y\n", "org", "offboard", "team", "dave")
	}
	sweep("approve", faultCall, pending, b, nil, "y\n", "org", "approve", "team", id)
	sweep("withdraw", faultCall, pending, a, nil, "", "org", "withdraw", "team", id)
	sweep("cancel", faultCall, pending, a, nil, "", "org", "withdraw", "team", id, "--cancel")
}

// TestTeamViewsAcrossOrgs (13 AV-5, OB-2, PO-6): the access matrix of an org lists only that org's vaults (not a
// vault of another org, not one without an org); the rotation list of an offboarding names only the records of that
// member in that org; an org vault whose policy allows exports is exported.
func TestTeamViewsAcrossOrgs(t *testing.T) {
	t.Parallel()
	tm, _ := opsTeam(t)
	a, d := tm.a, tm.d
	a.must("", "org", "create", "other")
	joinOrg(a, d, "other")
	a.must("", "vault", "create", "--org", "other", "side")
	a.must("pw\n", "item", "add", "--vault", "side", "--title", "sidekey", "--password")
	a.must("", "vault", "create", "--shared", "home")
	a.must("", "share", "ops", "--with", "dave")
	a.must("", "share", "side", "--with", "dave")
	a.must("", "share", "ops", "--with", "bob", "--role", "write")
	out := a.must("", "org", "access", "team")
	hasAll(t, "access", out, "vault ops")
	if strings.Contains(out, "side") || strings.Contains(out, "home") {
		t.Fatalf("the access matrix of team lists vaults of no or another org:\n%s", out)
	}

	out = a.must("y\n", "org", "offboard", "team", "dave")
	hasAll(t, "dave from team", out, "ops: db")
	if strings.Contains(out, "sidekey") {
		t.Fatalf("the rotation list of team names a vault of another org:\n%s", out)
	}
	out = a.must("y\n", "org", "offboard", "other", "dave")
	hasAll(t, "dave from other", out, "side: sidekey")
	if strings.Contains(out, "ops: db") {
		t.Fatalf("the rotation list of other names a record of team:\n%s", out)
	}
	out = a.must("y\n", "org", "offboard", "team", "bob")
	hasAll(t, "bob from team", out, "Revoked bob from ops", "ops: db")
	if strings.Contains(out, "sidekey") {
		t.Fatalf("the rotation list of bob names dave's other records:\n%s", out)
	}

	file := a.home + "/export.csv"
	r := a.run("plaintext\n", "export", "--format", "csv", "--out", file)
	if r.code != 0 || strings.Contains(r.err, "left out") {
		t.Fatalf("export: %+v", r)
	}
	raw, err := os.ReadFile(file)
	noErr(t, err)
	hasAll(t, "exported", string(raw), "db", "sidekey")

	a.must("", "ssh-key", "generate", "--vault", "side", "--title", "deploy")
	a.must("", "ssh-key", "export", "deploy", "--vault", "side", "--yes")
	a.must("y\n", "org", "propose", "other", "policy", "export=false")
	if r := a.run("", "ssh-key", "export", "deploy", "--vault", "side", "--yes"); r.code == 0 || strings.Contains(r.out, "PRIVATE KEY") {
		t.Fatalf("a key against the policy: %+v", r)
	}
	a.must("", "ssh-key", "public", "deploy", "--vault", "side")
}
