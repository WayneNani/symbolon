package main

import (
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// rawPolicyBody encodes a set-policy body with raw values.
func rawPolicyBody(t *testing.T, kv map[string]any, optional ...string) []byte {
	t.Helper()
	body := logs.DefaultPolicy().Body()
	for k, v := range kv {
		b, err := cbor.Marshal(v)
		noErr(t, err)
		body.Policy[k] = b
	}
	body.Optional = append(body.Optional, optional...)
	raw, err := cbor.Marshal(body)
	noErr(t, err)
	return raw
}

// TestPolicyChangeShown (03 QU-4, 13 QR-5): the proposer, the list and the approver see every setting that a policy
// change alters, with its value before and after: also icons, the IdP requirement and keys this version does not know.
func TestPolicyChangeShown(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	a, b := tm.a, tm.b
	a.must("y\n", "org", "propose", "team", "threshold", "2")
	lines := []string{"icons = forbid  (was allow)", "idp.issuer = https://idp.example/  (was none)",
		"idp.client_id = symbolon  (was none)", "idp.max_age = 7200  (was none)", `idp.group = "a\u202eb"  (was none)`}
	out := a.must("y\n", "org", "propose", "team", "policy", "icons=forbid",
		"idp=https://idp.example/,symbolon,2h,a\u202eb")
	hasAll(t, "propose", out, lines...)
	id := proposal(t, out)
	hasAll(t, "list", b.must("", "org", "proposals", "team"), lines...)
	r := b.run("n\n", "org", "approve", "team", id)
	hasAll(t, "approve", r.out, append(lines, "unchanged: share_links = allow; share_link_max_days = 30; "+
		"share_link_max_views = 100; min_client = 1; device_storage = any; ssh_confirm = false; breach_check = true; "+
		"export = true; admin_access = false; optional = icons")...)
	a.fail("invalid policy value", "y\n", "org", "propose", "team", "policy", "icons=perhaps")
	hasAll(t, "no change", a.must("y\n", "org", "propose", "team", "policy", "export=true"), "no setting changes")

	// A proposal with keys this version does not know: optional ones too.
	tm.w.relayTamper = func(list []sync.RelayedProposal) []sync.RelayedProposal {
		p, err := logs.DecodeProposal(list[0].Payload)
		noErr(t, err)
		p.Proposal = logs.NewID()
		p.Body = rawPolicyBody(t, map[string]any{"x_new": 7, "x_hint": "v"}, "x_hint")
		return []sync.RelayedProposal{{ID: p.Proposal, Payload: p.Encode()}}
	}
	hasAll(t, "unknown keys", b.must("", "org", "proposals", "team"), "x_new = 7  (was none)  (not known to this version)",
		`x_hint = "v"  (was none)  (not known to this version)`, "optional = icons, x_hint  (was icons)")
}

// TestPolicyProposalOnMovedLog (13 QR-3): a policy that another admin changed while the proposer read the question is
// not replaced; nothing is signed.
func TestPolicyProposalOnMovedLog(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	r := tm.a.runAsked(func() {
		tm.w.quiet(func() { tm.b.must("y\n", "org", "propose", "team", "policy", "admin_access=true") })
	}, "y\n",
		"org", "propose", "team", "policy", "export=false")
	if r.code == 0 || !strings.Contains(r.err, "nothing was signed") {
		t.Fatalf("a policy proposed on another state: %+v", r)
	}
	hasAll(t, "policy", tm.a.must("", "org", "policy", "team"), "export = true", "admin_access = true")
	hasAll(t, "again", tm.a.must("y\n", "org", "propose", "team", "policy", "export=false"), "export = false  (was true)",
		"admin_access = true")
}

// TestReviewLines: the text of every quorum change, with the state before it and whole ids.
func TestReviewLines(t *testing.T) {
	t.Parallel()
	tm := newTeamCLI(t)
	x := tm.teamDevice(t, tm.a)
	bob, stranger := tm.w.handles["bob"], logs.ID{0xab}
	pin, ok := x.eng.Pin(bob)
	if !ok {
		t.Fatal("bob is not pinned")
	}
	full := "bob (not compared, " + bob.String() + ")"
	for _, c := range []struct {
		r    logs.Review
		want []string
	}{
		{logs.Review{Type: logs.TypeSetRole, Member: bob, OldRole: logs.OrgAdmin, NewRole: "x\n"},
			[]string{"set the role of " + full + ` from admin to "x\n"`}},
		{logs.Review{Type: logs.TypeRemoveMember, Member: bob, OldRole: logs.OrgOwner}, []string{"remove the owner " + full}},
		{logs.Review{Type: logs.TypeAddMember, Member: bob, NewRole: logs.OrgAdmin, Genesis: pin.Account.Genesis},
			[]string{"add " + full + " as admin", "the key this device knows for the account (" + pin.State + ")"}},
		{logs.Review{Type: logs.TypeAddMember, Member: bob, NewRole: logs.OrgAdmin},
			[]string{"NOT the key this device knows"}},
		{logs.Review{Type: logs.TypeAddMember, Member: stranger, NewRole: logs.OrgAdmin},
			[]string{"add ab000000 (not compared, " + stranger.String() + ")", "does not know"}},
		{logs.Review{Type: logs.TypeSetThreshold, OldThreshold: 2, NewThreshold: 1},
			[]string{"set the threshold from 2 to 1"}},
		{logs.Review{Type: logs.TypeResolveFork, Abandoned: logs.LogRef{Seq: 4, Hash: logs.Hash{0xcd}}},
			[]string{"abandon entry 4 " + logs.Hash{0xcd}.String()}},
	} {
		hasAll(t, c.r.Type, strings.Join(x.reviewLines(c.r), "\n"), c.want...)
	}
	if orgRoleName(logs.OrgNone) != "no member" {
		t.Fatal(orgRoleName(logs.OrgNone))
	}
}
