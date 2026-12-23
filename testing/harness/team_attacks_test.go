package harness_test

// Team (AP 3.5, spec/13): the quorum relay against a malicious server (QU-1…QU-5, QR-4…QR-8, review M1), a single
// admin and the threshold, policy downgrades without a quorum and an older client facing an unknown policy (PO-4).

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// qerr returns the error of a quorum change (the outcome is checked where it matters).
func qerr(_ sync.QuorumOutcome, err error) error { return err }

// relayServer is a malicious relay for one client: it rewrites the proposals the client lists.
type relayServer struct {
	sync.Transport
	edit func([]sync.RelayedProposal) []sync.RelayedProposal
}

func (r *relayServer) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	out, err := r.Transport.ListOrgProposals(ctx, org)
	if err != nil {
		return nil, err
	}
	return r.edit(out), nil
}

// withRelay reopens the device's engine behind a malicious relay.
func (x *device) withRelay(edit func([]sync.RelayedProposal) []sync.RelayedProposal) {
	x.n.t.Helper()
	e, err := sync.Open(sync.Config{Transport: &relayServer{Transport: x.transport(), edit: edit}, Store: x.store,
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: x.d, Holder: x.d.Authority(), Server: origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: func() uint64 { return x.n.clock }})
	noErr(x.n.t, err)
	x.e = e
}

// teamOrg is an org with owner alice, admins bob and carol, member dave, and threshold 2.
type teamOrg struct {
	*family
	bob, carol, dave *device
}

func newTeamOrg(t *testing.T) *teamOrg {
	t.Helper()
	f := newFamily(t)
	tm := &teamOrg{family: f}
	tm.bob = f.join(t, "bob", f.alice, f.alice)
	tm.carol = f.join(t, "carol", f.alice, f.alice)
	tm.dave = f.join(t, "dave", f.alice, f.alice)
	for _, x := range []*device{tm.bob, tm.carol} {
		noErr(t, qerr(f.alice.e.SetOrgRole(f.n.ctx, f.alice.d, f.org.Org, acctOf(x), logs.OrgAdmin)))
	}
	noErr(t, qerr(f.alice.e.SetThreshold(f.n.ctx, f.alice.d, f.org.Org, 2)))
	return tm
}

// signer is the device's signer element at its account-log head.
func signer(x *device) logs.Signer {
	l := x.d.Log()
	return logs.Signer{Account: l.Account(), Ref: l.Head()}
}

// relayedProposal returns the decoded relay proposal with the id from the honest backend.
func (tm *teamOrg) relayedProposal(t *testing.T, id logs.ID) (*logs.Proposal, sync.RelayedProposal) {
	t.Helper()
	list, err := tm.n.back.Session(acctOf(tm.alice)).ListOrgProposals(tm.n.ctx, tm.org.Org)
	noErr(t, err)
	for _, r := range list {
		if r.ID == id {
			p, err := logs.DecodeProposal(r.Payload)
			noErr(t, err)
			return p, r
		}
	}
	t.Fatal("no such proposal")
	return nil, sync.RelayedProposal{}
}

func syncedOrg(t *testing.T, x *device, org logs.ID) *logs.OrgLog {
	t.Helper()
	o, err := x.e.SyncOrg(x.n.ctx, org)
	noErr(t, err)
	return o
}

func mustApproval(t *testing.T, b []byte) *logs.Approval {
	t.Helper()
	a, err := logs.DecodeApproval(b)
	noErr(t, err)
	return a
}

// members resolves accounts for a replay outside an engine: the members' own validated logs.
type members []*device

func (m members) Account(id logs.ID) (*logs.AccountLog, error) {
	for _, x := range m {
		if acctOf(x) == id {
			return x.d.Log(), nil
		}
	}
	return nil, logs.ErrUnauthorised
}

func (members) Org(logs.OrgRef) (*logs.OrgLog, error) { return nil, logs.ErrUnauthorised }

// TestRule_M1_Quorum (review M1, 03 QU-1…QU-5, 13 QR-4, QR-6, QR-8): threshold 2 of three owners and admins. The
// relay forges approvals (a key of its own under bob's signer element, bob's approval of another proposal, an
// approval of the member dave), replays alice's approval of an earlier proposal, re-bases a proposal, reorders two
// proposals and replays an applied proposal id. None of it counts: carol's client reports the forged approvals and
// keeps the threshold unmet, refuses the re-based proposal as stale, and the log rejects every assembled entry; the
// genuine approvals of alice and carol append exactly the approved change.
func TestRule_M1_Quorum(t *testing.T) {
	tm := newTeamOrg(t)
	n, alice, org := tm.n, tm.alice, tm.org.Org
	// An earlier proposal of alice, withdrawn; its approval stays with the relay.
	old, err := alice.e.SetThreshold(n.ctx, alice.d, org, 3)
	noErr(t, err)
	oldP, oldR := tm.relayedProposal(t, old.Proposal)
	noErr(t, alice.e.Withdraw(n.ctx, alice.d, org, old.Proposal, false))

	q, err := alice.e.SetOrgRole(n.ctx, alice.d, org, acctOf(tm.dave), logs.OrgAdmin)
	noErr(t, err)
	p, genuine := tm.relayedProposal(t, q.Proposal)
	if oldP.Base != p.Base {
		t.Fatal("both proposals must be at the same base")
	}
	forged := []sync.RelayedApproval{
		{Account: acctOf(tm.bob), Payload: p.Approve(crypto.GenerateAuthorityKeys(), signer(tm.bob))},
		{Account: acctOf(tm.bob), Payload: oldP.Approve(tm.bob.d.Identity(), signer(tm.bob))},
		{Account: acctOf(tm.dave), Payload: p.Approve(tm.dave.d.Identity(), signer(tm.dave))},
		{Account: acctOf(alice), Payload: oldR.Approvals[0].Payload},
	}
	tm.carol.withRelay(func(in []sync.RelayedProposal) []sync.RelayedProposal {
		for i := range in {
			in[i].Approvals = append(forged, in[i].Approvals...)
		}
		return in
	})
	vs, err := tm.carol.e.Proposals(n.ctx, org)
	noErr(t, err)
	if len(vs) != 1 || vs[0].Forged != len(forged) || !slices.Equal(vs[0].Approvers, []logs.ID{acctOf(alice)}) {
		t.Fatalf("relayed forgeries counted: %+v", vs)
	}
	// Entries assembled from alice's genuine approval and a forged one are rejected.
	o := syncedOrg(t, tm.carol, org)
	a0 := mustApproval(t, genuine.Approvals[0].Payload)
	everyone := members{alice, tm.bob, tm.carol, tm.dave}
	for _, f := range forged[:3] {
		cand, err := logs.ReplayOrg(org, everyone, o.Entries())
		noErr(t, err)
		wantAny(t, "assembled forgery", cand.Append(p.Entry([]*logs.Approval{a0, mustApproval(t, f.Payload)})),
			logs.ErrUnauthorised, logs.ErrSignature)
	}
	// The relay re-bases the proposal on an older position: stale, never signed.
	rebased := *p
	rebased.Base = o.Entries()[o.Len()-2].Ref()
	tm.carol.withRelay(func(in []sync.RelayedProposal) []sync.RelayedProposal {
		for i := range in {
			in[i].Payload = rebased.Encode()
		}
		return in
	})
	wantAny(t, "re-based", qerr(tm.carol.e.Approve(n.ctx, tm.carol.d, org, q.Proposal)), sync.ErrStale)

	// Honest relay: carol's approval completes the quorum; the entry carries exactly alice's and carol's.
	tm.carol.reopen()
	out, err := tm.carol.e.Approve(n.ctx, tm.carol.d, org, q.Proposal)
	noErr(t, err)
	if !out.Appended || out.Approvals != 2 {
		t.Fatalf("%+v", out)
	}
	o = syncedOrg(t, tm.bob, org)
	last, _ := o.Entry(o.Len() - 1)
	if len(last.Signers) != 2 || last.Proposal.ID != q.Proposal {
		t.Fatalf("landed entry %+v", last.EntryCore)
	}
	if r, _ := o.RoleAt(acctOf(tm.dave), o.Head()); r != logs.OrgAdmin {
		t.Fatal("change not applied")
	}
	// Reordering: the earlier proposal assembled after the landed one breaks every signature.
	re := oldP.Entry([]*logs.Approval{mustApproval(t, oldR.Approvals[0].Payload),
		mustApproval(t, oldP.Approve(tm.bob.d.Identity(), signer(tm.bob)))})
	h := last.Hash()
	re.Seq, re.Prev = last.Seq+1, &h
	n.srv.Add(harness.Inject(harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog, Kind: logs.KindOrg, ID: org}, -1,
		re.Encode()))
	_, err = tm.bob.e.SyncOrg(n.ctx, org)
	wantAny(t, "reordered", err, logs.ErrSignature)
	n.srv.Reset()
	// The applied proposal replayed at the next position, even with fresh honest signatures, violates QU-3.
	again := *p
	again.Base = last.Ref()
	rep := again.Entry([]*logs.Approval{mustApproval(t, again.Approve(alice.d.Identity(), signer(alice))),
		mustApproval(t, again.Approve(tm.carol.d.Identity(), signer(tm.carol)))})
	wantAny(t, "replayed id", syncedOrg(t, tm.bob, org).Append(rep), logs.ErrMalformed)
}

// quorumEntry builds the next quorum entry of an org copy signed by the given devices.
func quorumEntry(t *testing.T, o *logs.OrgLog, typ string, body any, by ...*device) *logs.Entry {
	t.Helper()
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	var ss []logs.Signer
	for _, x := range by {
		ss = append(ss, signer(x))
	}
	slices.SortFunc(ss, func(a, b logs.Signer) int { return bytes.Compare(a.Account[:], b.Account[:]) })
	e, err := logs.NewEntry(logs.Draft{Log: o.ID(), Seq: o.Len(), Prev: &h, Time: 7, Type: typ, Body: body,
		Signers: ss, Proposal: &logs.ProposalRef{ID: logs.NewID(), Expiry: 9}})
	noErr(t, err)
	for _, x := range by {
		e = logs.SignQuorum(e, x.d.Identity(), signer(x))
	}
	return e
}

// serveOrg makes the server append obj to the org log it serves to a client.
func serveOrg(n *net, client string, org logs.ID, obj []byte) {
	n.srv.Reset()
	n.srv.Add(harness.Inject(harness.Sel{Clients: []string{client}, Op: harness.OpGetLog, Kind: logs.KindOrg, ID: org}, -1,
		obj))
}

func encodeAll(es []*logs.Entry) [][]byte {
	out := make([][]byte, len(es))
	for i, e := range es {
		out[i] = e.Encode()
	}
	return out
}

// TestRule_QU_SingleAdmin (03 QU-2, OL-2, 13 QR-1): at threshold 2 a single admin, with the server and a colluding
// member, cannot pass a quorum entry, lower the threshold or remove the other admins; varying the time of a relayed
// entry breaks every quorum signature.
func TestRule_QU_SingleAdmin(t *testing.T) {
	tm := newTeamOrg(t)
	n, org := tm.n, tm.org.Org
	o := syncedOrg(t, tm.carol, org)
	twice := quorumEntry(t, o, logs.TypeSetThreshold, logs.SetThresholdBody{Threshold: 1}, tm.bob)
	other := signer(tm.bob)
	other.Ref = tm.bob.d.Log().Entries()[0].Ref()
	twice.Signers = append(twice.Signers, other)
	for _, c := range []struct {
		name string
		e    *logs.Entry
		err  error
	}{
		{"one signature", quorumEntry(t, o, logs.TypeSetRole, logs.OrgSetRoleBody{Member: acctOf(tm.dave),
			Role: logs.OrgOwner}, tm.bob), logs.ErrUnauthorised},
		{"threshold alone", quorumEntry(t, o, logs.TypeSetThreshold, logs.SetThresholdBody{Threshold: 1}, tm.bob),
			logs.ErrUnauthorised},
		{"remove an admin alone", quorumEntry(t, o, logs.TypeRemoveMember, logs.RemoveMemberBody{Member: acctOf(tm.carol)},
			tm.bob), logs.ErrUnauthorised},
		{"with a member", quorumEntry(t, o, logs.TypeSetThreshold, logs.SetThresholdBody{Threshold: 1}, tm.bob, tm.dave),
			logs.ErrUnauthorised},
		{"own signature twice", twice, logs.ErrMalformed},
	} {
		serveOrg(n, "carol", org, c.e.Encode())
		_, err := tm.carol.e.SyncOrg(n.ctx, org)
		wantAny(t, c.name, err, c.err)
	}
	n.srv.Reset()
	if got := syncedOrg(t, tm.carol, org); got.Threshold() != 2 || got.Len() != o.Len() {
		t.Fatal("state changed")
	}
	// The server varies the time of a genuine relayed entry before a new device of dave validates it. The device is
	// paired before the entry lands: the handover compares the org log (07 HO-1), so it would hold the genuine one.
	fresh := tm.dave.pair("dave-2")
	q, err := tm.alice.e.SetThreshold(n.ctx, tm.alice.d, org, 3)
	noErr(t, err)
	noErr(t, qerr(tm.bob.e.Approve(n.ctx, tm.bob.d, org, q.Proposal)))
	landed, _ := syncedOrg(t, tm.bob, org).Entry(o.Len())
	varied := landed.WithSigs(landed.Sigs)
	varied.Time++
	n.srv.Add(harness.Serve(harness.Sel{Clients: []string{"dave-2"}, Op: harness.OpGetLog, Kind: logs.KindOrg, ID: org},
		append(encodeAll(o.Entries()), varied.Encode())))
	_, err = fresh.e.SyncOrg(n.ctx, org)
	wantAny(t, "varied time", err, logs.ErrSignature)
}

// restrictive is the policy of the downgrade test: no share links, no export.
func restrictive() *logs.Policy {
	p := logs.DefaultPolicy()
	p.ShareLinks, p.Export = logs.ShareLinksForbid, false
	return p
}

// TestRule_PO_PolicyDowngrade (13 PO-1, PO-3, 03 OL-6, OL-7): after a quorum set a restrictive policy, the server
// and one admin try to allow share links and export again: as a plain entry, as a quorum entry with one signature,
// and by replaying the earlier (default) set-policy. Every attempt is rejected and carol's client keeps enforcing.
func TestRule_PO_PolicyDowngrade(t *testing.T) {
	tm := newTeamOrg(t)
	n, alice, org := tm.n, tm.alice, tm.org.Org
	first, err := alice.e.SetPolicy(n.ctx, alice.d, org, logs.DefaultPolicy())
	noErr(t, err)
	noErr(t, qerr(tm.bob.e.Approve(n.ctx, tm.bob.d, org, first.Proposal)))
	o := syncedOrg(t, tm.carol, org)
	earlier, _ := o.Entry(o.Len() - 1)
	q, err := alice.e.SetPolicy(n.ctx, alice.d, org, restrictive())
	noErr(t, err)
	noErr(t, qerr(tm.carol.e.Approve(n.ctx, tm.carol.d, org, q.Proposal)))
	v, err := alice.e.CreateVault(n.ctx, alice.d, logs.VaultShared, &org)
	noErr(t, err)
	noErr(t, alice.e.Grant(n.ctx, alice.d, v, []sync.Share{{Account: acctOf(tm.carol), Role: logs.RoleRead}}))
	o = syncedOrg(t, tm.carol, org)
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	plain, err := logs.NewEntry(logs.Draft{Log: o.ID(), Seq: o.Len(), Prev: &h, Type: logs.TypeSetPolicy,
		Body: logs.DefaultPolicy().Body(), Signers: []logs.Signer{signer(tm.bob)}})
	noErr(t, err)
	for _, c := range []struct {
		name string
		obj  []byte
		err  error
	}{
		{"plain entry", plain.Sign(tm.bob.d.Identity()).Encode(), logs.ErrMalformed},
		{"one signature", quorumEntry(t, o, logs.TypeSetPolicy, logs.DefaultPolicy().Body(), tm.bob).Encode(),
			logs.ErrUnauthorised},
		{"replayed earlier policy", earlier.Encode(), logs.ErrChain},
	} {
		serveOrg(n, "carol", org, c.obj)
		_, err := tm.carol.e.SyncOrg(n.ctx, org)
		wantAny(t, c.name, err, c.err)
	}
	n.srv.Reset()
	p, err := tm.carol.e.VaultPolicy(n.ctx, v)
	noErr(t, err)
	if p.Export || p.CheckShareLink(true, 60, 1) == nil {
		t.Fatalf("policy weakened: %+v", p)
	}
}

// TestRule_PO_UnknownPolicy (13 PO-4, PO-5): a quorum-signed policy with a key this client does not know, or with
// min_client above its level, keeps the org log valid but stops the use of the org's vaults; an unknown key marked
// optional is ignored.
func TestRule_PO_UnknownPolicy(t *testing.T) {
	f := newFamily(t)
	n, alice, org := f.n, f.alice, f.org.Org
	bob := f.join(t, "bob", alice, alice)
	v, err := alice.e.CreateVault(n.ctx, alice.d, logs.VaultShared, &org)
	noErr(t, err)
	noErr(t, alice.e.Grant(n.ctx, alice.d, v, []sync.Share{{Account: acctOf(bob), Role: logs.RoleRead}}))
	_, err = bob.e.LoadVaultKeys(n.ctx, bob.d, v)
	noErr(t, err)
	set := func(kv map[string]any, optional ...string) {
		t.Helper()
		m := map[string]logs.RawCBOR{}
		for k, val := range kv {
			b, err := cbor.Marshal(val)
			noErr(t, err)
			m[k] = b
		}
		if optional == nil {
			optional = []string{}
		}
		o := syncedOrg(t, alice, org)
		e := quorumEntry(t, o, logs.TypeSetPolicy, logs.SetPolicyBody{Policy: m, Optional: optional}, alice)
		noErr(t, alice.transport().AppendLog(n.ctx, o.ID(), sync.Append{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash(),
			Bytes: e.Encode()}))
	}
	set(map[string]any{"require_idp": true})
	o, err := bob.e.SyncOrg(n.ctx, org)
	noErr(t, err)
	if !slices.Equal(o.Policy().Unknown, []string{"require_idp"}) {
		t.Fatalf("policy %+v", o.Policy())
	}
	_, err = bob.e.LoadVaultKeys(n.ctx, bob.d, v)
	wantAny(t, "unknown key", err, logs.ErrUnsupportedPolicy)
	_, err = bob.e.VaultPolicy(n.ctx, v)
	wantAny(t, "unknown key, policy", err, logs.ErrUnsupportedPolicy)
	set(map[string]any{"display_hint": "x"}, "display_hint")
	_, err = bob.e.LoadVaultKeys(n.ctx, bob.d, v)
	noErr(t, err)
	set(map[string]any{logs.PolicyMinClient: logs.PolicyLevel + 1})
	_, err = bob.e.SyncVault(n.ctx, v)
	wantAny(t, "min_client", err, logs.ErrUnsupportedPolicy)
}
