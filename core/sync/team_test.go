package sync_test

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// qerr returns the error of a quorum change (the outcome is checked where it matters).
func qerr(_ sync.QuorumOutcome, err error) error { return err }

// Relay calls of the faulty transport (13 QR-2).
func (f *faulty) PutOrgProposal(ctx context.Context, org, p logs.ID, payload []byte, expires uint64) error {
	if err := f.err("PutOrgProposal", org); err != nil {
		return err
	}
	return f.Transport.PutOrgProposal(ctx, org, p, payload, expires)
}

func (f *faulty) PutOrgApproval(ctx context.Context, org, p logs.ID, payload []byte) error {
	if err := f.err("PutOrgApproval", org); err != nil {
		return err
	}
	return f.Transport.PutOrgApproval(ctx, org, p, payload)
}

func (f *faulty) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	if err := f.err("ListOrgProposals", org); err != nil {
		return nil, err
	}
	return f.Transport.ListOrgProposals(ctx, org)
}

func (f *faulty) DeleteOrgProposal(ctx context.Context, org, p logs.ID) error {
	if err := f.err("DeleteOrgProposal", org); err != nil {
		return err
	}
	return f.Transport.DeleteOrgProposal(ctx, org, p)
}

// relayEdit is a transport whose relay listing a test rewrites (a malicious server, QR-8).
type relayEdit struct {
	sync.Transport
	edit func([]sync.RelayedProposal) []sync.RelayedProposal
}

func (r *relayEdit) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	out, err := r.Transport.ListOrgProposals(ctx, org)
	return r.edit(out), err
}

func (x *dev) withRelay(edit func([]sync.RelayedProposal) []sync.RelayedProposal) {
	cfg := x.config()
	cfg.Transport, cfg.Ahead = &relayEdit{Transport: x.tr, edit: edit}, nil
	e, err := sync.Open(cfg)
	ok(x.w.t, err)
	x.e = e
}

// team is an org with owner alice, admins bob and carol, member dave and threshold 2 (13 §1).
type team struct {
	*fam
	bob, carol, dave *dev
}

func newTeam(t testing.TB) *team {
	t.Helper()
	f := newFam(t)
	tm := &team{fam: f, bob: f.join(t, "bob"), carol: f.join(t, "carol"), dave: f.join(t, "dave")}
	for _, x := range []*dev{tm.bob, tm.carol} {
		q, err := f.a.e.SetOrgRole(f.w.ctx, f.a.d, f.org.Org, acct(x), logs.OrgAdmin)
		ok(t, err)
		if !q.Appended || q.Threshold != 1 {
			t.Fatalf("threshold 1 appends at once: %+v", q)
		}
	}
	q, err := f.a.e.SetThreshold(f.w.ctx, f.a.d, f.org.Org, 2)
	ok(t, err)
	if !q.Appended {
		t.Fatal("set-threshold at threshold 1")
	}
	return tm
}

func (tm *team) proposals(t testing.TB, x *dev) []sync.ProposalView {
	t.Helper()
	vs, err := x.e.Proposals(tm.w.ctx, tm.org.Org)
	ok(t, err)
	return vs
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestTeamQuorum (13 QR-3…QR-6): above threshold 1 a quorum change becomes a relay proposal; a second admin's
// approval appends it with its follow-ups and deletes the relay proposal.
func TestTeamQuorum(t *testing.T) {
	tm := newTeam(t)
	w, a, org := tm.w, tm.a, tm.org.Org
	q, err := a.e.SetOrgRole(w.ctx, a.d, org, acct(tm.dave), logs.OrgAdmin)
	ok(t, err)
	if q.Appended || q.Proposal == (logs.ID{}) || q.Approvals != 1 || q.Threshold != 2 {
		t.Fatalf("pending: %+v", q)
	}
	vs := tm.proposals(t, tm.bob)
	if len(vs) != 1 || vs[0].Status != sync.ProposalOpen || vs[0].Forged != 0 || len(vs[0].Approvers) != 1 ||
		vs[0].Approvers[0] != acct(a) || vs[0].Proposal.Type != logs.TypeSetRole {
		t.Fatalf("views %+v", vs)
	}
	// Approving twice with the own account does not count twice.
	q2, err := a.e.Approve(w.ctx, a.d, org, q.Proposal)
	ok(t, err)
	if q2.Appended || q2.Approvals != 1 {
		t.Fatalf("own approval again: %+v", q2)
	}
	q3, err := tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)
	ok(t, err)
	if !q3.Appended || q3.Approvals != 2 {
		t.Fatalf("second approval: %+v", q3)
	}
	if r := tm.mirrorRole(t, tm.dave); r != "admin" {
		t.Fatalf("mirror role of dave: %q", r)
	}
	if vs := tm.proposals(t, a); len(vs) != 0 {
		t.Fatalf("relay proposal left: %+v", vs)
	}
	_, err = tm.carol.e.Approve(w.ctx, tm.carol.d, org, q.Proposal)
	want(t, err, sync.ErrNotFound)

	// More valid approvals than the threshold (the relay held them): the next approval appends.
	q, err = a.e.SetThreshold(w.ctx, a.d, org, 3)
	ok(t, err)
	p0, err := logs.DecodeProposal(must(w.srv.Session(acct(a)).ListOrgProposals(w.ctx, org))[0].Payload)
	ok(t, err)
	bl := tm.bob.d.Log()
	ok(t, w.srv.Session(acct(tm.bob)).PutOrgApproval(w.ctx, org, q.Proposal, p0.Approve(tm.bob.d.Identity(),
		logs.Signer{Account: bl.Account(), Ref: bl.Head()})))
	q4, err := tm.carol.e.Approve(w.ctx, tm.carol.d, org, q.Proposal)
	ok(t, err)
	if !q4.Appended || q4.Approvals != 3 {
		t.Fatalf("three approvals: %+v", q4)
	}

	// A removal of an admin and a policy go through the relay as well.
	q, err = a.e.RemoveMember(w.ctx, a.d, org, acct(tm.dave)) // threshold 3 now
	ok(t, err)
	ok(t, qerr(tm.carol.e.Approve(w.ctx, tm.carol.d, org, q.Proposal)))
	ok(t, qerr(tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)))
	if r := tm.mirrorRole(t, tm.dave); r != "" {
		t.Fatalf("removed dave: %q", r)
	}
	p := logs.DefaultPolicy()
	p.Export = false
	q, err = tm.bob.e.SetPolicy(w.ctx, tm.bob.d, org, p)
	ok(t, err)
	ok(t, qerr(a.e.Approve(w.ctx, a.d, org, q.Proposal)))
	ok(t, qerr(tm.carol.e.Approve(w.ctx, tm.carol.d, org, q.Proposal)))
	o, err := tm.carol.e.SyncOrg(w.ctx, org)
	ok(t, err)
	if o.Policy().Export {
		t.Fatal("policy not applied")
	}
	// A policy compared with an older position is not proposed (QR-3); at the head it is.
	old, _ := o.Entry(o.Len() - 2)
	want(t, qerr(a.e.SetPolicy(w.ctx, a.d, org, logs.DefaultPolicy(), old.Ref())), sync.ErrStale)
	if vs := tm.proposals(t, a); len(vs) != 0 {
		t.Fatalf("relayed a policy for another state: %+v", vs)
	}
	q, err = a.e.SetPolicy(w.ctx, a.d, org, logs.DefaultPolicy(), o.Head())
	ok(t, err)
	ok(t, a.e.Withdraw(w.ctx, a.d, org, q.Proposal, false))
	// A change the state rejects is refused before anything reaches the relay (QR-3).
	want(t, qerr(a.e.SetThreshold(w.ctx, a.d, org, 9)), logs.ErrMalformed)
	if vs := tm.proposals(t, a); len(vs) != 0 {
		t.Fatalf("relayed an invalid change: %+v", vs)
	}
}

// TestTeamProposalStatus (13 QR-4): stale, expired and invalid proposals, relabelled ones, and approvals that do not
// verify (forged) or repeat an account.
func TestTeamProposalStatus(t *testing.T) {
	tm := newTeam(t)
	w, a, org := tm.w, tm.a, tm.org.Org
	stale, err := a.e.SetThreshold(w.ctx, a.d, org, 3)
	ok(t, err)
	other, err := tm.bob.e.SetThreshold(w.ctx, tm.bob.d, org, 1)
	ok(t, err)
	ok(t, qerr(tm.carol.e.Approve(w.ctx, tm.carol.d, org, other.Proposal)))
	// Two proposals at the same base exclude each other: the first one is stale now.
	vs := tm.proposals(t, a)
	if len(vs) != 1 || vs[0].ID != stale.Proposal || vs[0].Status != sync.ProposalStale || vs[0].Approvers != nil {
		t.Fatalf("stale: %+v", vs)
	}
	_, err = a.e.Approve(w.ctx, a.d, org, stale.Proposal)
	want(t, err, sync.ErrStale, logs.ErrChain)
	ok(t, a.e.Withdraw(w.ctx, a.d, org, stale.Proposal, false))

	// Back to threshold 2 (now threshold 1); a proposal that expires.
	ok(t, qerr(a.e.SetThreshold(w.ctx, a.d, org, 2)))
	exp, err := a.e.SetThreshold(w.ctx, a.d, org, 3)
	ok(t, err)
	w.clock += sync.ProposalTTL
	vs = tm.proposals(t, a)
	if vs[0].Status != sync.ProposalExpired || !errors.Is(vs[0].Err, sync.ErrExpired) {
		t.Fatalf("expired: %+v", vs[0])
	}
	w.clock++
	if vs = tm.proposals(t, a); vs[0].Status != sync.ProposalExpired {
		t.Fatalf("after the expiry: %+v", vs[0])
	}
	_, err = tm.bob.e.Approve(w.ctx, tm.bob.d, org, exp.Proposal)
	want(t, err, sync.ErrExpired)
	ok(t, a.e.Withdraw(w.ctx, a.d, org, exp.Proposal, false))

	// The relay serves garbage, a proposal under another id, a forged and a repeated approval.
	open, err := a.e.SetThreshold(w.ctx, a.d, org, 3)
	ok(t, err)
	tr := w.srv.Session(acct(a))
	junk := logs.NewID()
	ok(t, tr.PutOrgProposal(w.ctx, org, junk, []byte{0xff}, w.clock+100))
	var raw []byte
	for _, r := range must(tr.ListOrgProposals(w.ctx, org)) {
		if r.ID == open.Proposal {
			raw = r.Payload
		}
	}
	relabel := logs.NewID()
	ok(t, tr.PutOrgProposal(w.ctx, org, relabel, raw, w.clock+100))
	tm.bob.withRelay(func(in []sync.RelayedProposal) []sync.RelayedProposal {
		for i := range in {
			if in[i].ID == open.Proposal {
				own := in[i].Approvals[0]
				in[i].Approvals = append(in[i].Approvals, own, sync.RelayedApproval{Account: acct(tm.dave),
					Payload: []byte{0xff}})
			}
		}
		return in
	})
	byID := map[logs.ID]sync.ProposalView{}
	for _, v := range tm.proposals(t, tm.bob) {
		byID[v.ID] = v
	}
	if v := byID[junk]; v.Status != sync.ProposalInvalid || v.Proposal != nil || !errors.Is(v.Err, logs.ErrMalformed) {
		t.Fatalf("junk: %+v", v)
	}
	if v := byID[relabel]; v.Status != sync.ProposalInvalid || !errors.Is(v.Err, sync.ErrMalformed) {
		t.Fatalf("relabelled: %+v", v)
	}
	if v := byID[open.Proposal]; v.Status != sync.ProposalOpen || v.Forged != 1 || len(v.Approvers) != 1 {
		t.Fatalf("open: %+v", v)
	}
	_, err = tm.bob.e.Approve(w.ctx, tm.bob.d, org, relabel)
	want(t, err, sync.ErrMalformed)
	// A proposal at the head whose change the state rejects (removing a non-member) is invalid.
	o, err := a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	last, _ := o.Entry(o.Len() - 1)
	inv := logs.NewProposal(o.ID(), logs.TypeRemoveMember, must(cbor.Marshal(logs.RemoveMemberBody{
		Member: logs.NewID()})), last.Ref(), logs.NewID(), w.clock+100, w.clock)
	ok(t, tr.PutOrgProposal(w.ctx, org, inv.Proposal, inv.Encode(), inv.Expiry))
	for _, v := range tm.proposals(t, a) {
		if v.ID == inv.Proposal && (v.Status != sync.ProposalInvalid || !errors.Is(v.Err, logs.ErrMalformed)) {
			t.Fatalf("invalid change: %+v", v)
		}
	}
	// An approval that decodes but names another signer than the one who signed is forged as well.
	var ap logs.Approval
	for _, r := range must(tr.ListOrgProposals(w.ctx, org)) {
		if r.ID == open.Proposal {
			ok(t, cbor.Unmarshal(r.Approvals[0].Payload, &ap))
		}
	}
	ap.Signer.Account = acct(tm.bob)
	bad := must(cbor.Marshal(ap))
	tm.carol.withRelay(func(in []sync.RelayedProposal) []sync.RelayedProposal {
		for i := range in {
			in[i].Approvals = []sync.RelayedApproval{{Account: acct(tm.bob), Payload: bad}}
		}
		return in
	})
	for _, v := range tm.proposals(t, tm.carol) {
		if v.ID == open.Proposal && (v.Forged != 1 || len(v.Approvers) != 0) {
			t.Fatalf("forged approval counted: %+v", v)
		}
	}
}

// TestTeamWithdraw (13 QR-7): deleting a proposal, deleting an unknown one, and cancelling by an anchor.
func TestTeamWithdraw(t *testing.T) {
	tm := newTeam(t)
	w, a, org := tm.w, tm.a, tm.org.Org
	q, err := a.e.SetThreshold(w.ctx, a.d, org, 3)
	ok(t, err)
	o, err := a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	n := o.Len()
	ok(t, a.e.Withdraw(w.ctx, a.d, org, q.Proposal, false))
	ok(t, a.e.Withdraw(w.ctx, a.d, org, q.Proposal, false)) // already gone
	if o, _ = a.e.SyncOrg(w.ctx, org); o.Len() != n {
		t.Fatal("withdrawing without cancel appended")
	}
	// Bob keeps his approval of a proposal (as a malicious relay could); alice cancels it in the log.
	q, err = a.e.SetThreshold(w.ctx, a.d, org, 3)
	ok(t, err)
	o, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	n = o.Len()
	ok(t, a.e.Withdraw(w.ctx, a.d, org, logs.NewID(), true))
	o, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	if o.Len() != n+1 {
		t.Fatal("no anchor")
	}
	_, err = tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)
	want(t, err, sync.ErrStale)
	// A refused deletion stops the withdrawal; a refused anchor too.
	a.withFaults(failOn("DeleteOrgProposal"))
	want(t, a.e.Withdraw(w.ctx, a.d, org, q.Proposal, true), errBoom)
	a.withFaults(failOn("AppendLog"))
	want(t, a.e.Withdraw(w.ctx, a.d, org, q.Proposal, true), errBoom)
}

// TestTeamAddAdminProposal: an add-member with role admin relayed and approved sets the mirror role of the new
// admin (quorumAccounts).
func TestTeamAddAdminProposal(t *testing.T) {
	tm := newTeam(t)
	w, a, org := tm.w, tm.a, tm.org.Org
	eve := w.create("eve")
	inv, err := a.e.Invite(w.ctx, org)
	ok(t, err)
	ok(t, eve.e.JoinOrg(w.ctx, inv))
	_, err = a.e.Contact(w.ctx, acct(eve))
	ok(t, err)
	o, err := a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	last, _ := o.Entry(o.Len() - 1)
	p := logs.NewProposal(o.ID(), logs.TypeAddMember, must(cbor.Marshal(logs.AddMemberBody{
		Member: eve.d.Log().Ref(), Role: logs.OrgAdmin})), last.Ref(), logs.NewID(), w.clock+100, w.clock)
	tr := w.srv.Session(acct(a))
	ok(t, tr.PutOrgProposal(w.ctx, org, p.Proposal, p.Encode(), p.Expiry))
	ok(t, qerr(a.e.Approve(w.ctx, a.d, org, p.Proposal)))
	q, err := tm.bob.e.Approve(w.ctx, tm.bob.d, org, p.Proposal)
	ok(t, err)
	if !q.Appended {
		t.Fatalf("%+v", q)
	}
	if r := tm.mirrorRole(t, eve); r != "admin" {
		t.Fatalf("eve: %q", r)
	}
}

// TestTeamQuorumFailures: refusals of the relay and of the org log in every step.
func TestTeamQuorumFailures(t *testing.T) {
	tm := newTeam(t)
	w, a, org := tm.w, tm.a, tm.org.Org
	for _, op := range []string{"PutOrgProposal", "PutOrgApproval"} {
		a.withFaults(failOn(op))
		want(t, qerr(a.e.SetThreshold(w.ctx, a.d, org, 3)), errBoom)
	}
	a.reopen()
	q, err := a.e.SetThreshold(w.ctx, a.d, org, 3)
	ok(t, err)
	for _, op := range []string{"GetLog", "ListOrgProposals"} {
		tm.bob.withFaults(failOn(op, org))
		_, err = tm.bob.e.Proposals(w.ctx, org)
		want(t, err, errBoom)
		want(t, qerr(tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)), errBoom)
	}
	tm.bob.withFaults(failOn("PutOrgApproval"))
	want(t, qerr(tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)), errBoom)
	tm.bob.withFaults(failOn("AppendLog"))
	want(t, qerr(tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)), errBoom)
	// The relay refuses the deletion after the entry landed: the approval still succeeded.
	tm.bob.withFaults(failOn("DeleteOrgProposal"))
	q2, err := tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)
	ok(t, err)
	if !q2.Appended {
		t.Fatalf("%+v", q2)
	}
	// Left behind: this one and the one whose own approval failed above; both stale now.
	vs := tm.proposals(t, a)
	if len(vs) != 2 || vs[0].Status != sync.ProposalStale || vs[1].Status != sync.ProposalStale {
		t.Fatalf("left behind: %+v", vs)
	}
	// An unconfirmed device (joined by passkey, or activated by emergency access) neither approves nor proposes.
	u := unlock(t, a)
	ok(t, u.e.LoadIdentity(w.ctx, u.d))
	want(t, qerr(a.e.Approve(w.ctx, u.d, org, q.Proposal)), logs.ErrUnconfirmed)
	want(t, qerr(a.e.SetThreshold(w.ctx, u.d, org, 1)), logs.ErrUnconfirmed)
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)
	want(t, qerr(a.e.Approve(w.ctx, noID, org, q.Proposal)), sync.ErrNoKey)
	want(t, qerr(a.e.SetThreshold(w.ctx, noID, org, 2)), sync.ErrNoKey)
}

// orgQuorumEntry appends a quorum entry signed by x alone (threshold 1) with a raw body to the org log.
func orgQuorumEntry(t testing.TB, x *dev, org logs.ID, typ string, body any) {
	t.Helper()
	o, err := x.e.SyncOrg(x.w.ctx, org)
	ok(t, err)
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	l := x.d.Log()
	s := logs.Signer{Account: l.Account(), Ref: l.Head()}
	e, err := logs.NewEntry(logs.Draft{Log: o.ID(), Seq: o.Len(), Prev: &h, Time: x.w.clock, Type: typ, Body: body,
		Signers: []logs.Signer{s}, Proposal: &logs.ProposalRef{ID: logs.NewID(), Expiry: x.w.clock + 100}})
	ok(t, err)
	e = logs.SignQuorum(e, x.d.Identity(), s)
	ok(t, x.tr.AppendLog(x.w.ctx, o.ID(), sync.Append{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash(), Bytes: e.Encode()}))
}

// rawPolicy is a set-policy body with raw values.
func rawPolicy(kv map[string]any) logs.SetPolicyBody {
	m := map[string]logs.RawCBOR{}
	for k, v := range kv {
		m[k] = must(cbor.Marshal(v))
	}
	return logs.SetPolicyBody{Policy: m, Optional: []string{}}
}

// createSoft creates an account whose first device has storage class software (DV-2).
func (w *world) createSoft(name string) *dev {
	w.t.Helper()
	o := opts(name)
	o.Storage = logs.StorageSoftware
	d, out, err := account.Create(o)
	ok(w.t, err)
	x := w.device(d, w.srv.Session(d.Log().Account()), sync.JoinedGenesis)
	ok(w.t, x.e.Publish(w.ctx, out))
	_, err = x.e.LoadKeyring(w.ctx, d)
	ok(w.t, err)
	return x
}

// TestTeamPolicyEnforcement (13 PO-4…PO-6): an unsupported policy and device_storage stop the use of the org's
// vaults; account-owned vaults are not affected.
func TestTeamPolicyEnforcement(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	b := f.join(t, "bob")
	soft := w.createSoft("soft")
	inv, err := a.e.Invite(w.ctx, org)
	ok(t, err)
	ok(t, soft.e.JoinOrg(w.ctx, inv))
	_, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	ok(t, a.e.AddMember(w.ctx, a.d, org, acct(soft)))
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("team"))
	a.grant(t, v, logs.RoleRead, b, soft)
	soft.mustRead(t, v, 1)
	p, err := b.e.VaultPolicy(w.ctx, v)
	ok(t, err)
	if p == nil || p.ShareLinks != logs.ShareLinksAllow {
		t.Fatalf("default policy %+v", p)
	}
	own := a.sharedVault(t)
	if p, err := a.e.VaultPolicy(w.ctx, own); err != nil || p != nil {
		t.Fatalf("account-owned vault: %+v %v", p, err)
	}
	if p, err := a.e.HeldPolicy(own); err != nil || p != nil {
		t.Fatalf("held, account-owned vault: %+v %v", p, err)
	}
	if p, err := b.e.HeldPolicy(v); err != nil || p == nil {
		t.Fatalf("held policy: %+v %v", p, err)
	}
	b.reopen() // a new engine holds the vault's state but not the org log yet
	_, err = b.e.HeldPolicy(v)
	want(t, err, sync.ErrNotFound)

	// device_storage = hardware: the software device stops, hardware devices go on.
	hw := logs.DefaultPolicy()
	hw.DeviceStorage = logs.StorageHardware
	ok(t, qerr(a.e.SetPolicy(w.ctx, a.d, org, hw)))
	_, err = soft.read(v)
	want(t, err, logs.ErrPolicy)
	_, err = soft.e.SyncVault(w.ctx, v)
	want(t, err, logs.ErrPolicy)
	b.mustRead(t, v, 1)

	// An unknown key fails closed for every use; min_client above the level likewise.
	orgQuorumEntry(t, a, org, logs.TypeSetPolicy, rawPolicy(map[string]any{"require_idp": true}))
	_, err = b.read(v)
	want(t, err, logs.ErrUnsupportedPolicy)
	_, err = a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	want(t, err, logs.ErrUnsupportedPolicy)
	_, err = b.e.VaultPolicy(w.ctx, v)
	want(t, err, logs.ErrUnsupportedPolicy)
	_, err = b.e.HeldPolicy(v)
	want(t, err, logs.ErrUnsupportedPolicy)
	orgQuorumEntry(t, a, org, logs.TypeSetPolicy, rawPolicy(map[string]any{logs.PolicyMinClient: logs.PolicyLevel + 1}))
	_, err = b.read(v)
	want(t, err, logs.ErrUnsupportedPolicy)
	// The org's own copy still validates and shows the policy.
	o, err := b.e.SyncOrg(w.ctx, org)
	ok(t, err)
	if o.Policy().MinClient != logs.PolicyLevel+1 {
		t.Fatal("policy not shown")
	}
	b.reopen()
	b.withFaults(failOn("GetLog", v))
	_, err = b.e.VaultPolicy(w.ctx, v)
	want(t, err, errBoom)
	b.reopen()
	b.withFaults(failOn("GetLog", org))
	_, err = b.e.VaultPolicy(w.ctx, v)
	want(t, err, errBoom)
}

// TestTeamPolicyIdP (spec/24 IP-17, IP-18): under a policy with idp the org's vaults need a recorded login of this
// holder (another device of the same account needs its own); the org log stays usable; a policy change of the
// issuer makes the login useless; logins are kept sorted in the persisted state and survive a restart.
func TestTeamPolicyIdP(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	b := f.join(t, "bob")
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("team"))
	a.grant(t, v, logs.RoleRead, b)
	b.mustRead(t, v, 1)
	p := logs.DefaultPolicy()
	p.IdP = &logs.IdPPolicy{Issuer: "https://idp.example.org/realms/team", ClientID: "symbolon", MaxAge: 3600}
	ok(t, qerr(a.e.SetPolicy(w.ctx, a.d, org, p)))
	_, err = b.read(v)
	want(t, err, sync.ErrIdPLogin)
	_, err = b.e.SyncVault(w.ctx, v)
	want(t, err, sync.ErrIdPLogin)
	_, err = a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	want(t, err, sync.ErrIdPLogin)
	_, err = b.e.HeldPolicy(v)
	want(t, err, sync.ErrIdPLogin)
	if _, err := b.e.SyncOrg(w.ctx, org); err != nil {
		t.Fatal("org log not usable:", err)
	}
	if _, found := b.e.IdPLoginOf(org); found {
		t.Fatal("login before recording")
	}
	sub := sync.Hash{1}
	changed, err := b.e.RecordIdPLogin(w.ctx, org, p.IdP.Issuer, p.IdP.ClientID, sub)
	ok(t, err)
	if changed {
		t.Fatal("first login reported as changed")
	}
	other := logs.NewID() // a second org sorts before or after: the list stays sorted
	_, err = b.e.RecordIdPLogin(w.ctx, other, p.IdP.Issuer, p.IdP.ClientID, sub)
	ok(t, err)
	b.mustRead(t, v, 1)
	b.reopen()
	b.mustRead(t, v, 1)
	if l, found := b.e.IdPLoginOf(org); !found || l.At != w.clock || l.Subject != sub {
		t.Fatalf("%+v %v", l, found)
	}
	if changed, _ := b.e.RecordIdPLogin(w.ctx, org, p.IdP.Issuer, p.IdP.ClientID, sync.Hash{2}); !changed {
		t.Fatal("subject change not reported")
	}
	if changed, _ := b.e.RecordIdPLogin(w.ctx, org, p.IdP.Issuer, p.IdP.ClientID, sync.Hash{2}); changed {
		t.Fatal("the same subject reported as changed")
	}
	if changed, _ := b.e.RecordIdPLogin(w.ctx, org, "https://other.example.org", p.IdP.ClientID, sync.Hash{3}); changed {
		t.Fatal("subject of another issuer reported as changed")
	}
	if changed, _ := b.e.RecordIdPLogin(w.ctx, org, "https://a.example.org", p.IdP.ClientID, sync.Hash{4}); changed {
		t.Fatal("subject of a (smaller) other issuer reported as changed")
	}
	// A failed save keeps the persisted login (the working copy is a clone).
	before, _ := b.e.IdPLoginOf(org)
	e, err := b.open(func(c *sync.Config) { c.Store = failingStore{Store: b.store, save: errBoom} })
	ok(t, err)
	_, err = e.RecordIdPLogin(w.ctx, org, p.IdP.Issuer, p.IdP.ClientID, sync.Hash{9})
	want(t, err, errBoom)
	if after, _ := e.IdPLoginOf(org); after != before {
		t.Fatalf("a failed save changed the login: %+v", after)
	}
	_, err = b.read(v)
	want(t, err, sync.ErrIdPLogin) // the login names another issuer now
	ok0(b.e.RecordIdPLogin(w.ctx, org, p.IdP.Issuer, p.IdP.ClientID, sub))
	w.clock += 3600
	_, err = b.read(v)
	want(t, err, sync.ErrIdPLogin)
}

// TestPairUnderIdPPolicy (07 HO-1, 24 IP-17, IP-18): a device paired into an account whose org requires an IdP
// login holds no login yet. The pairing succeeds: the handover skips the heads of the org's vault and loads none of
// its keys (fail closed), the vault log is still validated up to the handed-over position, and after its own login
// the device reads the vault. The gossip comparison skips the vault as well.
func TestPairUnderIdPPolicy(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("team"))
	p := logs.DefaultPolicy()
	p.IdP = &logs.IdPPolicy{Issuer: "https://idp.example.org/realms/team", ClientID: "symbolon", MaxAge: 3600}
	ok(t, qerr(a.e.SetPolicy(w.ctx, a.d, org, p)))
	phone := a.pair("phone")
	if _, err := phone.e.Keys().TK(items.ID(v), 0); err == nil {
		t.Fatal("a key of the org vault was loaded without a login")
	}
	if _, has := phone.e.VaultState(v).Head(); has {
		t.Fatal("a head of the org vault was accepted without a login")
	}
	if m, found := lookupHWM(phone.e.State().Logs.Vaults, v); !found || m.HWM != a.e.VaultLog(v).Head() {
		t.Fatalf("vault log mark %+v %v", m, found)
	}
	_, err = phone.read(v)
	want(t, err, sync.ErrIdPLogin)
	ok(t, a.e.SetStatus(sync.StatusConfirmed))
	_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	ok(t, phone.e.CheckGossip(w.ctx, phone.d.AK(), phone.d.AKEpoch()))
	ok0(phone.e.RecordIdPLogin(w.ctx, org, p.IdP.Issuer, p.IdP.ClientID, sync.Hash{1}))
	phone.mustRead(t, v, 1)
}

func ok0(_ bool, err error) {
	if err != nil {
		panic(err)
	}
}

// TestTeamGrantAdmins (13 PO-7): with admin_access the vault admin's client grants every owner and admin of the org
// role admin in the org vaults it administers.
func TestTeamGrantAdmins(t *testing.T) {
	tm := newTeam(t)
	w, a, org := tm.w, tm.a, tm.org.Org
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("ops"))
	a.grant(t, v, logs.RoleRead, tm.dave)
	tm.join(t, "erin") // a member without access gets nothing from admin_access
	granted, err := a.e.GrantAdmins(w.ctx, a.d, v)
	ok(t, err)
	if len(granted) != 0 {
		t.Fatal("granted without admin_access", granted)
	}
	own := a.sharedVault(t)
	if g, err := a.e.GrantAdmins(w.ctx, a.d, own); err != nil || g != nil {
		t.Fatalf("account-owned vault: %v %v", g, err)
	}
	p := logs.DefaultPolicy()
	p.AdminAccess = true
	q, err := a.e.SetPolicy(w.ctx, a.d, org, p)
	ok(t, err)
	ok(t, qerr(tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)))
	// dave reads but does not administer the vault: his client grants nothing.
	if g, err := tm.dave.e.GrantAdmins(w.ctx, tm.dave.d, v); err != nil || g != nil {
		t.Fatalf("non-admin: %v %v", g, err)
	}
	a.withFaults(failOn("GetLog", acct(tm.carol))) // carol never signed: her log is fetched for the contact
	_, err = a.e.GrantAdmins(w.ctx, a.d, v)
	want(t, err, errBoom)
	a.withFaults(failOn("SetVaultMember"))
	_, err = a.e.GrantAdmins(w.ctx, a.d, v)
	want(t, err, errBoom)
	a.reopen()
	granted, err = a.e.GrantAdmins(w.ctx, a.d, v)
	ok(t, err)
	if len(granted) != 2 {
		t.Fatalf("granted %v", granted)
	}
	tm.bob.mustRead(t, v, 1)
	if r, _ := a.e.VaultLog(v).RoleAt(acct(tm.carol), a.e.VaultLog(v).Head()); r != logs.RoleAdmin {
		t.Fatalf("carol: %q", r)
	}
	granted, err = a.e.GrantAdmins(w.ctx, a.d, v)
	ok(t, err)
	if len(granted) != 0 {
		t.Fatal("granted twice", granted)
	}
	a.withFaults(failOn("GetLog", v))
	_, err = a.e.GrantAdmins(w.ctx, a.d, v)
	want(t, err, errBoom)
	a.reopen()
	q, err = a.e.SetPolicy(w.ctx, a.d, org, logs.DefaultPolicy())
	ok(t, err)
	ok(t, qerr(tm.bob.e.Approve(w.ctx, tm.bob.d, org, q.Proposal)))
	ok(t, qerr(a.e.SetThreshold(w.ctx, a.d, org, 1)))
	ok(t, qerr(tm.bob.e.Approve(w.ctx, tm.bob.d, org, must(a.e.Proposals(w.ctx, org))[0].ID)))
	orgQuorumEntry(t, a, org, logs.TypeSetPolicy, rawPolicy(map[string]any{"unknown": 1}))
	_, err = a.e.GrantAdmins(w.ctx, a.d, v)
	want(t, err, logs.ErrUnsupportedPolicy)
}

// TestTeamAccountLog (13 AV-1): the own account log and a member's, validated against its pin.
func TestTeamAccountLog(t *testing.T) {
	tm := newTeam(t)
	w, a := tm.w, tm.a
	l, err := a.e.AccountLog(w.ctx, acct(a))
	ok(t, err)
	if l != a.d.Log() {
		t.Fatal("own log")
	}
	l, err = a.e.AccountLog(w.ctx, acct(tm.bob))
	ok(t, err)
	if l.Account() != acct(tm.bob) || l.GenesisKid() != tm.bob.d.Log().GenesisKid() {
		t.Fatal("bob's log")
	}
	a.withFaults(failOn("GetLog", acct(tm.carol)))
	_, err = a.e.AccountLog(w.ctx, acct(tm.carol))
	want(t, err, errBoom)
}

// TestHandoverOrgVault: a device paired into an account that owns an org vault merges the handover (the org pins
// before the vault logs that need them, PN-4, VL-7) and reads the vault.
func TestHandoverOrgVault(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("ops"))
	y := a.pair("phone")
	if _, ok := y.e.OrgPin(org); !ok {
		t.Fatal("org pin not handed over")
	}
	y.mustRead(t, v, 1)
}
