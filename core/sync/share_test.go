package sync_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// fam is an org of alice (05 §8) in one world.
type fam struct {
	w   *world
	a   *dev
	org logs.OrgRef
}

func newFam(t testing.TB) *fam {
	t.Helper()
	w := newWorld(t)
	a := w.create("alice")
	ref, err := a.e.CreateOrg(w.ctx, a.d)
	ok(t, err)
	return &fam{w: w, a: a, org: ref}
}

func acct(x *dev) logs.ID { return x.d.Log().Account() }

// join creates an account that joins the org with an invitation and is admitted by alice.
func (f *fam) join(t testing.TB, name string) *dev {
	t.Helper()
	x := f.w.create(name)
	inv, err := f.a.e.Invite(f.w.ctx, f.org.Org)
	ok(t, err)
	ok(t, x.e.JoinOrg(f.w.ctx, inv))
	_, err = f.a.e.SyncOrg(f.w.ctx, f.org.Org)
	ok(t, err)
	ok(t, f.a.e.AddMember(f.w.ctx, f.a.d, f.org.Org, acct(x)))
	return x
}

// vault creates an account-owned shared vault of x with one item.
func (x *dev) sharedVault(t testing.TB) logs.ID {
	t.Helper()
	v, err := x.e.CreateVault(x.w.ctx, x.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = x.e.SyncVault(x.w.ctx, v)
	ok(t, err)
	x.writeIn(v, logs.NewID(), login("shared"))
	return v
}

func (x *dev) grant(t testing.TB, v logs.ID, role logs.Role, to ...*dev) {
	t.Helper()
	var shares []sync.Share
	for _, y := range to {
		shares = append(shares, sync.Share{Account: acct(y), Role: role})
	}
	ok(t, x.e.Grant(x.w.ctx, x.d, v, shares))
}

// read loads the keys of a vault and syncs it; it returns the number of accepted items.
func (x *dev) read(v logs.ID) (int, error) {
	if _, err := x.e.LoadVaultKeys(x.w.ctx, x.d, v); err != nil {
		return 0, err
	}
	if _, err := x.e.SyncVault(x.w.ctx, v); err != nil {
		return 0, err
	}
	return len(x.e.VaultState(v).Triples()), nil
}

func (x *dev) mustRead(t testing.TB, v logs.ID, n int) {
	t.Helper()
	got, err := x.read(v)
	ok(t, err)
	if got != n {
		t.Fatalf("reads %d items, want %d", got, n)
	}
}

// rewriter is a Transport whose GetLog, GetHeads, GetVaultEnvelopes and ListOrgs results can be rewritten.
type rewriter struct {
	sync.Transport
	orgs  func() []sync.Membership
	log   func(id logs.LogID, out [][]byte) [][]byte
	heads func(out [][]byte) [][]byte
	envs  func(out []sync.Envelope) []sync.Envelope
	wraps func(out []sync.Envelope) []sync.Envelope
}

func (r *rewriter) GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	out, err := r.Transport.GetEnvelopes(ctx, recipient, after)
	if err != nil || r.wraps == nil {
		return out, err
	}
	return r.wraps(out), nil
}

func (r *rewriter) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	out, err := r.Transport.GetLog(ctx, id, from)
	if err != nil || r.log == nil {
		return out, err
	}
	return r.log(id, out), nil
}

func (r *rewriter) ListOrgs(ctx context.Context) ([]sync.Membership, error) {
	if r.orgs == nil {
		return r.Transport.ListOrgs(ctx)
	}
	return r.orgs(), nil
}

func (r *rewriter) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	out, err := r.Transport.GetHeads(ctx, v, from)
	if err != nil || r.heads == nil {
		return out, err
	}
	out.Records = r.heads(out.Records)
	out.End = harness.EndOf(out.Records, out.End)
	return out, nil
}

func (r *rewriter) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	out, err := r.Transport.GetVaultEnvelopes(ctx, v, after)
	if err != nil || r.envs == nil {
		return out, err
	}
	return r.envs(out), nil
}

// withRewriter reopens the device's engine over a rewriting transport.
func (x *dev) withRewriter(r *rewriter) {
	r.Transport = x.tr
	cfg := x.config()
	cfg.Transport, cfg.Ahead = r, nil
	e, err := sync.Open(cfg)
	ok(x.w.t, err)
	x.e = e
}

// failNth fails the n-th call (1-based) of op.
func failNth(op string, n int) func(string, logs.ID) error {
	calls := 0
	return func(o string, _ logs.ID) error {
		if o != op {
			return nil
		}
		calls++
		if calls == n {
			return errBoom
		}
		return nil
	}
}

// fakeLog returns the entries of a valid account log with the given id and a fresh genesis.
func fakeLog(t testing.TB, id logs.ID) [][]byte {
	t.Helper()
	idk, dk := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: id}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: id, Identity: logs.KeyOf(idk.Bundle()),
			Authority: logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(dk.Bundle()),
				Name: bytes.Repeat([]byte{1}, 100), Storage: logs.StorageHardware}, MinVersion: 1}})
	ok(t, err)
	return [][]byte{g.Sign(idk, dk).Encode()}
}

func TestContacts(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	stranger := w.create("stranger")

	want(t, func() error { _, err := a.e.Contact(w.ctx, acct(a)); return err }(), sync.ErrInvalid)
	want(t, func() error { _, err := a.e.Contact(w.ctx, acct(stranger)); return err }(), sync.ErrNotFound)
	_, err := a.e.SafetyNumber(acct(stranger))
	want(t, err, sync.ErrNotFound)
	want(t, a.e.VerifyContact(w.ctx, acct(stranger), "x"), sync.ErrNotFound)

	p, err := a.e.Contact(w.ctx, acct(b))
	ok(t, err)
	if p.State != sync.PinTOFU {
		t.Fatalf("contact: %+v", p)
	}
	sn, err := a.e.SafetyNumber(acct(b))
	ok(t, err)
	bsn, err := b.e.SafetyNumber(acct(a)) // bob pinned alice (the owner) when he joined
	ok(t, err)
	if sn != bsn || sn != crypto.SafetyNumber(a.d.Log().GenesisKid(), b.d.Log().GenesisKid()) {
		t.Fatalf("safety numbers %q %q", sn, bsn)
	}
	want(t, a.e.VerifyContact(w.ctx, acct(b), "12345"), sync.ErrMismatch)
	ok(t, a.e.VerifyContact(w.ctx, acct(b), strings.ReplaceAll(sn, " ", "")+"\n"))
	if p, _ := a.e.Pin(acct(b)); p.State != sync.PinVerified || p.Verified == nil {
		t.Fatalf("verified pin: %+v", p)
	}
	p, err = a.e.Contact(w.ctx, acct(b)) // a verified pin stays verified
	ok(t, err)
	if p.State != sync.PinVerified {
		t.Fatalf("contact again: %+v", p)
	}

	// Key change (PN-3): the server serves another genesis for bob.
	fake := fakeLog(t, acct(b))
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == acct(b) {
			return fake
		}
		return out
	}})
	_, err = a.e.Contact(w.ctx, acct(b))
	want(t, err, crypto.ErrKeyChanged)
	_, err = a.e.ServedSafetyNumber(w.ctx, acct(a))
	want(t, err, sync.ErrInvalid)
	served, err := a.e.ServedSafetyNumber(w.ctx, acct(b))
	ok(t, err)
	if served == sn {
		t.Fatal("served safety number equals the pinned one")
	}
	want(t, a.e.AcceptKeyChange(w.ctx, acct(b), sn), sync.ErrMismatch)
	ok(t, a.e.AcceptKeyChange(w.ctx, acct(b), served))
	got, err := a.e.SafetyNumber(acct(b))
	ok(t, err)
	if got != served {
		t.Fatal("pin not replaced")
	}
	if !hasLogCopy(a.e.State(), logs.LogID{Kind: logs.KindAccount, ID: acct(b)}) {
		t.Fatal("no copy of the re-pinned log (07 CS-16)")
	}
	_, err = a.e.Contact(w.ctx, acct(b))
	ok(t, err)
	want(t, a.e.AcceptKeyChange(w.ctx, acct(stranger), served), sync.ErrNotFound)

	// servedLog failures: a refused fetch, an invalid log, an empty log.
	a.withFaults(failOn("GetLog", acct(b)))
	_, err = a.e.ServedSafetyNumber(w.ctx, acct(b))
	want(t, err, errBoom)
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID != acct(b) {
			return out
		}
		return append(out, out[0])
	}})
	_, err = a.e.ServedSafetyNumber(w.ctx, acct(b))
	want(t, err, logs.ErrChain)
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == acct(b) {
			return nil
		}
		return out
	}})
	_, err = a.e.ServedSafetyNumber(w.ctx, acct(b))
	want(t, err, sync.ErrNotFound)
}

func TestInvitation(t *testing.T) {
	inv := sync.Invitation{Org: logs.OrgRef{Org: logs.ID{1, 2}, Genesis: logs.Hash{3}}, Secret: [16]byte{4, 5}}
	s := inv.String()
	if !strings.HasPrefix(s, "symbolon-org:") || strings.ToLower(s) != s {
		t.Fatalf("text form %q", s)
	}
	_, err := sync.ParseInvitation("  " + strings.ToUpper(s[:13]) + strings.ToUpper(s[13:]) + "\n")
	if err == nil {
		t.Fatal("upper-case prefix accepted")
	}
	got, err := sync.ParseInvitation(" " + s[:13] + strings.ToUpper(s[13:]) + "\n")
	ok(t, err)
	if got != inv {
		t.Fatalf("round trip %+v", got)
	}
	for name, bad := range map[string]string{
		"no prefix":  strings.TrimPrefix(s, "symbolon-org:"),
		"not base32": "symbolon-org:!!!",
		"short":      s[:len(s)-2],
		"empty":      "symbolon-org:",
	} {
		if _, err := sync.ParseInvitation(bad); !errors.Is(err, sync.ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if sync.InviteHash([]byte{1}) != logs.Hash(crypto.Hash(crypto.Label("org-invite"), []byte{1})) {
		t.Fatal("invite hash")
	}
}

func TestOrgLifecycle(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	if p, found := a.e.OrgPin(f.org.Org); !found || p.State != sync.PinVerified {
		t.Fatalf("own org pin: %+v", p)
	}
	b := f.join(t, "bob")
	if p, _ := b.e.OrgPin(f.org.Org); p.State != sync.PinTOFU {
		t.Fatalf("joined org pin: %+v", p)
	}
	o, found := b.e.Org(f.org.Org)
	if !found || o.Owner().Account != acct(a) {
		t.Fatal("org copy")
	}
	if _, found := b.e.Org(logs.NewID()); found {
		t.Fatal("unknown org found")
	}
	c := w.create("carol")
	inv, err := a.e.Invite(w.ctx, f.org.Org)
	ok(t, err)
	ok(t, c.e.JoinOrg(w.ctx, inv))
	inv2, err := a.e.Invite(w.ctx, f.org.Org)
	ok(t, err)
	ok(t, c.tr.RedeemOrgInvite(w.ctx, f.org.Org, inv2.Secret[:])) // carol redeems twice: listed once
	_, err = a.e.SyncOrg(w.ctx, f.org.Org)
	ok(t, err)
	waiting, err := a.e.Waiting(w.ctx, f.org.Org)
	ok(t, err)
	if len(waiting) != 1 || waiting[0] != acct(c) {
		t.Fatalf("waiting %v", waiting)
	}
	_, err = a.e.Invite(w.ctx, f.org.Org) // an open invitation is not listed as waiting
	ok(t, err)

	// Groups, then removal of a member (the server mirror drops it, groups drop it).
	ok(t, a.e.AddMember(w.ctx, a.d, f.org.Org, acct(c)))
	group := logs.NewID()
	ok(t, a.e.SetGroup(w.ctx, a.d, f.org.Org, group, []logs.ID{acct(c), acct(b), acct(c)}, nil))
	o, _ = a.e.Org(f.org.Org)
	g, _ := o.Group(group)
	if len(g.Members) != 2 || len(g.Managers) != 0 {
		t.Fatalf("group %+v", g)
	}
	if l := sync.Applicants(o, []sync.OrgInvite{{RedeemedBy: acct(c)}}); len(l) != 0 {
		t.Fatalf("a member still waits: %v", l)
	}
	ok(t, qerr(a.e.RemoveMember(w.ctx, a.d, f.org.Org, acct(c))))
	waiting, err = a.e.Waiting(w.ctx, f.org.Org)
	ok(t, err)
	if len(waiting) != 0 {
		t.Fatalf("waiting after removal %v", waiting)
	}
	orgs, err := c.tr.ListOrgs(w.ctx)
	ok(t, err)
	if len(orgs) != 0 {
		t.Fatalf("removed member still listed: %v", orgs)
	}

	// A member is no admin: its entries fail validation before upload.
	want(t, b.e.SetGroup(w.ctx, b.d, f.org.Org, group, []logs.ID{acct(b)}, nil), logs.ErrUnauthorised)
	want(t, b.e.AddMember(w.ctx, b.d, f.org.Org, acct(b)), sync.ErrInvalid)
	// Joining an org of the own account fails at the contact step; a second org with the same id and another
	// genesis is a key change.
	own, err := a.e.Invite(w.ctx, f.org.Org)
	ok(t, err)
	want(t, a.e.JoinOrg(w.ctx, own), sync.ErrInvalid)
	forged := inv
	forged.Org.Genesis = logs.Hash{9}
	want(t, b.e.JoinOrg(w.ctx, forged), crypto.ErrKeyChanged)
	_, err = c.e.Invite(w.ctx, logs.NewID())
	want(t, err, logs.ErrUnauthorised)
	_, err = c.e.Waiting(w.ctx, logs.NewID())
	want(t, err, sync.ErrNotFound)

	// Carol joins again long after: only the new invitation is listed, and the answer to her first try was lost.
	w.clock += memserver.InviteTTL + 1
	again, err := a.e.Invite(w.ctx, f.org.Org)
	ok(t, err)
	ok(t, c.tr.RedeemOrgInvite(w.ctx, f.org.Org, again.Secret[:]))
	ok(t, c.e.JoinOrg(w.ctx, again))
	waiting, err = a.e.Waiting(w.ctx, f.org.Org)
	ok(t, err)
	if len(waiting) != 1 || waiting[0] != acct(c) {
		t.Fatalf("waiting again: %v", waiting)
	}
	stranger := w.create("dave")
	want(t, stranger.e.JoinOrg(w.ctx, again), sync.ErrNotFound) // redeemed by somebody else
}

func TestOrgFailures(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	org := f.org.Org
	other := w.create("other")

	// CreateOrg: no identity, an identity the log does not know, refused registration, failed upload, failed sync.
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)
	_, err = a.e.CreateOrg(w.ctx, noID)
	want(t, err, sync.ErrNoKey)
	_, err = other.e.CreateOrg(w.ctx, a.d)
	want(t, err, logs.ErrUnauthorised)
	for _, op := range []string{"CreateOrg", "AppendLog", "GetLog"} {
		a.withFaults(failOn(op))
		_, err := a.e.CreateOrg(w.ctx, a.d)
		want(t, err, errBoom)
	}
	a.reopen()

	// Invite and Waiting refused by the server.
	a.withFaults(failOn("CreateOrgInvite"))
	_, err = a.e.Invite(w.ctx, org)
	want(t, err, errBoom)
	a.reopen()
	_, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	a.withFaults(failOn("ListOrgInvites"))
	_, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	_, err = a.e.Waiting(w.ctx, org)
	want(t, err, errBoom)

	// JoinOrg: redeem refused, org log refused.
	c := w.create("carol")
	a.reopen()
	inv, err := a.e.Invite(w.ctx, org)
	ok(t, err)
	c.withFaults(failOn("RedeemOrgInvite"))
	want(t, c.e.JoinOrg(w.ctx, inv), errBoom)
	c.withFaults(failOn("GetLog", org))
	want(t, c.e.JoinOrg(w.ctx, inv), errBoom)

	// Org operations: no identity, sync refused, contact refused, mirror refused.
	want(t, a.e.SetGroup(w.ctx, noID, org, logs.NewID(), nil, nil), sync.ErrNoKey)
	a.withFaults(failOn("GetLog", org))
	want(t, a.e.SetGroup(w.ctx, a.d, org, logs.NewID(), nil, nil), errBoom)
	want(t, a.e.AddMember(w.ctx, a.d, org, acct(other)), sync.ErrNotFound)
	a.withFaults(failOn("SetOrgMember"))
	want(t, qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(b))), errBoom)
	a.reopen()
	want(t, qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(other))), logs.ErrMalformed)
	_ = b
}

func TestSyncOrg(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	org := f.org.Org
	_, err := b.e.SyncOrg(w.ctx, logs.NewID())
	want(t, err, logs.ErrUnauthorised)

	// After a restart the copy is rebuilt from the persisted mark: a rollback and a fork are detected.
	ok(t, a.e.SetGroup(w.ctx, a.d, org, logs.NewID(), []logs.ID{acct(b)}, nil))
	_, err = b.e.SyncOrg(w.ctx, org)
	ok(t, err)
	b.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return out[:len(out)-1]
		}
		return out
	}})
	_, err = b.e.SyncOrg(w.ctx, org)
	want(t, err, sync.ErrRollback)
	b.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return nil
		}
		return out
	}})
	_, err = b.e.SyncOrg(w.ctx, org)
	want(t, err, sync.ErrRollback)
	b.reopen()
	_, err = b.e.SyncOrg(w.ctx, org)
	ok(t, err)
	// A served entry that does not validate.
	b.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return [][]byte{out[0], out[2]}
		}
		return out
	}})
	_, err = b.e.SyncOrg(w.ctx, org)
	want(t, err, logs.ErrChain)
	// A replaced genesis is a key change, even for a copy that already holds the log (pin check first).
	o, _ := a.e.Org(org)
	g := o.Entries()[0]
	alt, err := logs.NewEntry(logs.Draft{Log: g.Log, Time: g.Time + 1, Type: g.Type, Body: logs.OrgGenesisBody{Org: org,
		Owner: a.d.Log().Ref(), Threshold: 1}, Signers: g.Signers})
	ok(t, err)
	alt = alt.Sign(a.d.Identity())
	b.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return [][]byte{alt.Encode()}
		}
		return out
	}})
	_, err = b.e.SyncOrg(w.ctx, org)
	want(t, err, crypto.ErrKeyChanged)
	// A pinned org whose log the server withholds from a client without a copy.
	c := w.create("carol")
	inv, err := a.e.Invite(w.ctx, org)
	ok(t, err)
	c.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return nil
		}
		return out
	}})
	want(t, c.e.JoinOrg(w.ctx, inv), sync.ErrRollback)
}

// rejoin takes a member that saw the whole org log out of the org and hands it a new invitation.
func (f *fam) rejoin(t *testing.T, b *dev) sync.Invitation {
	t.Helper()
	w, a, org := f.w, f.a, f.org.Org
	_, err := b.e.SyncOrg(w.ctx, org)
	ok(t, err)
	ok(t, qerr(a.e.RemoveMember(w.ctx, a.d, org, acct(b))))
	inv, err := a.e.Invite(w.ctx, org)
	ok(t, err)
	return inv
}

// TestRejoinOrg (OI-338, 05 SH-3): a removed member joins the org again on a device that knows its log. The server
// serves an invited account the genesis alone, which is no rollback: joining succeeds, the org stays unusable
// (ErrInvited), mark and copy stay as they are, and the log is used again after the admission.
func TestRejoinOrg(t *testing.T) {
	for _, reopen := range []bool{false, true} { // the log in memory, or only its mark and copy in the state
		f := newFam(t)
		w, a, org := f.w, f.a, f.org.Org
		b := f.join(t, "bob")
		inv := f.rejoin(t, b)
		if reopen {
			b.reopen()
		}
		before := b.e.State()
		ok(t, b.e.JoinOrg(w.ctx, inv))
		_, err := b.e.SyncOrg(w.ctx, org)
		want(t, err, sync.ErrInvited)
		want(t, b.e.AnchorOrg(w.ctx, b.d, org), sync.ErrInvited) // the other way to read an org log
		if st := b.e.State(); !slices.Equal(st.Logs.Orgs, before.Logs.Orgs) || !reflect.DeepEqual(st.Copies, before.Copies) {
			t.Fatalf("mark or copy changed: %+v, had %+v", st.Logs.Orgs, before.Logs.Orgs)
		}
		ok(t, a.e.AddMember(w.ctx, a.d, org, acct(b)))
		o, err := b.e.SyncOrg(w.ctx, org)
		ok(t, err)
		if o.Len() != 4 {
			t.Fatalf("org log %d after the admission", o.Len())
		}
	}
}

// TestInvitedClaim (OI-338, 03 FR-2): that the account is only invited is the server's word. It explains nothing but a
// log that ends with the genesis of the pin, and it never makes a shorter log valid.
func TestInvitedClaim(t *testing.T) {
	f := newFam(t)
	w, org := f.w, f.org.Org
	b := f.join(t, "bob")
	ok(t, f.a.e.SetGroup(w.ctx, f.a.d, org, logs.NewID(), []logs.ID{acct(b)}, nil))
	o, err := b.e.SyncOrg(w.ctx, org)
	ok(t, err)
	other := o.Entries()[1].Encode()
	invited := []sync.Membership{{ID: logs.NewID(), Role: "member"}, {ID: org, Role: sync.MirrorInvited}}
	before := b.e.State()
	calls := 0 // of GetLog for the org in one sync
	for _, tc := range []struct {
		name  string
		serve func(out [][]byte) [][]byte
		orgs  []sync.Membership
		want  error
	}{
		{"claimed for good", func(out [][]byte) [][]byte { return out[:1] }, invited, sync.ErrInvited},
		{"no log at all", func([][]byte) [][]byte { return nil }, invited, sync.ErrRollback},
		{"more than the genesis", func(out [][]byte) [][]byte { return out[:2] }, invited, sync.ErrRollback},
		{"one other entry", func([][]byte) [][]byte { return [][]byte{other} }, invited, logs.ErrChain},
		{"one other entry when asked again", func([][]byte) [][]byte {
			if calls == 1 {
				return nil
			}
			return [][]byte{other}
		}, invited, sync.ErrRollback},
		{"admitted", func(out [][]byte) [][]byte { return out[:1] }, []sync.Membership{{ID: org, Role: "member"}}, sync.ErrRollback},
		{"another org", func(out [][]byte) [][]byte { return out[:1] },
			[]sync.Membership{{ID: logs.NewID(), Role: sync.MirrorInvited}}, sync.ErrRollback},
	} {
		b.withRewriter(&rewriter{orgs: func() []sync.Membership { return tc.orgs },
			log: func(id logs.LogID, out [][]byte) [][]byte {
				if id.Kind == logs.KindOrg {
					calls++
					return tc.serve(out)
				}
				return out
			}})
		for range 2 { // a claim that stays changes nothing
			calls = 0
			o, err := b.e.SyncOrg(w.ctx, org)
			if o != nil || !errors.Is(err, tc.want) || errors.Is(err, sync.ErrRollback) != (tc.want == sync.ErrRollback) {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
		if st := b.e.State(); !slices.Equal(st.Logs.Orgs, before.Logs.Orgs) || !reflect.DeepEqual(st.Copies, before.Copies) {
			t.Fatalf("%s: mark or copy changed: %+v", tc.name, st.Logs.Orgs)
		}
	}
}

func TestShareVault(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	phone := a.pair("phone") // paired before the vault exists (a handover with the vault's head needs its keys)
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	b.writeIn(v, logs.NewID(), login("by bob"))
	a.mustRead(t, v, 2)
	if p, _ := a.e.Pin(acct(b)); p.State != sync.PinTOFU {
		t.Fatalf("grant pins the recipient: %+v", p)
	}

	// Revoke bob: rotation with an envelope for carol only after she was granted.
	a.grant(t, v, logs.RoleRead, c)
	c.mustRead(t, v, 2)
	changed, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	if len(changed) != 2 {
		t.Fatalf("items to change %v", changed)
	}
	vl := a.e.VaultLog(v)
	if vl.Epoch() != 1 || len(vl.Principals()) != 2 {
		t.Fatalf("after revoke: epoch %d, %d principals", vl.Epoch(), len(vl.Principals()))
	}
	a.writeIn(v, logs.NewID(), login("after"))
	c.mustRead(t, v, 3)
	want(t, func() error { _, err := b.read(v); return err }(), sync.ErrForbidden)
	w.srv.SetRole(v, acct(b), memserver.RoleRead) // a server that keeps serving bob
	want(t, func() error { _, err := b.read(v); return err }(), sync.ErrNoKey)
	_, err = a.e.Revoke(w.ctx, a.d, v, nil)
	want(t, err, sync.ErrInvalid)

	// A scheduled rotation, then a fresh device of alice (keyring only) and a restart of carol read every epoch.
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	a.writeIn(v, logs.NewID(), login("epoch 2"))
	c.reopen()
	c.mustRead(t, v, 4)
	if n, err := c.e.LoadVaultKeys(w.ctx, c.d, v); err != nil || n != 3 {
		t.Fatalf("carol's keys: %d %v", n, err)
	}
	phone.mustRead(t, v, 4)

	// Granting to an existing principal fails validation before anything is written.
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}}), logs.ErrMalformed)
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(a), Role: logs.RoleRead}}), sync.ErrInvalid)
	ok(t, a.e.Grant(w.ctx, a.d, v, nil))
	// A non-admin cannot rotate or revoke (validation before upload).
	want(t, c.e.RotateVault(w.ctx, c.d, v), logs.ErrUnauthorised)
	_, err = c.e.Revoke(w.ctx, c.d, v, []logs.ID{acct(a)})
	want(t, err, logs.ErrUnauthorised)
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{logs.NewID()})
	want(t, err, logs.ErrMalformed)
}

// TestShareWithKeyChange: a key change stops a grant (SH-5) and makes the vault unusable until resolved (SH-7).
func TestShareWithKeyChange(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	fake := fakeLog(t, acct(b))
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == acct(b) {
			return fake
		}
		return out
	}})
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}}), crypto.ErrKeyChanged)
	a.reopen()
	a.grant(t, v, logs.RoleRead, b)
	// A rotation needs the current identity of every remaining member: a key change blocks it until the member
	// is revoked in the same operation or re-verified.
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == acct(b) {
			return fake
		}
		return out
	}})
	want(t, a.e.RotateVault(w.ctx, a.d, v), crypto.ErrKeyChanged)
	// The vault log itself names bob's pinned genesis (VL-3): while the server serves another one, not even a
	// revoke of bob can be validated. The vault stays unusable until the key change is resolved.
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	want(t, err, crypto.ErrKeyChanged)
	a.reopen()
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
}

func TestGrantGroup(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	group := logs.NewID()
	ok(t, a.e.SetGroup(w.ctx, a.d, f.org.Org, group, []logs.ID{acct(a), acct(b), acct(c)}, nil))
	v := b.sharedVault(t)
	_, err := b.e.GrantGroup(w.ctx, b.d, v, f.org.Org, logs.NewID(), logs.RoleRead, nil)
	want(t, err, logs.ErrUnauthorised)
	// carol was added by alice, whom bob accepted when he joined; the group was set by alice as well.
	b.grant(t, v, logs.RoleRead, c) // carol already a principal: skipped by the expansion
	_, err = b.e.GrantGroup(w.ctx, b.d, v, f.org.Org, group, logs.RoleRead, []logs.ID{acct(b), acct(c)})
	want(t, err, sync.ErrStale) // the user did not see that alice is in the group
	granted, err := b.e.GrantGroup(w.ctx, b.d, v, f.org.Org, group, logs.RoleRead, []logs.ID{acct(a)})
	ok(t, err)
	if len(granted) != 1 || granted[0] != acct(a) {
		t.Fatalf("granted %v", granted)
	}
	a.mustRead(t, v, 1)
	granted, err = b.e.GrantGroup(w.ctx, b.d, v, f.org.Org, group, logs.RoleRead, nil) // nothing left to grant
	ok(t, err)
	if len(granted) != 0 {
		t.Fatalf("granted again %v", granted)
	}
	b.withFaults(failOn("GetLog", f.org.Org))
	_, err = b.e.GrantGroup(w.ctx, b.d, v, f.org.Org, group, logs.RoleRead, nil)
	want(t, err, errBoom)
	b.withFaults(failOn("GetLog", v))
	_, err = b.e.GrantGroup(w.ctx, b.d, v, f.org.Org, group, logs.RoleRead, nil)
	want(t, err, errBoom)
}

func TestOrgVault(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	org := f.org.Org
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	_, err = a.e.SyncVault(w.ctx, v)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("family"))
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	// A non-member of the org cannot be granted (OL-4: the membership is not established).
	stranger := w.create("stranger")
	ok(t, stranger.e.JoinOrg(w.ctx, func() sync.Invitation { i, _ := a.e.Invite(w.ctx, org); return i }()))
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(stranger), Role: logs.RoleRead}}), logs.ErrUnauthorised)
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	// An org-owned vault of an org that was never pinned, and a vault whose org reference names another genesis.
	other := newFam(t)
	_, err = other.a.e.CreateVault(other.w.ctx, other.a.d, logs.VaultShared, &org)
	want(t, err, logs.ErrUnauthorised)
	a.withFaults(failOn("GetLog", org))
	_, err = a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	want(t, err, errBoom)
	ok(t, a.e.Grant(w.ctx, a.d, v, nil))
	want(t, a.e.RotateVault(w.ctx, a.d, v), errBoom)
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}}), errBoom)
}

func TestShareFailures(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)

	// CreateVault.
	_, err = a.e.CreateVault(w.ctx, noID, logs.VaultShared, nil)
	want(t, err, sync.ErrNoKey)
	_, err = a.e.CreateVault(w.ctx, a.d, logs.VaultPersonal, nil)
	want(t, err, logs.ErrMalformed)
	u := unlock(t, a)
	ok(t, u.e.LoadIdentity(w.ctx, u.d))
	_, err = u.e.CreateVault(w.ctx, u.d, logs.VaultShared, nil)
	want(t, err, logs.ErrUnconfirmed)
	for _, op := range []string{"CreateVault", "AppendLog", "PutEnvelope", "GetLog"} {
		a.withFaults(failOn(op))
		_, err := a.e.CreateVault(w.ctx, a.d, logs.VaultSecrets, nil)
		want(t, err, errBoom)
	}

	// Grant.
	share := []sync.Share{{Account: acct(b), Role: logs.RoleRead}}
	a.reopen()
	want(t, a.e.Grant(w.ctx, noID, v, share), sync.ErrNoKey)
	for _, op := range []string{"SetVaultMember", "AppendLog", "PutVaultEnvelope"} {
		a.withFaults(failOn(op))
		want(t, a.e.Grant(w.ctx, a.d, v, share), errBoom)
		a.reopen()
		ok(t, func() error { _, err := a.e.SyncVault(w.ctx, v); return err }())
	}
	a.withFaults(failNth("GetLog", 3)) // own log? no: bob's log, the vault log, then the sync after the upload
	err = a.e.Grant(w.ctx, a.d, v, share)
	if err == nil {
		t.Fatal("grant with a failing sync accepted")
	}
	a.reopen()
	fresh := a.sharedVault(t)
	a.withRewriter(&rewriter{wraps: func([]sync.Envelope) []sync.Envelope { return nil }}) // keyring withheld
	want(t, a.e.Grant(w.ctx, a.d, fresh, share), sync.ErrNoKey)
	a.reopen()

	// Revoke and RotateVault.
	_, err = a.e.Revoke(w.ctx, noID, v, []logs.ID{acct(c)})
	want(t, err, sync.ErrNoKey)
	for _, op := range []string{"GetLog", "AppendLog", "PutVaultEnvelope", "PutEnvelope", "SetVaultMember", "GetHeads"} {
		a.reopen()
		a.grant(t, v, logs.RoleRead, c)
		a.withFaults(failOn(op))
		_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
		want(t, err, errBoom)
		a.reopen()
		ok(t, a.e.SyncVaultLog(w.ctx, v))
		if r, _ := a.e.VaultLog(v).RoleAt(acct(c), a.e.VaultLog(v).Head()); r == logs.RoleNone {
			continue // the revoke reached the server; revoke and rotate are in the log
		}
		_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
		ok(t, err)
	}
	a.reopen()
	want(t, u.e.RotateVault(w.ctx, u.d, v), logs.ErrUnconfirmed)
}

func TestVaultMachinePrincipal(t *testing.T) {
	w := newWorld(t)
	a := w.create("alice")
	v := a.sharedVault(t)
	mk := crypto.GenerateAuthorityKeys()
	m := logs.NewID()
	tk, err := a.e.Keys().TK(items.ID(v), 0)
	ok(t, err)
	vl := a.e.VaultLog(v)
	last, _ := vl.Entry(vl.Len() - 1)
	env, err := crypto.SCSeal(a.d.Identity(), mk.Bundle(), logs.TKContextBytes(v, 0, m), mustCBOR(t, logs.TKPayload{TKs: [][]byte{tk}}))
	ok(t, err)
	g := vaultEntry(t, v, last, a, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Machine: &m},
		Bundle: logs.KeyOf(mk.Bundle()), Role: logs.RoleRead, Envelope: logs.HashOf(env)})
	ok(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{g}))
	w.srv.SetRole(v, m, memserver.RoleRead)
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	envs := w.srv.MachineEnvelopes(v, m)
	if len(envs) != 1 {
		t.Fatalf("machine envelopes %d", len(envs))
	}
	rot, _ := a.e.VaultLog(v).Entry(a.e.VaultLog(v).Len() - 1)
	tks, err := a.e.VaultLog(v).OpenTK(mk, m, rot.Hash(), envs[0].Payload)
	ok(t, err)
	if len(tks) != 1 || tks[0].Epoch != 1 {
		t.Fatalf("machine TKs %+v", tks)
	}
	a.withFaults(failOn("PutMachineEnvelope"))
	want(t, a.e.RotateVault(w.ctx, a.d, v), errBoom)
	a.reopen()
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{m}) // the machine has no server-side membership to drop
	ok(t, err)
}

func mustCBOR(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	ok(t, err)
	return b
}

// TestLoadVaultKeysFailures (SH-6): unreferenced envelopes are ignored, an old envelope opens with the identity of
// its epoch (AK-4), and a referenced envelope that does not open stops the operation (logs.ErrEnvelope).
func TestLoadVaultKeysFailures(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b)
	for _, op := range []string{"GetLog", "GetEnvelopes", "GetVaultEnvelopes"} {
		b.withFaults(failOn(op))
		_, err := b.e.LoadVaultKeys(w.ctx, b.d, v)
		want(t, err, errBoom)
	}
	noID, err := account.Restore(b.d.Log(), b.d.Saved(), opts("bob"))
	ok(t, err)
	b.reopen()
	_, err = b.e.LoadVaultKeys(w.ctx, noID, v)
	want(t, err, sync.ErrNoKey)
	// Envelopes the log does not reference, and none at all: no key, no error.
	b.withRewriter(&rewriter{envs: func(out []sync.Envelope) []sync.Envelope {
		out[0].Payload = append(bytes.Clone(out[0].Payload), 0)
		return out
	}})
	if n, err := b.e.LoadVaultKeys(w.ctx, b.d, v); err != nil || n != 0 {
		t.Fatalf("unreferenced envelope: %d %v", n, err)
	}
	// After bob rotated his account, alice's old envelope opens with his superseded identity.
	b.reopen()
	rotate(t, b)
	if n, err := b.e.LoadVaultKeys(w.ctx, b.d, v); err != nil || n != 1 {
		t.Fatalf("old envelope after rotation: %d %v", n, err)
	}
	b.withRewriter(&rewriter{wraps: func(out []sync.Envelope) []sync.Envelope { // the newest wraps first
		r := make([]sync.Envelope, 0, len(out))
		for i := len(out) - 1; i >= 0; i-- {
			r = append(r, out[i])
		}
		return r
	}})
	if n, err := b.e.LoadVaultKeys(w.ctx, b.d, v); err != nil || n != 1 {
		t.Fatalf("old envelope, wraps in reverse order: %d %v", n, err)
	}
	b.withFaults(failOn("GetEnvelopes"))
	_, err = b.e.LoadVaultKeys(w.ctx, b.d, v)
	want(t, err, errBoom)
	b.withFaults(failNth("GetEnvelopes", 3)) // ak-prev, keyring, then the identity wraps
	_, err = b.e.LoadVaultKeys(w.ctx, b.d, v)
	want(t, err, errBoom)
	// An envelope that matches its reference but is not addressed to any identity of bob.
	b.reopen()
	other := w.create("other")
	tk, err := a.e.Keys().TK(items.ID(v), 0)
	ok(t, err)
	cn := f.join(t, "carol")
	vl := a.e.VaultLog(v)
	last, _ := vl.Entry(vl.Len() - 1)
	cref := cn.d.Log().Ref()
	bad, err := crypto.SCSeal(a.d.Identity(), other.d.Identity().Bundle(), logs.TKContextBytes(v, 0, acct(cn)),
		mustCBOR(t, logs.TKPayload{TKs: [][]byte{tk}}))
	ok(t, err)
	g := vaultEntry(t, v, last, a, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &cref},
		Bundle: logs.KeyOf(cn.d.Identity().Bundle()), Role: logs.RoleRead, Envelope: logs.HashOf(bad)})
	ok(t, a.tr.SetVaultMember(w.ctx, v, acct(cn), memserver.RoleRead, last.Seq))
	ok(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{g}))
	_, err = a.tr.PutVaultEnvelope(w.ctx, v, acct(cn), g.Seq, bad)
	ok(t, err)
	_, err = cn.e.LoadVaultKeys(w.ctx, cn.d, v)
	want(t, err, logs.ErrEnvelope)
}

func TestShareOrgRefs(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	org := f.org.Org
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)

	// The org is synced once per operation; a failure after the vault log was read is reported.
	fl := a.withFaults(nil)
	ok(t, a.e.SyncVaultLog(w.ctx, v))
	fl.hook = failOn("GetLog", org)
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}}), errBoom)

	// A group member whose account log the server refuses.
	a.reopen()
	group := logs.NewID()
	ok(t, a.e.SetGroup(w.ctx, a.d, org, group, []logs.ID{acct(b)}, nil))
	a.withFaults(failOn("GetLog", acct(b)))
	_, err = a.e.GrantGroup(w.ctx, a.d, v, org, group, logs.RoleRead, nil)
	want(t, err, errBoom)

	// A vault whose genesis names the org with another genesis hash.
	a.reopen()
	o, err := a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	wrong := logs.OrgRef{Org: org, Genesis: logs.Hash{1}}
	head := o.Head()
	fake := logs.NewID()
	ok(t, a.tr.CreateVault(w.ctx, fake))
	l := a.d.Log()
	gen, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: fake}, Type: logs.TypeGenesis,
		OrgRef: &head, Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}},
		Body: logs.VaultGenesisBody{Vault: fake, Owner: logs.Owner{Org: &wrong}, Kind: logs.VaultShared}})
	ok(t, err)
	gen = gen.Sign(a.d.Identity())
	ok(t, a.tr.AppendLog(w.ctx, gen.Log, sync.Append{Seq: 0, Hash: gen.Hash(), Bytes: gen.Encode()}))
	want(t, a.e.SyncVaultLog(w.ctx, fake), crypto.ErrKeyChanged)

	// A rotation sees the vault log served below the mark (rollback).
	a.grant(t, v, logs.RoleRead, c)
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == v {
			return out[:1]
		}
		return out
	}})
	want(t, a.e.RotateVault(w.ctx, a.d, v), sync.ErrRollback)
	a.reopen()
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
	ok(t, err)
}

// rotate rotates x's account (05 §6) and loads the new identity and keyring.
func rotate(t testing.TB, x *dev) {
	t.Helper()
	ok(t, x.e.SyncVaultLog(x.w.ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	ok(t, x.e.Publish(x.w.ctx, out))
	_, err = x.e.LoadKeyring(x.w.ctx, x.d)
	ok(t, err)
}

func TestReanchor(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	oldID, oldRef := a.d.Identity(), a.d.Log().Head()
	rotate(t, a)

	// The org: anchored by the new identity unless stale entries appeared after the mark.
	ok(t, a.e.AnchorOrg(w.ctx, a.d, f.org.Org))
	_, err := b.e.SyncOrg(w.ctx, f.org.Org)
	ok(t, err)

	// The vault: a stale entry by the old identity after the mark stops the re-anchoring.
	vl := a.e.VaultLog(v)
	last, _ := vl.Entry(vl.Len() - 1)
	h := last.Hash()
	stale, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: logs.TypeAnchor,
		Body: logs.AnchorBody{}, Signers: []logs.Signer{{Account: acct(a), Ref: oldRef}}})
	ok(t, err)
	stale = stale.Sign(oldID)
	ok(t, a.tr.AppendLog(w.ctx, stale.Log, sync.Append{Seq: stale.Seq, Prev: stale.Prev, Hash: stale.Hash(), Bytes: stale.Encode()}))
	want(t, a.e.RotateVault(w.ctx, a.d, v), logs.ErrStaleIdentity)
	want(t, func() error { _, err := b.read(v); return err }(), logs.ErrAnchorPending)

	// The same in an org log.
	o, _ := a.e.Org(f.org.Org)
	olast, _ := o.Entry(o.Len() - 1)
	oh := olast.Hash()
	ostale, err := logs.NewEntry(logs.Draft{Log: olast.Log, Seq: olast.Seq + 1, Prev: &oh, Type: logs.TypeAnchor,
		Body: logs.AnchorBody{}, Signers: []logs.Signer{{Account: acct(a), Ref: oldRef}}})
	ok(t, err)
	ostale = ostale.Sign(oldID)
	ok(t, a.tr.AppendLog(w.ctx, ostale.Log, sync.Append{Seq: ostale.Seq, Prev: ostale.Prev, Hash: ostale.Hash(), Bytes: ostale.Encode()}))
	want(t, a.e.AnchorOrg(w.ctx, a.d, f.org.Org), logs.ErrStaleIdentity)
}

func TestReanchorHeads(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	b.writeIn(v, logs.NewID(), login("by bob")) // another author's head after the mark is not stale
	oldID, oldRef := a.d.Identity(), a.d.Log().Head()
	rotate(t, a)
	_, err := a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	// Re-anchoring passes with a head by bob after alice's head mark.
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	_, err = a.e.SyncVault(w.ctx, v)
	ok(t, err)
	st, err := a.e.NextHead(v, a.d.Identity(), nil)
	ok(t, err)
	_, err = a.e.WriteHead(w.ctx, v, st, nil)
	ok(t, err)
	b.mustRead(t, v, 2)

	// A head by alice's current identity after her head mark (written by another of her clients) is no reason to
	// stop.
	raw, err := a.e.NextHead(v, a.d.Identity(), nil)
	ok(t, err)
	rd, err := items.DecodeSignedHead(raw.Head)
	ok(t, err)
	rrec := sync.HeadRecord{Head: raw.Head, Changes: []items.Triple{}}
	ok(t, a.tr.PutHead(w.ctx, v, sync.HeadAppend{Seq: rd.Head.Seq, LogSeq: rd.Head.VaultLog.Seq, Prev: (*logs.Hash)(rd.Head.Prev),
		Hash: logs.Hash(rd.HeadHash), Record: rrec.Encode()}))
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	_, err = a.e.SyncVault(w.ctx, v)
	ok(t, err)

	// A head by alice's old identity after her head mark stops the next re-anchoring.
	pos, _ := a.e.Position(v)
	author := a.e.Author()
	author.Ref = items.LogRef{Seq: oldRef.Seq, Hash: items.Hash(oldRef.Hash)}
	step, err := a.e.VaultState(v).NextHead(oldID, pos, author, nil)
	ok(t, err)
	dec, err := items.DecodeSignedHead(step.Head)
	ok(t, err)
	rec := sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}
	ok(t, a.tr.PutHead(w.ctx, v, sync.HeadAppend{Seq: dec.Head.Seq, LogSeq: pos.Seq, Prev: (*logs.Hash)(dec.Head.Prev),
		Hash: logs.Hash(dec.HeadHash), Record: rec.Encode()}))
	want(t, a.e.RotateVault(w.ctx, a.d, v), logs.ErrStaleIdentity)
	// A malformed head record, or a record whose head does not decode, stops it too.
	a.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte { return [][]byte{{0xff}} }})
	want(t, a.e.RotateVault(w.ctx, a.d, v), sync.ErrMalformed)
	bad := sync.HeadRecord{Head: []byte{1}, Changes: []items.Triple{}}
	a.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte { return [][]byte{bad.Encode()} }})
	want(t, a.e.RotateVault(w.ctx, a.d, v), items.ErrUnknownFormat)
}

func TestAnchorOrgFailures(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	org := f.org.Org
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)
	want(t, a.e.AnchorOrg(w.ctx, noID, org), sync.ErrNoKey)
	a.withFaults(failOn("GetLog", org))
	want(t, a.e.AnchorOrg(w.ctx, a.d, org), errBoom)
	a.reopen()
	want(t, b.e.AnchorOrg(w.ctx, b.d, org), logs.ErrUnauthorised) // a member is no admin
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return append(out, out[0])
		}
		return out
	}})
	want(t, a.e.AnchorOrg(w.ctx, a.d, org), logs.ErrChain)
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindOrg {
			return out[:1]
		}
		return out
	}})
	want(t, a.e.AnchorOrg(w.ctx, a.d, org), sync.ErrRollback)
	a.reopen()
	ok(t, a.e.AnchorOrg(w.ctx, a.d, org))
}
