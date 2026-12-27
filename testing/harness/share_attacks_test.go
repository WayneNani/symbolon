package harness_test

// Sharing between accounts end to end (spec/05 §8, §9; attack matrix rows G7 and AN, and the engine-level parts of
// BW08, BW09, LP07/DL02, M2 and H4): devices with their own engines share vaults through one harness server.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

var bgCtx = context.Background()

// family is an org of alice with members admitted through invitations.
type family struct {
	n     *net
	alice *device
	org   logs.OrgRef
}

func newFamily(t *testing.T) *family {
	t.Helper()
	n := newNet(t)
	f := &family{n: n, alice: n.create("alice")}
	ref, err := f.alice.e.CreateOrg(n.ctx, f.alice.d)
	noErr(t, err)
	f.org = ref
	return f
}

// join creates an account that joins the org with an invitation of inviter and is admitted by admitter.
func (f *family) join(t *testing.T, name string, inviter, admitter *device) *device {
	t.Helper()
	x := f.n.create(name)
	inv, err := inviter.e.Invite(f.n.ctx, f.org.Org)
	noErr(t, err)
	parsed, err := sync.ParseInvitation(inv.String())
	noErr(t, err)
	noErr(t, x.e.JoinOrg(f.n.ctx, parsed))
	_, err = admitter.e.SyncOrg(f.n.ctx, f.org.Org)
	noErr(t, err)
	waiting, err := admitter.e.Waiting(f.n.ctx, f.org.Org)
	noErr(t, err)
	if len(waiting) != 1 || waiting[0] != x.d.Log().Account() {
		t.Fatalf("waiting %v", waiting)
	}
	noErr(t, admitter.e.AddMember(f.n.ctx, admitter.d, f.org.Org, waiting[0]))
	return x
}

func acctOf(x *device) logs.ID { return x.d.Log().Account() }

// shareWith creates a shared vault of owner with one secret and grants it to the members with role.
func shareWith(t *testing.T, owner *device, role logs.Role, members ...*device) logs.ID {
	t.Helper()
	vault, err := owner.e.CreateVault(owner.n.ctx, owner.d, logs.VaultShared, nil)
	noErr(t, err)
	writeSecret(t, owner, vault, logs.NewID(), "WIFI", "hunter2")
	var shares []sync.Share
	for _, m := range members {
		shares = append(shares, sync.Share{Account: acctOf(m), Role: role})
	}
	noErr(t, owner.e.Grant(owner.n.ctx, owner.d, vault, shares))
	return vault
}

// readVault loads the keys of a shared vault and syncs it; it returns the titles of the accepted items.
func readVault(x *device, vault logs.ID) ([]string, error) {
	if _, err := x.e.LoadVaultKeys(x.n.ctx, x.d, vault); err != nil {
		return nil, err
	}
	if _, err := x.e.SyncVault(x.n.ctx, vault); err != nil {
		return nil, err
	}
	var out []string
	for _, tr := range x.e.VaultState(vault).Triples() {
		rev, err := x.e.Open(vault, logs.ID(tr.Item))
		if err != nil {
			return nil, err
		}
		p, err := rev.Plain()
		if err != nil {
			return nil, err
		}
		out = append(out, p.Title)
	}
	return out, nil
}

func mustRead(t *testing.T, x *device, vault logs.ID, want int) []string {
	t.Helper()
	titles, err := readVault(x, vault)
	noErr(t, err)
	if len(titles) != want {
		t.Fatalf("%s reads %v, want %d items", x.name, titles, want)
	}
	return titles
}

// TestSync_Sharing: create an org, invite and admit a member, share a vault, read and write as the member, revoke
// the member (rotation) and keep working as the admin.
func TestSync_Sharing(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	vault := shareWith(t, alice, logs.RoleWrite, bob)
	if titles := mustRead(t, bob, vault, 1); titles[0] != "WIFI" {
		t.Fatalf("bob reads %v", titles)
	}
	writeSecret(t, bob, vault, logs.NewID(), "BOB", "x")
	mustRead(t, alice, vault, 2)

	changed, err := alice.e.Revoke(n.ctx, alice.d, vault, []logs.ID{acctOf(bob)})
	noErr(t, err)
	if len(changed) != 2 {
		t.Fatalf("items to change: %v", changed)
	}
	if err := bob.e.SyncVaultLog(n.ctx, vault); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("removed member still reads the vault: %v", err)
	}
	writeSecret(t, alice, vault, logs.NewID(), "NEW", "after rotation")
	mustRead(t, alice, vault, 3)
	if alice.e.VaultLog(vault).Epoch() != 1 {
		t.Fatal("no rotation")
	}
}

// TestRule_G7_RemovedMember (VL-5, IT-6, HD-4): after revoke and rotate, a removed member whose client the server
// keeps serving the vault has no key for revisions written after the rotation (ErrNoKey); a revision under the old
// epoch at the rotated position is rejected by the remaining members (items.ErrEpoch).
func TestRule_G7_RemovedMember(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob, carol := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)
	vault := shareWith(t, alice, logs.RoleWrite, bob, carol)
	mustRead(t, bob, vault, 1)
	mustRead(t, carol, vault, 1)

	_, err := alice.e.Revoke(n.ctx, alice.d, vault, []logs.ID{acctOf(bob)})
	noErr(t, err)
	n.back.SetRole(vault, acctOf(bob), memserver.RoleWrite) // the server keeps serving bob
	writeSecret(t, alice, vault, logs.NewID(), "AFTER", "secret after the rotation")
	mustRead(t, carol, vault, 2)
	if _, err := readVault(bob, vault); !errors.Is(err, sync.ErrNoKey) {
		t.Fatalf("removed member: %v", err)
	}
	if _, err := bob.e.Keys().TK(items.ID(vault), 1); !errors.Is(err, sync.ErrNoKey) {
		t.Fatal("removed member holds the new TK")
	}

	// A revision under the old epoch at the rotated position, signed by a remaining writer (a stale client, or a
	// server that rewrote it with a key the writer once held).
	tk0, err := carol.e.Keys().TK(items.ID(vault), 0)
	noErr(t, err)
	pos, _ := carol.e.Position(vault)
	s, err := items.Seal(items.NewRevisionKey(items.ID(vault), items.ID(logs.NewID()), 0, nil), tk0, carol.d.Identity(),
		items.SealParams{Epoch: 0, VaultLog: pos, Author: carol.e.Author()}, &items.Plain{Type: items.TypeNote, Title: "old"})
	noErr(t, err)
	step, err := carol.e.NextHead(vault, carol.d.Identity(), []*items.Sealed{s})
	noErr(t, err)
	if _, err := carol.e.WriteHead(n.ctx, vault, step, []*items.Sealed{s}); !errors.Is(err, items.ErrEpoch) {
		t.Fatalf("writer's own check: %v", err)
	}
	if _, err := readVault(alice, vault); !errors.Is(err, items.ErrEpoch) {
		t.Fatalf("remaining member: %v", err)
	}
}

// TestRule_AN_StaleIdentity (SR-2, SR-3, AN-1, AN-2): alice rotates her account; the removed authority (holding
// her old identity) and the server append a vault entry and write a head signed with the old identity at an old
// account-log position before alice re-anchors. Verifiers stop with logs.ErrAnchorPending; alice's re-anchoring
// sees them after her pre-rotation position and refuses with logs.ErrStaleIdentity, appending nothing. After an
// honest re-anchor, an object with the old identity and an old position is refused by SR-3.
func TestRule_AN_StaleIdentity(t *testing.T) {
	for _, kind := range []string{"entry", "head"} {
		t.Run(kind, func(t *testing.T) {
			f := newFamily(t)
			n, alice := f.n, f.alice
			bob := f.join(t, "bob", alice, alice)
			vault := shareWith(t, alice, logs.RoleWrite, bob)
			mustRead(t, bob, vault, 1)
			mustRead(t, alice, vault, 1)
			oldID, oldRef := alice.d.Identity(), alice.d.Log().Head()
			rotateAccount(t, alice)

			adversary := n.back.Session(acctOf(alice)) // the server accepts writes for alice
			if kind == "entry" {
				appendStale(t, adversary, vault, oldID, acctOf(alice), oldRef)
			} else {
				writeStaleHead(t, alice, vault, oldID, oldRef)
			}
			if _, err := readVault(bob, vault); !errors.Is(err, logs.ErrAnchorPending) {
				t.Fatalf("verifier: %v", err)
			}
			before := len(n.back.Log(logs.LogID{Kind: logs.KindVault, ID: vault}))
			if err := alice.e.RotateVault(n.ctx, alice.d, vault); !errors.Is(err, logs.ErrStaleIdentity) {
				t.Fatalf("rotating client: %v", err)
			}
			if got := len(n.back.Log(logs.LogID{Kind: logs.KindVault, ID: vault})); got != before {
				t.Fatal("re-anchored over a stale object")
			}
		})
	}
	t.Run("after re-anchor", func(t *testing.T) {
		f := newFamily(t)
		n, alice := f.n, f.alice
		bob := f.join(t, "bob", alice, alice)
		vault := shareWith(t, alice, logs.RoleWrite, bob)
		mustRead(t, alice, vault, 1)
		oldID, oldRef := alice.d.Identity(), alice.d.Log().Head()
		rotateAccount(t, alice)
		reanchor(t, alice, vault)
		mustRead(t, bob, vault, 1)
		appendStale(t, n.back.Session(acctOf(alice)), vault, oldID, acctOf(alice), oldRef)
		if _, err := readVault(bob, vault); !errors.Is(err, logs.ErrStaleIdentity) {
			t.Fatalf("verifier after the re-anchor: %v", err)
		}
	})
}

// reanchor re-anchors a vault x administers after x's account rotated (AN-2): a vault rotate and an empty head
// (HD-8) by the new identity.
func reanchor(t *testing.T, x *device, vault logs.ID) {
	t.Helper()
	noErr(t, x.e.RotateVault(x.n.ctx, x.d, vault))
	step, err := x.e.NextHead(vault, x.d.Identity(), nil)
	noErr(t, err)
	_, err = x.e.WriteHead(x.n.ctx, vault, step, nil)
	noErr(t, err)
}

// rotateAccount rotates x's account (05 §6) and loads the new identity and keyring.
func rotateAccount(t *testing.T, x *device) {
	t.Helper()
	noErr(t, x.e.SyncVaultLog(x.n.ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	noErr(t, err)
	noErr(t, x.e.Publish(x.n.ctx, out))
	_, err = x.e.LoadKeyring(x.n.ctx, x.d)
	noErr(t, err)
}

// appendStale appends an anchor to a vault log signed with an old identity at an old account-log position.
func appendStale(t *testing.T, tr sync.Transport, vault logs.ID, id *crypto.AuthorityKeys, account logs.ID, ref logs.LogRef) {
	t.Helper()
	raw, err := tr.GetLog(bgCtx, logs.LogID{Kind: logs.KindVault, ID: vault}, 0)
	noErr(t, err)
	last, err := logs.Decode(raw[len(raw)-1])
	noErr(t, err)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: logs.TypeAnchor,
		Body: logs.AnchorBody{}, Signers: []logs.Signer{{Account: account, Ref: ref}}})
	noErr(t, err)
	en = en.Sign(id)
	noErr(t, tr.AppendLog(bgCtx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()}))
}

// writeStaleHead writes an empty head of x's vault signed with an old identity at an old account-log position.
func writeStaleHead(t *testing.T, x *device, vault logs.ID, id *crypto.AuthorityKeys, ref logs.LogRef) {
	t.Helper()
	cur, _ := x.e.VaultState(vault).Head()
	pos, _ := x.e.Position(vault)
	author := x.e.Author()
	author.Ref = items.LogRef{Seq: ref.Seq, Hash: items.Hash(ref.Hash)}
	prev := cur.Hash
	h := items.Head{V: 1, Vault: items.ID(vault), Seq: cur.Seq + 1, Prev: &prev, VaultLog: pos, Author: author,
		Items: items.ItemsHash(x.e.VaultState(vault).Triples())}
	sh := itemsSignHead(t, id, h)
	dec, err := items.DecodeSignedHead(sh)
	noErr(t, err)
	rec := sync.HeadRecord{Head: sh, Changes: []items.Triple{}}
	noErr(t, x.n.back.Session(acctOf(x)).PutHead(bgCtx, vault, sync.HeadAppend{Seq: h.Seq, Prev: (*logs.Hash)(&prev),
		Hash: logs.Hash(dec.HeadHash), Record: rec.Encode()}))
}

// engineOrgInjection is the engine-level part of BW08: the server lists the user as a member of an org of its own
// making and shares a vault owned by it; the client never uses an org it did not pin (logs.ErrUnauthorised), nor a
// vault of it (sync.ErrNotAccepted, 05 SH-11).
func engineOrgInjection(t *testing.T) {
	n := newNet(t)
	user, mallory := n.create("user"), n.create("mallory")
	ref, err := mallory.e.CreateOrg(n.ctx, mallory.d)
	noErr(t, err)
	inv, err := mallory.e.Invite(n.ctx, ref.Org)
	noErr(t, err)
	noErr(t, n.back.Session(acctOf(user)).RedeemOrgInvite(bgCtx, ref.Org, inv.Secret[:])) // the server's doing
	orgs, err := user.transport().ListOrgs(bgCtx)
	noErr(t, err)
	if len(orgs) != 1 {
		t.Fatalf("server lists %v", orgs)
	}
	if _, err := user.e.SyncOrg(n.ctx, ref.Org); !errors.Is(err, logs.ErrUnauthorised) {
		t.Fatalf("unpinned org: %v", err)
	}
	vault, err := mallory.e.CreateVault(n.ctx, mallory.d, logs.VaultShared, &ref.Org)
	noErr(t, err)
	n.back.SetRole(vault, acctOf(user), memserver.RoleRead)
	if _, err := user.e.LoadVaultKeys(n.ctx, user.d, vault); !errors.Is(err, sync.ErrNotAccepted) {
		t.Fatalf("vault of an unpinned org: %v", err)
	}
}

// engineOrgOverwrite is the engine-level part of BW09: the server replaces the genesis of a pinned org, or the
// owner's account log, for a member (crypto.ErrKeyChanged; sharing stops).
func engineOrgOverwrite(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	forged := alice.e.Org // keep the genuine copy for comparison
	o, _ := forged(f.org.Org)
	g := o.Entries()[0]
	other, err := logs.NewEntry(logs.Draft{Log: g.Log, Time: g.Time + 1, Type: g.Type, Body: logs.OrgGenesisBody{
		Org: f.org.Org, Owner: alice.d.Log().Ref(), Threshold: 1}, Signers: g.Signers})
	noErr(t, err)
	other = other.Sign(alice.d.Identity())
	n.srv.Add(harness.Mutation{Name: "org-genesis", Sel: harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog,
		Kind: logs.KindOrg}, Edit: func(_ harness.Call, p *harness.Payload) { p.Bytes = [][]byte{other.Encode()} }})
	bob.reopen() // a fresh copy validates the served log against the persisted pin
	if _, err := bob.e.SyncOrg(n.ctx, f.org.Org); !errors.Is(err, crypto.ErrKeyChanged) {
		t.Fatalf("replaced org genesis: %v", err)
	}
	n.srv.Reset()
	fake := fakeAccountEntries(t, acctOf(alice))
	n.srv.Add(harness.Mutation{Name: "owner-genesis", Sel: harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog,
		Kind: logs.KindAccount, ID: acctOf(alice)}, Edit: func(_ harness.Call, p *harness.Payload) { p.Bytes = fake }})
	bob.reopen()
	if _, err := bob.e.Contact(n.ctx, acctOf(alice)); !errors.Is(err, crypto.ErrKeyChanged) {
		t.Fatalf("replaced owner genesis: %v", err)
	}
}

// TestRule_SH3_InvitedClaim (05 SH-3, 03 FR-2, OI-338): the server hides the removal of carol from bob. It turns bob into an
// invited account, for whom a log of the genesis alone is no rollback: sync.ErrInvited however often he asks, his mark
// stays and he cannot use a vault of the org. It then claims to have admitted him and serves the log without the removal:
// sync.ErrRollback.
func TestRule_SH3_InvitedClaim(t *testing.T) {
	f := newFamily(t)
	n, alice, org := f.n, f.alice, f.org.Org
	bob, carol := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)
	vault, err := alice.e.CreateVault(n.ctx, alice.d, logs.VaultShared, &org)
	noErr(t, err)
	noErr(t, alice.e.Grant(n.ctx, alice.d, vault, []sync.Share{{Account: acctOf(bob), Role: logs.RoleRead}}))
	noErr(t, qerr(alice.e.RemoveMember(n.ctx, alice.d, org, acctOf(carol))))
	_, err = bob.e.SyncOrg(n.ctx, org)
	noErr(t, err)
	marks := bob.e.State().Logs.Orgs

	setRole := func(role string) {
		noErr(t, n.back.Session(acctOf(alice)).SetOrgMember(bgCtx, org, acctOf(bob), role)) // the server's doing
	}
	setRole(sync.MirrorInvited)
	for range 2 {
		bob.reopen()
		if _, err := bob.e.SyncOrg(n.ctx, org); !errors.Is(err, sync.ErrInvited) || errors.Is(err, sync.ErrRollback) {
			t.Fatalf("claimed to be invited: %v", err)
		}
		if _, err := bob.e.LoadVaultKeys(n.ctx, bob.d, vault); !errors.Is(err, sync.ErrInvited) {
			t.Fatalf("vault of the org: %v", err)
		}
		if !slices.Equal(bob.e.State().Logs.Orgs, marks) {
			t.Fatalf("marks %+v, had %+v", bob.e.State().Logs.Orgs, marks)
		}
	}
	setRole("member")
	n.srv.Add(harness.Drop(harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog, Kind: logs.KindOrg, ID: org},
		func(i int, _ []byte) bool { return i == 3 }))
	if _, err := bob.e.SyncOrg(n.ctx, org); !errors.Is(err, sync.ErrRollback) || errors.Is(err, sync.ErrInvited) {
		t.Fatalf("admitted without the removal: %v", err)
	}
	n.srv.Reset()
	o, err := bob.e.SyncOrg(n.ctx, org)
	noErr(t, err)
	if o.Len() != 4 {
		t.Fatalf("org log %d", o.Len())
	}
}

// fakeAccountEntries returns the encoded entries of a valid account log with the given id and a fresh genesis.
func fakeAccountEntries(t *testing.T, id logs.ID) [][]byte {
	t.Helper()
	var out [][]byte
	for _, e := range fakeAccount(t, id).Entries() {
		out = append(out, e.Encode())
	}
	return out
}

// engineSharingKey is the engine-level part of LP07/DL02: the server substitutes the recipient's account log (and
// with it the identity bundle) when the sharer grants; the grant stops with crypto.ErrKeyChanged and nothing is
// written. Only after the user compared the safety number of the served genesis (AcceptKeyChange) does sharing
// continue, with the newly pinned key.
func engineSharingKey(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	vault, err := alice.e.CreateVault(n.ctx, alice.d, logs.VaultShared, nil)
	noErr(t, err)
	fake := fakeAccountEntries(t, acctOf(bob))
	n.srv.Add(harness.Mutation{Name: "recipient-genesis", Sel: harness.Sel{Clients: []string{"alice"}, Op: harness.OpGetLog,
		Kind: logs.KindAccount, ID: acctOf(bob)}, Edit: func(_ harness.Call, p *harness.Payload) { p.Bytes = fake }})
	alice.reopen()
	since := len(n.srv.Calls())
	err = alice.e.Grant(n.ctx, alice.d, vault, []sync.Share{{Account: acctOf(bob), Role: logs.RoleRead}})
	if !errors.Is(err, crypto.ErrKeyChanged) {
		t.Fatalf("substituted recipient: %v", err)
	}
	if w := n.writesBy("alice", since); len(w) != 0 {
		t.Fatalf("writes after a key change: %v", w)
	}
	noErr(t, alice.e.SyncVaultLog(n.ctx, vault))
	if len(alice.e.VaultLog(vault).Principals()) != 1 {
		t.Fatal("grant appended")
	}
	if err := alice.e.AcceptKeyChange(n.ctx, acctOf(bob), "00000"); !errors.Is(err, sync.ErrMismatch) {
		t.Fatalf("wrong safety number: %v", err)
	}
	sn, err := alice.e.ServedSafetyNumber(n.ctx, acctOf(bob))
	noErr(t, err)
	noErr(t, alice.e.AcceptKeyChange(n.ctx, acctOf(bob), sn))
	if p, _ := alice.e.Pin(acctOf(bob)); p.State != sync.PinVerified {
		t.Fatalf("pin after the comparison: %+v", p)
	}
}

// engineOrgAnchoring is the engine-level part of M2: a member added by an admin whom the sharer has not accepted
// (only seen while validating the org log) receives no key material through a group grant (logs.ErrUnauthorised);
// once the sharer accepted that admin as a contact, the grant goes through.
func engineOrgAnchoring(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob, dave := f.join(t, "bob", alice, alice), f.join(t, "dave", alice, alice)
	makeAdmin(t, f, dave)
	eve := f.join(t, "eve", dave, dave)
	group := logs.NewID()
	noErr(t, dave.e.SetGroup(n.ctx, dave.d, f.org.Org, group, []logs.ID{acctOf(eve)}, nil))

	vault, err := bob.e.CreateVault(n.ctx, bob.d, logs.VaultShared, nil)
	noErr(t, err)
	since := len(n.srv.Calls())
	_, err = bob.e.GrantGroup(n.ctx, bob.d, vault, f.org.Org, group, logs.RoleRead, nil)
	if !errors.Is(err, logs.ErrUnauthorised) {
		t.Fatalf("group set by an unaccepted admin: %v", err)
	}
	if w := n.writesBy("bob", since); len(w) != 0 {
		t.Fatalf("writes: %v", w)
	}
	_, err = bob.e.Contact(n.ctx, acctOf(dave))
	noErr(t, err)
	granted, err := bob.e.GrantGroup(n.ctx, bob.d, vault, f.org.Org, group, logs.RoleRead, nil)
	noErr(t, err)
	if len(granted) != 1 || granted[0] != acctOf(eve) {
		t.Fatalf("granted %v", granted)
	}
	eve.accepts(bob)
	if _, err := eve.e.LoadVaultKeys(n.ctx, eve.d, vault); err != nil {
		t.Fatal(err)
	}
	via := bob.e.VaultLog(vault).Entries()[1]
	var body logs.GrantBody
	noErr(t, cbor.Unmarshal(via.Body, &body))
	if len(body.Via) != 1 || body.Via[0] != group {
		t.Fatalf("via %v", body.Via)
	}
}

// makeAdmin makes x an admin of the family org: a quorum add-member is not possible for an existing member, so the
// owner appends set-role (quorum entry with threshold 1, OL-6) and mirrors the role at the server.
func makeAdmin(t *testing.T, f *family, x *device) {
	t.Helper()
	a := f.alice
	o, err := a.e.SyncOrg(f.n.ctx, f.org.Org)
	noErr(t, err)
	last, _ := o.Entry(o.Len() - 1)
	h := last.Hash()
	l := a.d.Log()
	s := logs.Signer{Account: l.Account(), Ref: l.Head()}
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: logs.TypeSetRole,
		Body: logs.OrgSetRoleBody{Member: acctOf(x), Role: logs.OrgAdmin}, Signers: []logs.Signer{s},
		Proposal: &logs.ProposalRef{ID: logs.NewID(), Expiry: f.n.clock + 3600}})
	noErr(t, err)
	en = logs.SignQuorum(en, a.d.Identity(), s)
	tr := a.transport()
	noErr(t, tr.AppendLog(bgCtx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()}))
	noErr(t, tr.SetOrgMember(bgCtx, f.org.Org, acctOf(x), memserver.OrgAdmin))
	_, err = x.e.SyncOrg(f.n.ctx, f.org.Org)
	noErr(t, err)
}

// engineTKCommit is the engine-level part of H4: a malicious admin hands a member a TK that does not match
// tk_commit (logs.ErrTKCommit when the member loads its keys); a server that swaps envelopes between members or
// epochs gets nothing accepted (the entries reference the envelope hashes: no key, ErrNoKey on read).
func engineTKCommit(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob, carol := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)
	vault := shareWith(t, alice, logs.RoleRead, carol)

	// The malicious admin grants bob with an envelope that carries another TK for epoch 0.
	noErr(t, alice.e.SyncVaultLog(n.ctx, vault))
	vl := alice.e.VaultLog(vault)
	_, err := bob.e.Contact(n.ctx, acctOf(alice))
	noErr(t, err)
	wrong := bytes.Repeat([]byte{0x66}, 32)
	env, err := crypto.SCSeal(alice.d.Identity(), bob.d.Identity().Bundle(), logs.TKContextBytes(vault, 0, acctOf(bob)),
		encode(t, logs.TKPayload{First: 0, TKs: [][]byte{wrong}}))
	noErr(t, err)
	last, _ := vl.Entry(vl.Len() - 1)
	bl := bob.d.Log()
	bref := bl.Ref()
	grant := vaultEntryBy(t, vault, last, alice, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &bref},
		Bundle: logs.KeyOf(bob.d.Identity().Bundle()), Role: logs.RoleRead, Envelope: logs.HashOf(env)})
	tr := alice.transport()
	noErr(t, tr.SetVaultMember(bgCtx, vault, acctOf(bob), memserver.RoleRead, last.Seq))
	noErr(t, alice.e.AppendVault(n.ctx, vault, []*logs.Entry{grant}))
	_, err = tr.PutVaultEnvelope(bgCtx, vault, acctOf(bob), grant.Seq, env)
	noErr(t, err)
	if _, err := bob.e.LoadVaultKeys(n.ctx, bob.d, vault); !errors.Is(err, logs.ErrTKCommit) {
		t.Fatalf("equivocated TK: %v", err)
	}

	// The server serves carol bob's envelope instead of her own.
	carolEnvs, err := n.back.Session(acctOf(bob)).GetVaultEnvelopes(bgCtx, vault, 0)
	noErr(t, err)
	n.srv.Add(harness.Mutation{Name: "swap", Sel: harness.Sel{Clients: []string{"carol"}, Op: harness.OpGetVaultEnvelopes},
		Edit: func(_ harness.Call, p *harness.Payload) { p.Envelopes = carolEnvs }})
	carol.reopen()
	if _, err := readVault(carol, vault); !errors.Is(err, sync.ErrNoKey) {
		t.Fatalf("swapped envelope: %v", err)
	}
}
