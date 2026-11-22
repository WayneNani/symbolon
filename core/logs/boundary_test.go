package logs

import (
	"bytes"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Tests that pin exact boundaries and positions (mutation testing). Equivalent mutants are listed in
// docs/mutation-equivalents.md.

func TestChainBounds(t *testing.T) {
	l := newAcct(t, 700).replay()
	if _, ok := l.Entry(l.Len()); ok {
		t.Fatal("entry at Len")
	}
	if _, ok := l.Entry(l.Len() - 1); !ok {
		t.Fatal("last entry")
	}
	wantRule(t, l.Contains(LogRef{Seq: l.Len()}), ErrRollback, "FR-2")
	ok0(t, l.Contains(l.Head()))
}

// TestDecodeExactLimits: an entry of exactly MaxEntrySize bytes and exactly MaxSigs signatures and signers decodes.
func TestDecodeExactLimits(t *testing.T) {
	a := newAcct(t, 710)
	e := a.genesisEntry(a.deviceRecord("d0"))
	const filler = 200000
	sized := func(n int) []byte {
		x := *e
		x.Body = RawCBOR(mustMarshal(make([]byte, n)))
		return x.Encode()
	}
	n := filler + MaxEntrySize - len(sized(filler))
	if len(sized(n)) != MaxEntrySize {
		t.Fatal("size")
	}
	if _, err := Decode(sized(n)); err != nil {
		t.Fatal("entry of MaxEntrySize", err)
	}
	wantRule(t, decodeErr(sized(n+1)), ErrMalformed, "LV-1")
	sigs := slices.Repeat(e.Sigs[:1], MaxSigs)
	if _, err := Decode(e.WithSigs(sigs).Encode()); err != nil {
		t.Fatal("MaxSigs signatures", err)
	}
	wantRule(t, decodeErr(e.WithSigs(append(sigs, e.Sigs[0])).Encode()), ErrMalformed, "LV-1")
	x := *e
	x.Signers = slices.Repeat([]Signer{{}}, MaxSigs)
	if _, err := Decode(x.Encode()); err != nil {
		t.Fatal("MaxSigs signers", err)
	}
	x.Signers = append(x.Signers, Signer{})
	wantRule(t, decodeErr(x.Encode()), ErrMalformed, "LV-1")
}

func decodeErr(b []byte) error {
	_, err := Decode(b)
	return err
}

// TestRecordExactLimits: recovery index 7, a credential id of MaxCredentialID bytes and names of exactly Overhead
// and MaxNameCiphertext bytes are valid (AU-1, AL-2, AL-8).
func TestRecordExactLimits(t *testing.T) {
	a := newAcct(t, 720)
	rec := a.newAuthority("r7", AuthorityRecovery)
	idx := uint64(MaxRecoveryIndex)
	rec.Index = &idx
	a.add(TypeAddAuthority, AddAuthorityBody{Authority: rec}, "d0")
	pk := a.newAuthority("pk", AuthorityPasskey)
	pk.CredentialID = bytes.Repeat([]byte{1}, MaxCredentialID)
	pk.Name = make([]byte, crypto.Overhead)
	a.add(TypeAddAuthority, AddAuthorityBody{Authority: pk}, "d0")
	a.add(TypeAddCredential, AddCredentialBody{CredentialID: bytes.Repeat([]byte{2}, MaxCredentialID),
		Name: make([]byte, MaxNameCiphertext)}, "d0")
	a.replay()
	over := a.clone(0)
	over.push(over.next(TypeAddCredential, AddCredentialBody{CredentialID: []byte{3},
		Name: make([]byte, crypto.Overhead-1)}).Sign(over.keys["d0"]))
	_, err := ReplayAccount(over.id, over.entries)
	wantRule(t, err, ErrMalformed, "AL-8")
}

// TestResolveForkAtOwnSeq: resolve-fork cannot abandon its own position (AL-9: abandoned.seq < seq).
func TestResolveForkAtOwnSeq(t *testing.T) {
	a := newAcct(t, 730)
	a.addAuthority("r1", AuthorityRecovery, "d0")
	e := a.next(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: uint64(len(a.entries)), Hash: Hash{9}}}).
		Sign(a.keys["r1"])
	l := a.replay()
	wantRule(t, l.Append(e), ErrMalformed, "AL-9")
}

// TestActiveAtReaddedKid: a removed authority's bundle may be added again under a new id (AL-2 compares with active
// kids only); ActiveAt finds the active one after the removed one.
func TestActiveAtReaddedKid(t *testing.T) {
	a := newAcct(t, 740)
	a.addAuthority("x", AuthorityDevice, "d0")
	old := a.deviceRecord("x")
	a.remove("x", "d0")
	a.rotate("d0")
	again := old
	again.ID = idOf(9, 740)
	a.add(TypeAddAuthority, AddAuthorityBody{Authority: again}, "d0")
	l := a.replay()
	got, ok := l.ActiveAt(a.keys["x"].Kid(), AuthorityDevice, l.Head().Seq)
	if !ok || got.ID != again.ID {
		t.Fatal("re-added authority not found")
	}
}

// TestSwitchFromLaterStart: FR-5 with a served log that starts after genesis (clients fetch from their length).
func TestSwitchFromLaterStart(t *testing.T) {
	a, b := forkedAccount(t, 750)
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
	b.remove("d1", "d0")
	b.rotate("d0")
	la := a.replay()
	switched, err := la.Sync(b.entries[1:])
	ok0(t, err)
	if !switched || la.Head() != b.head() {
		t.Fatal("not switched")
	}
}

// TestSwitchSecondResolution: the log holds an earlier resolve-fork before the fork point and a later one that
// abandons the client's entry; the client switches (FR-5 checks every resolution).
func TestSwitchSecondResolution(t *testing.T) {
	a, b := forkedAccount(t, 760)
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: LogRef{Seq: 2, Hash: Hash{4}}}, "r1")
	b.rotate("d0")
	b.add(TypeResolveFork, ResolveForkBody{Abandoned: a.entries[3].Ref()}, "r1")
	b.rotate("d0")
	la := a.replay()
	switched, err := la.Sync(b.entries)
	ok0(t, err)
	if !switched {
		t.Fatal("not switched")
	}
}

// TestOpenTKRange: a grant after a rotation carries every epoch from 0 (TK-3); each TK is checked against its own
// epoch's tk_commit.
func TestOpenTKRange(t *testing.T) {
	w := newWorld(t, KindVault, "alice", "dave")
	alice, dave := w.accts["alice"], w.accts["dave"]
	w.vaultGenesis("alice", VaultShared)
	vid := w.log.ID
	w.add(TypeRotate, VaultRotateBody{Epoch: 1, TKCommit: TKCommit(vid, 1, ak(1)), Envelopes: []EnvelopeRef{}}, "alice")
	env := seal(t, alice.identity(), dave.identity().Bundle(), TKContextBytes(vid, 1, dave.id),
		TKPayload{First: 0, TKs: [][]byte{ak(0), ak(1)}})
	g := w.grantBody("dave", RoleRead, 1)
	g.Envelope = HashOf(env)
	grant := w.add(TypeGrant, g, "alice")
	tks, err := w.vault().OpenTK(dave.identity(), dave.id, grant.Hash(), env)
	ok0(t, err)
	if len(tks) != 2 || tks[0].Epoch != 0 || tks[1].Epoch != 1 || !bytes.Equal(tks[1].Key, ak(1)) {
		t.Fatal("epochs", tks)
	}
}

// TestQuorumMessageBase: the proposal base is the position before the entry (QU-1: base = {seq − 1, prev}).
func TestQuorumMessageBase(t *testing.T) {
	prev := Hash{7}
	e, err := NewEntry(Draft{Log: LogID{Kind: KindOrg, ID: ID{1}}, Seq: 5, Prev: &prev, Type: TypeSetRole,
		Body: OrgSetRoleBody{Member: ID{2}, Role: OrgAdmin}, Proposal: &ProposalRef{ID: ID{3}, Expiry: 9}})
	ok0(t, err)
	var q quorumSigned
	ok0(t, cbor.Unmarshal(QuorumMessage(e, Signer{Account: ID{4}}), &q))
	if q.Proposal.Base != (LogRef{Seq: 4, Hash: prev}) || q.Proposal.Proposal != (ID{3}) || q.Proposal.Expiry != 9 {
		t.Fatal("proposal", q.Proposal)
	}
}

// TestPruneGroups: removing a member removes exactly that member from every group (OL-3), also when deleted
// groups are iterated first.
func TestPruneGroups(t *testing.T) {
	w := sharedOrg(t)
	carol, dave := w.accts["carol"].id, w.accts["dave"].id
	for i := range 24 {
		g := ID{0x70, byte(i)}
		w.add(TypeSetGroup, SetGroupBody{Group: g, Members: []ID{carol}, Managers: []ID{}}, "alice")
		w.add(TypeDeleteGroup, DeleteGroupBody{Group: g}, "alice")
	}
	w.add(TypeRemoveMember, RemoveMemberBody{Member: dave}, "alice")
	g, ok := w.org().Group(ID{0x61})
	if !ok || !slices.Equal(g.Members, []ID{carol}) || !slices.Equal(g.Managers, []ID{carol}) {
		t.Fatal("pruned group", g)
	}
}

// TestGroupDuplicateMember: group lists are strictly ascending, so a duplicate is rejected (OL-3).
func TestGroupDuplicateMember(t *testing.T) {
	w := sharedOrg(t)
	carol := w.accts["carol"].id
	e := w.draft(TypeSetGroup, SetGroupBody{Group: ID{0x64}, Members: []ID{carol, carol}, Managers: []ID{}}, "alice")
	o := w.org()
	wantRule(t, o.Append(e), ErrMalformed, "OL-3")
}

// TestUsableBoundary: the first unanchored object is itself not usable (AN-1), the position before it is.
func TestUsableBoundary(t *testing.T) {
	w := sharedVault(t)
	bob := w.accts["bob"]
	w.add(TypeSetRole, VaultSetRoleBody{Principal: bob.id, Role: RoleAdmin}, "alice")
	pre := w.rotateAccount("bob")
	stale := w.draftAt(TypeAnchor, AnchorBody{}, "bob", 0, pre)
	w.entries = append(w.entries, stale)
	v, err := ReplayVault(w.log.ID, w.dir, w.entries)
	wantRule(t, err, ErrAnchorPending, "AN-1")
	_, err = v.RoleAt(bob.id, stale.Ref())
	wantRule(t, err, ErrAnchorPending, "AN-1")
	before := w.entries[len(w.entries)-2].Ref()
	if r, err := v.RoleAt(bob.id, before); err != nil || r != RoleAdmin {
		t.Fatal("position before the unanchored object", r, err)
	}
}
