package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// served is a transport whose GetLog answers with fixed bytes or an error.
type served struct {
	Conn
	raw [][]byte
	err error
}

func (s *served) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) { return s.raw, s.err }

// noted reports whether a notice containing part was given.
func (w *world) noted(part string) bool {
	return slices.ContainsFunc(w.notices, func(n string) bool { return strings.Contains(n, part) })
}

// TestResumeSharing (05 SH-9, OI-73): a grant whose envelope upload failed leaves a follow-up that the next sync of a
// writable device completes; one that fails again is kept and reported. A read-only device leaves it.
func TestResumeSharing(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	s.ResumeSharing(w.ctx) // nothing pending: no notice
	if len(w.notices) != 0 {
		t.Fatalf("notices %v", w.notices)
	}
	w.tr.fail["PutVaultEnvelope"] = errInjected
	_, err := w.eng.Contact(w.ctx, w.bob)
	must(t, err)
	if err := w.eng.Grant(w.ctx, w.d, w.secrets, []sync.Share{{Account: w.bob, Role: logs.RoleRead}}); err == nil {
		t.Fatal("the grant's envelope upload did not fail")
	}
	if len(w.eng.Outbox()) == 0 {
		t.Fatal("no follow-up")
	}
	s.Writable = func() error { return logs.ErrUnconfirmed }
	s.ResumeSharing(w.ctx)
	if len(w.notices) != 0 || len(w.eng.Outbox()) == 0 {
		t.Fatal("a read-only device resumed")
	}
	s = w.session()
	s.ResumeSharing(w.ctx)
	if !w.noted("pending sharing steps remain: described") || len(w.eng.Outbox()) == 0 {
		t.Fatalf("a failed follow-up: %v", w.notices)
	}
	delete(w.tr.fail, "PutVaultEnvelope")
	w.notices = nil
	s.ResumeSharing(w.ctx)
	if !w.noted("completed 1 pending sharing step(s)") || len(w.eng.Outbox()) != 0 {
		t.Fatalf("resume: %v %+v", w.notices, w.eng.Outbox())
	}
}

// TestPinOrgs (PN-4, OI-83): a device without org pins (a recovered device) pins the orgs of its records; a
// pinned org is left alone; a failed pin fails the sync.
func TestPinOrgs(t *testing.T) {
	w := newWorld(t)
	pin, ok := w.eng.OrgPin(w.org)
	if !ok {
		t.Fatal("no pin of the own org")
	}
	genesis := pin.Org.Genesis
	w.eng = w.open(w.d) // an empty client state: no pins
	_, err := w.eng.SyncAccount(w.ctx)
	must(t, err)
	s := w.session()
	s.Orgs = func() ([]Org, error) { return nil, errInjected }
	if err := s.PinOrgs(w.ctx); !errors.Is(err, errInjected) {
		t.Fatalf("records: %v", err)
	}
	s.Orgs = func() ([]Org, error) { return []Org{{ID: w.org, Name: "team", Genesis: genesis}}, nil }
	w.estore.failSave = errInjected
	if err := s.PinOrgs(w.ctx); !errors.Is(err, errInjected) {
		t.Fatalf("pin failure: %v", err)
	}
	w.estore.failSave = nil
	must(t, s.PinOrgs(w.ctx))
	if got, ok := w.eng.OrgPin(w.org); !ok || got.Org.Genesis != genesis {
		t.Fatalf("pin %+v", got)
	}
	w.estore.failSave = errInjected // pinned now: not pinned again
	must(t, s.PinOrgs(w.ctx))
	w.estore.failSave = nil
}

// TestResumePersonalAnchor (05 RV-2a, 03 AN-2): a rotation that broke off before the personal vault's empty head writes
// it on a later sync, so that a device that has not seen the last heads can sync the vault again.
func TestResumePersonalAnchor(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	heads := func() int { return len(w.srv.Heads(w.personal())) }
	other := func() error { // another device of the account that has not seen the heads yet
		e, err := sync.Open(sync.Config{Transport: w.srv.Session(w.d.Log().Account()), Store: sync.NewMemStore(),
			StateKey: bytes.Repeat([]byte{0x19}, 32), Account: w.d, Holder: logs.NewID(), Server: "https://vault.example.org",
			Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.clock})
		must(t, err)
		_, err = e.LoadKeyring(w.ctx, w.d)
		must(t, err)
		_, err = e.SyncVault(w.ctx, w.personal())
		return err
	}
	n := heads()
	s.ResumePersonalAnchor(w.ctx) // nothing owed
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id)) // the process ends before the re-anchoring
	if err := other(); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("another device before the anchor: %v", err)
	}
	s = w.session()
	s.Writable = func() error { return logs.ErrUnconfirmed }
	s.ResumePersonalAnchor(w.ctx)
	s = w.session()
	w.tr.fail["PutHead"] = errInjected
	s.ResumePersonalAnchor(w.ctx)
	if !w.noted("personal vault: re-anchoring failed: described") || heads() != n {
		t.Fatalf("notices %v, %d heads", w.notices, heads())
	}
	delete(w.tr.fail, "PutHead")
	s.ResumePersonalAnchor(w.ctx)
	s.ResumePersonalAnchor(w.ctx) // only once
	if heads() != n+1 {
		t.Fatalf("%d heads, want %d", heads(), n+1)
	}
	must(t, other())
}

// TestResumeOrgAnchors (03 AN-2, RV-2a): after a rotation whose re-anchoring broke off, the org log that waits for
// the own anchor gets it on the next sync; a read-only device, a log that does not wait and a log that waits for
// someone else's anchor are left alone; a failed anchor is reported.
func TestResumeOrgAnchors(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	w.reopen() // a new process replays the org log from genesis
	_, err := w.eng.SyncAccount(w.ctx)
	must(t, err)
	if _, err := w.eng.SyncOrg(w.ctx, w.org); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("the org log does not wait for the anchor: %v", err)
	}
	s = w.session()
	s.Writable = func() error { return logs.ErrUnconfirmed }
	s.ResumeOrgAnchors(w.ctx)
	s = w.session()
	s.Orgs = func() ([]Org, error) { return nil, errInjected }
	s.ResumeOrgAnchors(w.ctx)
	s = w.session()
	// The served log cannot be inspected: not anchored.
	s.Conn = &served{Conn: w.tr, err: errInjected}
	s.ResumeOrgAnchors(w.ctx)
	s.Conn = &served{Conn: w.tr, raw: [][]byte{{0xff}}}
	s.ResumeOrgAnchors(w.ctx)
	// Another account's anchor: the served log has no entry of a superseded own identity.
	s.Conn = &served{Conn: w.tr, raw: [][]byte{}}
	s.ResumeOrgAnchors(w.ctx)
	if _, err := w.eng.SyncOrg(w.ctx, w.org); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("anchored although it should not: %v", err)
	}
	s = w.session()
	w.tr.fail["AppendLog"] = errInjected
	s.ResumeOrgAnchors(w.ctx)
	if !w.noted("org team: re-anchoring failed: described") {
		t.Fatalf("notices %v", w.notices)
	}
	delete(w.tr.fail, "AppendLog")
	w.notices = nil
	s.ResumeOrgAnchors(w.ctx)
	if _, err := w.eng.SyncOrg(w.ctx, w.org); err != nil {
		t.Fatalf("org after the anchor: %v", err)
	}
	s.ResumeOrgAnchors(w.ctx) // nothing waits any more
	if s.ownAnchorPending(w.ctx, logs.LogID{Kind: logs.KindOrg, ID: w.org}) {
		t.Fatal("the anchored log still waits for the own anchor")
	}
	if len(w.notices) != 0 {
		t.Fatalf("notices %v", w.notices)
	}
}

// TestResumeOrgAnchorsMember: an owner that set its own role to member and then rotated leaves an object of its
// superseded identity in the org log (AN-1) that it may no longer anchor (SR-4); the refusal is no failure worth a
// notice, and the log keeps waiting.
func TestResumeOrgAnchorsMember(t *testing.T) {
	w := newWorld(t)
	inv, err := w.eng.Invite(w.ctx, w.org)
	must(t, err)
	must(t, w.bobEng.JoinOrg(w.ctx, inv))
	must(t, w.eng.AddMember(w.ctx, w.d, w.org, w.bob))
	_, err = w.eng.SetOrgRole(w.ctx, w.d, w.org, w.bob, logs.OrgOwner)
	must(t, err)
	_, err = w.eng.SetOrgRole(w.ctx, w.d, w.org, w.d.Log().Account(), logs.OrgMember)
	must(t, err)
	s := w.session()
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	w.reopen()
	_, err = w.eng.SyncAccount(w.ctx)
	must(t, err)
	s = w.session()
	s.ResumeOrgAnchors(w.ctx)
	if w.noted("re-anchoring failed") {
		t.Fatalf("a member's refused anchor is reported: %v", w.notices)
	}
	if _, err := w.eng.SyncOrg(w.ctx, w.org); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("the log no longer waits: %v", err)
	}
}

// TestResumeOrgAnchorsInvited (OI-338, 05 SH-3): an org that the account was removed from and is invited to again is
// returned until the account is admitted, and a rotation in between passes over it.
func TestResumeOrgAnchorsInvited(t *testing.T) {
	w := newWorld(t)
	_, err := w.eng.SyncOrg(w.ctx, w.bobOrg)
	must(t, err)
	me := w.d.Log().Account()
	_, err = w.bobEng.RemoveMember(w.ctx, w.bobD, w.bobOrg, me)
	must(t, err)
	inv, err := w.bobEng.Invite(w.ctx, w.bobOrg)
	must(t, err)
	must(t, w.eng.JoinOrg(w.ctx, inv))
	s := w.session()
	s.Orgs = func() ([]Org, error) { return []Org{{ID: w.org, Name: "own"}, {ID: w.bobOrg, Name: "bob's"}}, nil }
	s.Vaults = func() ([]Vault, error) { return []Vault{{ID: w.secrets, Name: "secrets"}}, nil }
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	must(t, s.Reanchor(w.ctx))
	if got := s.ResumeOrgAnchors(w.ctx); len(got) != 1 || got[0].ID != w.bobOrg || !errors.Is(got[0].Err, sync.ErrInvited) {
		t.Fatalf("invited: %v", got)
	}
	must(t, w.bobEng.AddMember(w.ctx, w.bobD, w.bobOrg, me))
	if got := s.ResumeOrgAnchors(w.ctx); len(got) != 0 {
		t.Fatalf("invited after the admission: %v", got)
	}
}

// TestAnchorVault (AN-1): a vault that waits for the own anchor is re-anchored by a writable device; a read-only
// device reports the pending anchor.
func TestAnchorVault(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	s.Writable = func() error { return logs.ErrUnconfirmed }
	if err := s.AnchorVault(w.ctx, w.personal()); !errors.Is(err, logs.ErrAnchorPending) ||
		!strings.Contains(err.Error(), "another device") {
		t.Fatalf("read-only: %v", err)
	}
	s = w.session()
	must(t, s.AnchorVault(w.ctx, w.personal()))
	if _, err := w.eng.SyncVault(w.ctx, w.personal()); err != nil {
		t.Fatalf("after the anchor: %v", err)
	}
}

// TestAnchorOwedEntry (03 AN-2, RV-2a): an account that signed only a log entry in a vault rotated without re-anchoring
// it, because the last sync of the vault had failed. Its own copy syncs, the owner waits; the next sync of the account
// repairs that, once. An account that signed nothing in the vault, or is no admin of it, writes nothing.
func TestAnchorOwedEntry(t *testing.T) {
	w := newWorld(t)
	v := w.ownVault(logs.RoleAdmin, 1)
	carol := w.memberID()
	bob := w.session()
	bob.D, bob.Eng = w.bobD, w.bobEng
	entries := func() uint64 { return w.eng.VaultLog(v).Len() }
	must(t, bob.AnchorOwed(w.ctx, v)) // no entry by bob
	must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: carol, Role: logs.RoleRead}}))
	must(t, bob.AnchorOwed(w.ctx, v)) // an entry by his current identity
	w.bobRotates()
	if _, err := w.eng.SyncVault(w.ctx, v); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("the owner before the anchor: %v", err)
	}
	must(t, bob.SyncVault(w.ctx, v))
	must(t, bob.AnchorOwed(w.ctx, v))
	must(t, w.session().SyncVault(w.ctx, v))
	n := entries()
	must(t, bob.SyncVault(w.ctx, v))
	must(t, bob.AnchorOwed(w.ctx, v)) // only once
	must(t, w.session().SyncVault(w.ctx, v))
	if entries() != n {
		t.Fatalf("%d entries, want %d", entries(), n)
	}
	r := w.ownVault(logs.RoleRead, 1)
	must(t, bob.AnchorOwed(w.ctx, r)) // a reader owes nothing
}

// TestAccountLog (FR-2, 07 CS-13): the served account log must hold the persisted mark (rollback, fork); with own,
// the state's copy of the own branch is used, and a state without a copy falls back to the served log.
func TestAccountLog(t *testing.T) {
	w := newWorld(t)
	acct := w.d.Log().Account()
	st := w.eng.State()
	if len(st.AccountLog) == 0 {
		t.Fatal("no copy of the own branch")
	}
	l, onCopy, err := AccountLog(w.ctx, w.tr, acct, st, true, nil)
	must(t, err)
	if !onCopy || l.Head() != w.d.Log().Head() {
		t.Fatal("not the copy")
	}
	bad := w.eng.State()
	bad.AccountLog = [][]byte{{0xff}}
	if _, _, err := AccountLog(w.ctx, w.tr, acct, bad, true, nil); !errors.Is(err, sync.ErrState) {
		t.Fatalf("a copy that does not replay: %v", err)
	}
	none := w.eng.State()
	none.AccountLog = nil
	l, onCopy, err = AccountLog(w.ctx, w.tr, acct, none, true, nil)
	must(t, err)
	if onCopy || l.Head() != w.d.Log().Head() {
		t.Fatal("not the served log")
	}
	if _, _, err := AccountLog(w.ctx, &served{err: errInjected}, acct, st, false, nil); !errors.Is(err, errInjected) {
		t.Fatalf("fetch: %v", err)
	}
	if _, err := FetchAccountLog(w.ctx, &served{raw: [][]byte{{0xff}}}, acct); err == nil {
		t.Fatal("entries that do not decode")
	}
	ahead := w.eng.State()
	ahead.Logs.Account.Seq += 5
	if _, _, err := AccountLog(w.ctx, w.tr, acct, ahead, false, nil); !errors.Is(err, sync.ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}
	other := w.eng.State()
	other.Logs.Account.Hash[0] ^= 1
	if _, _, err := AccountLog(w.ctx, w.tr, acct, other, false, nil); !errors.Is(err, sync.ErrFork) {
		t.Fatalf("fork: %v", err)
	}
	if err := CheckMark(&sync.ClientState{}, l); err != nil {
		t.Fatalf("a state without a mark: %v", err)
	}
	if Classify(errInjected) != errInjected || !errors.Is(Classify(logs.ErrRollback), sync.ErrRollback) {
		t.Fatal("Classify")
	}
}

// TestAnchorVaultWaitsForRelease (03 AN-4, OI-297): bob made the account admin of his vault, set his own role to read
// and rotated. The vault waits for bob's anchor, which he may not append: the account's client does not re-anchor
// it (that would add a vault rotation and change nothing) but reports ErrWaitsForRelease, and nothing is uploaded. A
// vault whose release cannot be judged (the log fails to load) goes the usual way and reports that failure.
func TestAnchorVaultWaitsForRelease(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.waitingVault()
	n := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}))
	if err := s.AnchorVault(w.ctx, v); !errors.Is(err, ErrWaitsForRelease) {
		t.Fatalf("anchor: %v", err)
	}
	if len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v})) != n {
		t.Fatal("re-anchored a vault that waits for a release")
	}
	w.tr.fail["GetLog:vault"] = errInjected
	if err := s.AnchorVault(w.ctx, v); !errors.Is(err, errInjected) || errors.Is(err, ErrWaitsForRelease) {
		t.Fatalf("failed load: %v", err)
	}
}

// waitingVault returns a vault of bob where the phone is admin and wrote an item, and that waits for bob: he set his
// own role to read and rotated, so he cannot anchor it (03 AN-4).
func (w *world) waitingVault() logs.ID {
	t := w.t
	t.Helper()
	me := w.d.Log().Account()
	v, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, nil)
	must(t, err)
	must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: me, Role: logs.RoleAdmin}}))
	_, err = w.eng.LoadVaultKeys(w.ctx, w.d, v)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, v)
	must(t, err)
	w.put(v, "eigen")
	w.bobSetsRole(v, w.bob, logs.RoleRead)
	bl := w.bobD.Log()
	pv, _ := bl.PersonalVault()
	must(t, w.bobEng.SyncVaultLog(w.ctx, pv))
	out, err := w.bobD.Rotate(logs.ReasonScheduled, w.bobEng.VaultLog(pv))
	must(t, err)
	must(t, w.bobEng.Publish(w.ctx, out))
	_, err = w.eng.SyncVault(w.ctx, v)
	if !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("setup: %v", err)
	}
	return v
}

// noLogs is a connection whose logs cannot be read; everything else passes to the transport.
type noLogs struct{ *faulty }

func (noLogs) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) { return nil, errInjected }

// TestReanchorWaitingForRelease (03 AN-2, AN-4, OI-297): a rotation while a vault waits for an account that cannot
// anchor it appends the own vault rotation once, reports the vault and completes; a repeated re-anchoring rotates it
// no more. The empty head follows after the release (AnchorOwed), once.
func TestReanchorWaitingForRelease(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.waitingVault()
	s.Vaults = func() ([]Vault, error) {
		return []Vault{{ID: v, Name: "waiting"}, {ID: w.secrets, Name: "secrets"}}, nil
	}
	vlog := logs.LogID{Kind: logs.KindVault, ID: v}
	n := len(w.srv.Log(vlog))
	out, id := w.removal()
	must(t, s.RotatePublish(w.ctx, out, id))
	if len(w.notices) != 1 || !strings.HasPrefix(w.notices[0], "vault waiting: described ") {
		t.Fatalf("notices %v", w.notices)
	}
	if err := w.eng.VaultLog(w.secrets).Pending(); err != nil {
		t.Fatalf("the rotation stopped at the waiting vault: %v", err)
	}
	if got := len(w.srv.Log(vlog)); got != n+1 {
		t.Fatalf("vault log %d entries, want %d (one rotate)", got, n+1)
	}
	must(t, s.Reanchor(w.ctx))
	if got := len(w.srv.Log(vlog)); got != n+1 {
		t.Fatalf("rotated again: %d entries", got)
	}
	if err := s.AnchorOwed(w.ctx, v); !errors.Is(err, ErrWaitsForRelease) {
		t.Fatalf("owed anchor before the release: %v", err)
	}

	r, err := w.eng.ReleasableVault(w.ctx, v)
	must(t, err)
	_, err = w.eng.ReleaseVault(w.ctx, w.d, v, r)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, v)
	must(t, err) // the own heads were accepted before the rotation
	if !s.owesHead(v) {
		t.Fatal("no empty head owed")
	}
	s.Writable = func() error { return errInjected }
	must(t, s.AnchorOwed(w.ctx, v)) // another device must write it
	s.Writable = func() error { return nil }
	must(t, s.AnchorOwed(w.ctx, v))
	if s.owesHead(v) {
		t.Fatal("the empty head is still owed")
	}
	h, _ := w.eng.VaultState(v).Head()
	must(t, s.AnchorOwed(w.ctx, v))
	if g, _ := w.eng.VaultState(v).Head(); g != h || len(w.srv.Log(vlog)) != n+2 {
		t.Fatalf("head %d → %d, %d entries", h.Seq, g.Seq, len(w.srv.Log(vlog)))
	}
	if w.bobEng.VaultLog(v).Len() == 0 {
		t.Fatal("setup")
	}
	if _, err := w.bobEng.SyncVault(w.ctx, v); err != nil {
		t.Fatalf("bob does not read the vault: %v", err)
	}
	// A head written after the account log grew past the rotate owes nothing either.
	add, err := w.d.AddCredential([]byte("cred"), "key")
	must(t, err)
	must(t, w.eng.Publish(w.ctx, add))
	w.put(v, "danach")
	if s.owesHead(v) {
		t.Fatal("empty head owed after a later head")
	}
}

// swappedLog serves the log of vault to when asked for vault from.
type swappedLog struct {
	*faulty
	from, to logs.ID
}

func (c swappedLog) GetLog(ctx context.Context, id logs.LogID, after uint64) ([][]byte, error) {
	if id.ID == c.from {
		id.ID = c.to
	}
	return c.faulty.GetLog(ctx, id, after)
}

// TestRotateOnce: a rotation whose upload left the log waiting is not taken for done when the served log cannot be
// read, and a vault without own heads owes no empty head.
func TestRotateOnce(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.waitingVault()
	demoted := w.bobVault(logs.RoleWrite) // the phone writes, then reads only: its heads wait for a release
	w.put(demoted, "vor dem Lesen")
	w.bobSetsRole(demoted, w.d.Log().Account(), logs.RoleRead)
	_, err := w.eng.SyncVault(w.ctx, demoted)
	must(t, err)
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	if s.owesHead(demoted) {
		t.Fatal("a reader owes an empty head")
	}
	s.Conn = noLogs{w.tr}
	if err := s.rotateOnce(w.ctx, v); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("rotate: %v", err)
	}
	if s.rotatedByIdentity(w.ctx, v) {
		t.Fatal("an unreadable log counts as rotated")
	}
	s.Conn = w.tr
	if !s.rotatedByIdentity(w.ctx, v) {
		t.Fatal("own rotate not found")
	}
	other := w.bobVault(logs.RoleRead)
	must(t, w.bobEng.RotateVault(w.ctx, w.bobD, other))
	if s.rotatedByIdentity(w.ctx, other) {
		t.Fatal("bob's rotate counts as own")
	}
	s.Conn = swappedLog{w.tr, other, v}
	if s.rotatedByIdentity(w.ctx, other) {
		t.Fatal("the own rotate of another vault counts")
	}
	s.Conn = w.tr
	for _, r := range []logs.Role{logs.RoleWrite, logs.RoleRead} {
		if s.owesHead(w.bobVault(r)) {
			t.Fatalf("%s: owed head without own heads", r)
		}
	}
	if s.owesHead(logs.NewID()) {
		t.Fatal("owed head in a vault without heads")
	}
	empty, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, nil)
	must(t, err)
	must(t, w.bobEng.Grant(w.ctx, w.bobD, empty, []sync.Share{{Account: w.d.Log().Account(), Role: logs.RoleWrite}}))
	_, err = w.eng.LoadVaultKeys(w.ctx, w.d, empty)
	must(t, err)
	if s.owesHead(empty) {
		t.Fatal("owed head in a vault without heads that the phone writes")
	}
	// An own entry of the current identity that is no rotate does not count as the vault rotation.
	released := w.waitingVault()
	r, err := w.eng.ReleasableVault(w.ctx, released)
	must(t, err)
	_, err = w.eng.ReleaseVault(w.ctx, w.d, released, r)
	must(t, err)
	if s.rotatedByIdentity(w.ctx, released) {
		t.Fatal("a release counts as the vault rotation")
	}
	s.Conn = swappedLog{w.tr, other, released}
	if s.rotatedByIdentity(w.ctx, other) {
		t.Fatal("an own entry of another vault counts")
	}
}

// entry returns the next entry of vault v by the account of e and d.
func (w *world) entry(e *sync.Engine, d *account.Device, v logs.ID, typ string, body any) *logs.Entry {
	w.t.Helper()
	l := e.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: l.Len(), Prev: &h, OrgRef: last.OrgRef, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: d.Log().Account(), Ref: d.Log().Head()}}})
	must(w.t, err)
	return en.Sign(d.Identity())
}

// bobSetsRole appends bob's set-role entry for principal to vault v.
func (w *world) bobSetsRole(v, principal logs.ID, r logs.Role) {
	w.t.Helper()
	_, err := w.bobEng.SyncVault(w.ctx, v)
	must(w.t, err)
	body := logs.VaultSetRoleBody{Principal: principal, Role: r}
	if r == logs.RoleRead {
		body.Head = harness.EndOf(w.srv.Heads(v), logs.NoHead())
	}
	must(w.t, w.bobEng.AppendVault(w.ctx, v, []*logs.Entry{w.entry(w.bobEng, w.bobD, v, logs.TypeSetRole, body)}))
}

// bobVault returns a vault of bob with an item of his that the phone reads with role r.
func (w *world) bobVault(r logs.Role) logs.ID {
	w.t.Helper()
	v, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, nil)
	must(w.t, err)
	_, err = w.bobEng.SyncVault(w.ctx, v)
	must(w.t, err)
	w.putWith(w.bobEng, w.bobD, v, "von bob")
	must(w.t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: w.d.Log().Account(), Role: r}}))
	_, err = w.eng.LoadVaultKeys(w.ctx, w.d, v)
	must(w.t, err)
	_, err = w.eng.SyncVault(w.ctx, v)
	must(w.t, err)
	return v
}

// TestReanchorWaitingForAdmin: a vault that waits for the anchor of another admin (it anchors on its next run) is no
// vault for a release: the re-anchoring reports the pending anchor, not ErrWaitsForRelease.
func TestReanchorWaitingForAdmin(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.bobVault(logs.RoleAdmin)
	w.putWith(w.bobEng, w.bobD, v, "vor der Rotation") // a head the phone sees after bob rotated
	bl := w.bobD.Log()
	pv, _ := bl.PersonalVault()
	must(t, w.bobEng.SyncVaultLog(w.ctx, pv))
	out, err := w.bobD.Rotate(logs.ReasonScheduled, w.bobEng.VaultLog(pv))
	must(t, err)
	must(t, w.bobEng.Publish(w.ctx, out))
	if _, err := w.eng.SyncVault(w.ctx, v); !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("setup: %v", err)
	}
	o, id := w.removal()
	must(t, s.RotateUpload(w.ctx, o, id))
	if err := s.ReanchorVault(w.ctx, v); errors.Is(err, ErrWaitsForRelease) {
		t.Fatalf("re-anchor: %v", err)
	}
}

// TestRotateOnceEnvelopes: a rotation whose envelopes fail after the rotate was appended reports the failure (the
// outbox completes them later); the next re-anchoring does not rotate again.
func TestRotateOnceEnvelopes(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	v := w.bobVault(logs.RoleAdmin)
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	vlog := logs.LogID{Kind: logs.KindVault, ID: v}
	n := len(w.srv.Log(vlog))
	w.tr.fail["PutVaultEnvelope"] = errInjected
	if err := s.rotateOnce(w.ctx, v); !errors.Is(err, errInjected) {
		t.Fatalf("rotate: %v", err)
	}
	delete(w.tr.fail, "PutVaultEnvelope")
	must(t, s.rotateOnce(w.ctx, v))
	if got := len(w.srv.Log(vlog)); got != n+1 {
		t.Fatalf("%d entries, want %d", got, n+1)
	}
}

// TestRefreshShared (03 AN-2, 05 RV-2a): a shared vault whose log waits for the own anchor is re-anchored and synced;
// without anchor, or when the anchor fails, the error stays and nothing is claimed as synced.
func TestRefreshShared(t *testing.T) {
	w := newWorld(t)
	v, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, &w.bobOrg)
	must(t, err)
	must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: w.d.Log().Account(), Role: logs.RoleAdmin}}))
	s := w.session()
	if ok, err := s.RefreshShared(w.ctx, v, true); !ok || err != nil {
		t.Fatalf("nothing waits: %v, %v", ok, err)
	}
	must(t, w.eng.RotateVault(w.ctx, w.d, v)) // an entry by the identity that the account replaces now
	out, id := w.removal()
	must(t, s.RotateUpload(w.ctx, out, id))
	w.reopen()
	s = w.session()
	must(t, s.LoadKeyring(w.ctx))
	if ok, err := s.RefreshShared(w.ctx, v, false); ok || !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("without the anchor: %v, %v", ok, err)
	}
	s.Writable = func() error { return errInjected }
	if ok, err := s.RefreshShared(w.ctx, v, true); ok || !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("on a device that may not write: %v, %v", ok, err)
	}
	s.Writable = func() error { return nil }
	for range 2 { // the second run finds nothing to do
		if ok, err := s.RefreshShared(w.ctx, v, true); !ok || err != nil {
			t.Fatalf("with the anchor: %v, %v", ok, err)
		}
	}
	if _, err := w.bobEng.SyncVault(w.ctx, v); err != nil {
		t.Fatalf("the owner still waits: %v", err)
	}
	if ok, err := s.RefreshShared(w.ctx, logs.NewID(), true); ok || err == nil {
		t.Fatalf("another failure: %v, %v", ok, err)
	}
}

// TestReanchorUnsynced: a vault whose last sync failed is tried with the others, and its failure is only reported; the same
// failure of a synced vault is an error, so that the re-anchoring is repeated. Neither keeps the others from their anchors.
func TestReanchorUnsynced(t *testing.T) {
	for _, unsynced := range []bool{true, false} {
		w := newWorld(t)
		s := w.session()
		out, id := w.removal()
		must(t, s.RotateUpload(w.ctx, out, id))
		gone := logs.NewID()
		s.Vaults = func() ([]Vault, error) {
			return []Vault{{ID: gone, Name: "gone", Unsynced: unsynced}, {ID: w.secrets, Name: "secrets"}}, nil
		}
		w.notices = nil
		err := s.Reanchor(w.ctx)
		owed, key := s.OwesAnchor(w.secrets)
		if (err == nil) != unsynced || owed || key {
			t.Fatalf("unsynced %v: %v, the next vault owes %v %v", unsynced, err, owed, key)
		}
		if told := strings.Contains(strings.Join(w.notices, "\n"), "vault gone: not re-anchored yet"); told != unsynced {
			t.Fatalf("notices %q", w.notices)
		}
	}
}

// TestOwesAnchor: what a rotation of the account still owes a vault: an admin the new vault key, also one that only its
// grant names; a writer the head; a reader and a vault never synced nothing.
func TestOwesAnchor(t *testing.T) {
	w := newWorld(t)
	admin, write, read := w.ownVault(logs.RoleAdmin, 1), w.ownVault(logs.RoleWrite, 1), w.ownVault(logs.RoleRead, 1)
	w.putWith(w.bobEng, w.bobD, write, "von bob")
	bob := w.session()
	bob.D, bob.Eng = w.bobD, w.bobEng
	check := func(when string, v logs.ID, owed, key bool) {
		t.Helper()
		if o, k := bob.OwesAnchor(v); o != owed || k != key {
			t.Errorf("%s: owes %v, key %v", when, o, k)
		}
	}
	check("admin before", admin, false, false)
	check("writer before", write, false, false)
	w.bobRotates()
	check("admin", admin, true, true)
	check("writer", write, true, false)
	check("reader", read, false, false)
	check("never synced", logs.NewID(), false, false)
	must(t, bob.AnchorOwed(w.ctx, admin))
	must(t, bob.AnchorOwed(w.ctx, write))
	check("admin after", admin, false, false)
	check("writer after", write, false, false)
}
