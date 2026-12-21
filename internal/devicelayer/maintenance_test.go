package devicelayer

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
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
	s.ResumeSharing(w.ctx)
	if !w.noted("completed 1 pending sharing step(s)") || len(w.eng.Outbox()) != 0 {
		t.Fatalf("resume: %v %+v", w.notices, w.eng.Outbox())
	}
}

// TestPinOrgs (PN-4, OI-83): a device without org pins (a recovered device) pins the orgs of its records that keep
// the genesis; a pinned org and a record without the genesis are left alone; a failed pin fails the sync.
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
	s.Orgs = func() ([]Org, error) { return []Org{{ID: w.org, Name: "team"}}, nil }
	must(t, s.PinOrgs(w.ctx))
	if _, ok := w.eng.OrgPin(w.org); ok {
		t.Fatal("pinned without the genesis")
	}
	s.Orgs = func() ([]Org, error) { return []Org{{ID: w.org, Name: "team", Genesis: &genesis}}, nil }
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

// TestAccountLog (FR-2, 07 CS-13): the served account log must hold the persisted mark (rollback, fork); with own,
// the state's copy of the own branch is used, and a state without a copy falls back to the served log.
func TestAccountLog(t *testing.T) {
	w := newWorld(t)
	acct := w.d.Log().Account()
	st := w.eng.State()
	if len(st.AccountLog) == 0 {
		t.Fatal("no copy of the own branch")
	}
	l, onCopy, err := AccountLog(w.ctx, w.tr, acct, st, true)
	must(t, err)
	if !onCopy || l.Head() != w.d.Log().Head() {
		t.Fatal("not the copy")
	}
	bad := w.eng.State()
	bad.AccountLog = [][]byte{{0xff}}
	if _, _, err := AccountLog(w.ctx, w.tr, acct, bad, true); !errors.Is(err, sync.ErrState) {
		t.Fatalf("a copy that does not replay: %v", err)
	}
	none := w.eng.State()
	none.AccountLog = nil
	l, onCopy, err = AccountLog(w.ctx, w.tr, acct, none, true)
	must(t, err)
	if onCopy || l.Head() != w.d.Log().Head() {
		t.Fatal("not the served log")
	}
	if _, _, err := AccountLog(w.ctx, &served{err: errInjected}, acct, st, false); !errors.Is(err, errInjected) {
		t.Fatalf("fetch: %v", err)
	}
	if _, err := FetchAccountLog(w.ctx, &served{raw: [][]byte{{0xff}}}, acct); err == nil {
		t.Fatal("entries that do not decode")
	}
	ahead := w.eng.State()
	ahead.Logs.Account.Seq += 5
	if _, _, err := AccountLog(w.ctx, w.tr, acct, ahead, false); !errors.Is(err, sync.ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}
	other := w.eng.State()
	other.Logs.Account.Hash[0] ^= 1
	if _, _, err := AccountLog(w.ctx, w.tr, acct, other, false); !errors.Is(err, sync.ErrFork) {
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
	me := w.d.Log().Account()
	v, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, nil)
	must(t, err)
	must(t, w.bobEng.Grant(w.ctx, w.bobD, v, []sync.Share{{Account: me, Role: logs.RoleAdmin}}))
	_, err = w.eng.LoadVaultKeys(w.ctx, w.d, v)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, v)
	must(t, err)
	l := w.bobEng.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	bl := w.bobD.Log()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: l.Len(), Prev: &h, Type: logs.TypeSetRole,
		Body:    logs.VaultSetRoleBody{Principal: w.bob, Role: logs.RoleRead},
		Signers: []logs.Signer{{Account: w.bob, Ref: bl.Head()}}})
	must(t, err)
	must(t, w.bobEng.AppendVault(w.ctx, v, []*logs.Entry{en.Sign(w.bobD.Identity())}))
	pv, _ := bl.PersonalVault()
	must(t, w.bobEng.SyncVaultLog(w.ctx, pv))
	out, err := w.bobD.Rotate(logs.ReasonScheduled, w.bobEng.VaultLog(pv))
	must(t, err)
	must(t, w.bobEng.Publish(w.ctx, out))
	_, err = w.eng.SyncVault(w.ctx, v)
	if !errors.Is(err, logs.ErrAnchorPending) {
		t.Fatalf("setup: %v", err)
	}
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
