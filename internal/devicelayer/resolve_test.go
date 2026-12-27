package devicelayer

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// resolution prepares a fork resolution on the world's device (05 §5, OI-66): a copy of the device appended an
// entry that the server never got (the abandoned branch another device reports); the device keeps the served
// branch with the first code and removes the recovery authority of the second.
func (w *world) resolution() (sync.Resolution, *account.Output, logs.ID) {
	w.t.Helper()
	ghost, err := account.Restore(w.d.Log(), w.d.Saved(), w.opts())
	must(w.t, err)
	_, err = ghost.AddCredential([]byte("ghost"), "ghost")
	must(w.t, err)
	out, err := w.d.AddCredential([]byte("served"), "served")
	must(w.t, err)
	must(w.t, w.eng.Publish(w.ctx, out))
	r, err := w.eng.PrepareResolution(w.ctx, w.d, ghost.Log().Entries())
	must(w.t, err)
	gone := codeOf(w.t, w.d.Log(), w.codes[1])
	out, err = w.d.ResolveFork(r.Params(w.codes[0], []logs.ID{gone}))
	must(w.t, err)
	return r, out, gone
}

// codeOf returns the recovery authority of l that a code derives.
func codeOf(t *testing.T, l *logs.AccountLog, code string) logs.ID {
	t.Helper()
	secret, err := crypto.ParseCode(code)
	must(t, err)
	for _, a := range l.Authorities() {
		k, err := crypto.DeriveAuthorityKeys(secret, a.ID[:])
		must(t, err)
		if a.Kind == logs.AuthorityRecovery && k.Kid() == a.Kid() {
			return a.ID
		}
	}
	t.Fatal("no authority for the code")
	return logs.ID{}
}

// TestResolveUpload (05 §5 step 4, RV-5): the resolution is uploaded with a journal that is cleared afterwards, the
// device record is saved and the removed authority is revoked at the server.
func TestResolveUpload(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	r, out, gone := w.resolution()
	must(t, s.ResolveUpload(w.ctx, r, out, gone))
	if len(w.tr.revoked) != 1 || w.tr.revoked[0] != gone || w.saves != 1 {
		t.Fatalf("revoked %v, saves %d", w.tr.revoked, w.saves)
	}
	if j, err := LoadJournal(w.files); err != nil || j != nil {
		t.Fatalf("journal %v %v", j, err)
	}
	if len(w.d.Pending()) != 0 || w.eng.State().Logs.Account != w.d.Log().Head() {
		t.Fatal("resolution not acknowledged")
	}
}

// TestResolveUploadFailures: each step reports its failure.
func TestResolveUploadFailures(t *testing.T) {
	cases := []struct {
		name string
		prep func(w *world, s *Session)
	}{
		{"stage", func(w *world, _ *Session) { w.estore.failSave = errInjected }},
		{"journal", func(w *world, _ *Session) { w.files.failSave = errInjected }},
		{"upload", func(w *world, _ *Session) { w.tr.fail["AppendLog"] = errInjected }},
		{"save", func(_ *world, s *Session) { s.SaveAs = func(*account.Saved) error { return errInjected } }},
		{"clear", func(w *world, s *Session) {
			s.SaveAs = func(*account.Saved) error { w.files.failSave = errInjected; return nil }
		}},
		{"revoke", func(w *world, _ *Session) { w.tr.fail["RevokeAuthority"] = errInjected }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			s := w.session()
			r, out, gone := w.resolution()
			c.prep(w, s)
			if err := s.ResolveUpload(w.ctx, r, out, gone); err == nil {
				t.Fatal("no error")
			}
		})
	}
}

// forkWorld: the device synced own on a branch the server acknowledged and then lost (the server is replaced by its snapshot
// from before), and another device of the account, which it returns, appended an entry there: the device stands on the abandoned
// branch.
func (w *world) forkWorld(own func() (*account.Output, error)) (*account.Device, *sync.Engine) {
	w.t.Helper()
	acct := w.d.Log().Account()
	n, err := account.StartPairing(acct, w.opts())
	must(w.t, err)
	must(w.t, w.eng.OpenPairingWindow(w.ctx))
	poll, err := sync.StartPairing(w.ctx, w.srv.Session(acct), n, acct)
	must(w.t, err)
	must(w.t, w.eng.ApprovePairing(w.ctx, w.d, n.Code(), func(*account.PairingRequest) bool { return true }))
	ghost, _, err := sync.FinishPairing(w.ctx, w.srv.Session(acct), n, acct, poll)
	must(w.t, err)
	snap := w.srv.Clone()
	out, err := own()
	must(w.t, err)
	must(w.t, w.eng.Publish(w.ctx, out))
	w.srv = snap
	w.tr = &faulty{Transport: snap.Session(acct), fail: map[string]error{}}
	w.reopen()
	ge, err := sync.Open(sync.Config{Transport: snap.Session(acct), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x19}, 32), Account: ghost, Holder: ghost.Authority(),
		Server: "https://vault.example.org", Joined: sync.JoinedPairing, Status: sync.StatusConfirmed, Now: w.clock})
	must(w.t, err)
	out, err = ghost.AddCredential([]byte("served"), "served")
	must(w.t, err)
	must(w.t, ge.Publish(w.ctx, out))
	return ghost, ge
}

// switchWorld (05 §5, OI-271): forkWorld, and the device prepares and signs a resolution that keeps the served branch.
func (w *world) switchWorld() (sync.Resolution, *account.Output, *account.Saved) {
	w.t.Helper()
	w.forkWorld(func() (*account.Output, error) { return w.d.AddCredential([]byte("lost"), "lost") })
	r, err := w.eng.PrepareResolution(w.ctx, w.d, nil)
	must(w.t, err)
	if !r.Switch {
		w.t.Fatal("the device does not stand on the abandoned branch")
	}
	saved := w.d.Saved()
	out, err := w.d.ResolveFork(r.Params(w.codes[0], nil))
	must(w.t, err)
	return r, out, saved
}

// TestResolutionCrash (05 §5, RB-4, OI-271): the process stops after the resolution's account entries reached the
// server and before the state write that records the switch. The next run takes the served log (ResolutionLog),
// restores the journal's device state on it and settles the journal: the switch is recorded with the kept
// positions, the rest is uploaded and the journal cleared.
func TestResolutionCrash(t *testing.T) {
	w := newWorld(t)
	r, out, saved := w.switchWorld()
	s := w.session()
	must(t, s.WriteJournal(out))
	before := w.eng.State()
	// Before the upload the journalled resolution is not served: the device opens as before.
	j, err := LoadJournal(w.files)
	must(t, err)
	if _, ok, err := ResolutionLog(w.ctx, w.tr, w.d.Log().Account(), before, j); ok || err != nil {
		t.Fatalf("an unserved resolution: %v %v", ok, err)
	}
	w.estore.failSave = errInjected
	if err := w.eng.PublishResolution(w.ctx, r, out); err == nil {
		t.Fatal("the state write did not fail")
	}
	w.estore.failSave = nil
	w.reopen()
	st := w.eng.State()
	if len(st.Switches) != 0 || st.Kept == nil {
		t.Fatal("the switch was recorded")
	}
	acct := w.d.Log().Account()
	w.tr.fail["GetLog:account"] = errInjected
	if _, _, err := ResolutionLog(w.ctx, w.tr, acct, st, j); err != errInjected {
		t.Fatalf("fetch failure: %v", err)
	}
	delete(w.tr.fail, "GetLog:account")
	l, ok, err := ResolutionLog(w.ctx, w.tr, acct, st, j)
	if err != nil || !ok {
		t.Fatalf("resolution log: %v %v", ok, err)
	}
	if got, onCopy, err := AccountLog(w.ctx, w.tr, acct, st, true, j); err != nil || onCopy || got.Head() != l.Head() {
		t.Fatalf("not the served log: on the copy %v, %v", onCopy, err)
	}
	open := func(sealed []byte) (*account.Saved, error) {
		return account.DecodeSaved(bytes.TrimPrefix(sealed, []byte("sealed:")))
	}
	d, applied, err := RestoreWithJournal(l, saved, j, w.opts(), open)
	must(t, err)
	if !applied {
		t.Fatal("the journal did not apply on the served log")
	}
	w.d = d
	w.reopen()
	s = w.session()
	must(t, s.SettleJournal(w.ctx, j, true))
	if st := w.eng.State(); len(st.Switches) != 1 || st.Kept != nil || st.Logs.Account != w.d.Log().Head() {
		t.Fatalf("switches %+v", st.Switches)
	}
	if j, _ := LoadJournal(w.files); j != nil {
		t.Fatal("journal left")
	}
	// Once recorded, the state no longer names the resolution: the device opens as usual.
	if _, ok, err := ResolutionLog(w.ctx, w.tr, acct, w.eng.State(), j); ok || err != nil {
		t.Fatalf("after the switch: %v %v", ok, err)
	}
}

// TestResolutionLogNone: no journal, a journal without a resolution, or one whose entries do not decode.
func TestResolutionLogNone(t *testing.T) {
	w := newWorld(t)
	acct := w.d.Log().Account()
	st := w.eng.State()
	for name, j := range map[string]*Journal{"none": nil, "rotation": {Account: [][]byte{}}} {
		if _, ok, err := ResolutionLog(w.ctx, w.tr, acct, st, j); ok || err != nil {
			t.Fatalf("%s: %v %v", name, ok, err)
		}
	}
	if _, _, err := ResolutionLog(w.ctx, w.tr, acct, st, &Journal{Account: [][]byte{{0xff}}}); err == nil {
		t.Fatal("entries that do not decode")
	}
	if _, _, err := AccountLog(w.ctx, w.tr, acct, st, true, &Journal{Account: [][]byte{{0xff}}}); err == nil {
		t.Fatal("a journal that does not decode is ignored")
	}
	s := w.session()
	if err := s.recoverResolution(w.ctx, &Journal{Account: [][]byte{{0xff}}}); err == nil {
		t.Fatal("recovery with entries that do not decode")
	}
}
