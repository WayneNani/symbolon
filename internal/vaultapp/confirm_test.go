package vaultapp

import (
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// recovered returns a second desk of the world that joined with the phone's recovery code i (unconfirmed).
func recovered(t *testing.T, w *world, i int) *desk {
	t.Helper()
	y := w.desk()
	_, err := y.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	must(t, err)
	must(t, y.b.FinishRecovery(w.phone.codes[i], nil))
	return y
}

// TestHeadConfirmation (05 §3.1, §4 step 9; OI-75): a recovered app shows a code, a confirmed app of the account
// names the device that asks and confirms exactly it; the recovered app is confirmed and completes the recovery (the
// used code is removed and revoked, the account rotates) and can write.
func TestHeadConfirmation(t *testing.T) {
	w, x := paired(t)
	y := recovered(t, w, 1)
	used := *y.app.s.d.Saved().Recovery
	code, err := y.b.StartConfirmation()
	must(t, err)
	v, err := x.b.GetConfirmationRequest(code.Code)
	must(t, err)
	if v.DeviceName != "tablet" || v.AddedByKind != string(logs.AuthorityRecovery) || v.DeviceID != y.app.s.d.Authority().String() {
		t.Fatalf("request %+v", v)
	}
	wantCode(t, x.b.ApproveConfirmation(code.Code, logs.NewID().String()), CodeIntegrity)
	must(t, x.b.ApproveConfirmation(code.Code, v.DeviceID))
	must(t, y.b.AwaitConfirmation())
	st, err := y.b.GetSyncStatus()
	must(t, err)
	if st.Device != "confirmed" || st.Problem != nil {
		t.Fatalf("status %+v", st)
	}
	if y.app.s.d.Saved().Recovery != nil || y.app.s.d.AKEpoch() != 1 || len(w.net.revoked) != 1 || w.net.revoked[0] != used {
		t.Fatalf("recovery not completed: revoked %v", w.net.revoked)
	}
	if _, err := y.b.CreateItem(y.app.s.personal().String(), ItemDraft{Type: "note", Title: "wieder da"}); err != nil {
		t.Fatal(err)
	}
	if n := y.app.s.activeCodes(); n != account.RecoverySetSize-1 {
		t.Fatalf("%d codes", n)
	}
	// Confirmed devices start no confirmation; an unconfirmed one approves none.
	_, err = y.b.StartConfirmation()
	wantCode(t, err, CodeInvalid)
	z := recovered(t, w, 3)
	_, err = z.b.GetConfirmationRequest(code.Code)
	wantCode(t, err, CodeInvalid)
	wantCode(t, z.b.ApproveConfirmation(code.Code, v.DeviceID), CodeInvalid)
	_, err = x.b.GetConfirmationRequest("kein Code")
	wantCode(t, err, CodeInvalid)
}

// TestAwaitConfirmationEnds: the wait ends with "cancelled" on a cancel, a new start and the timeout, with "locked"
// when the app locks, and refuses a second wait and a wait without a start.
func TestAwaitConfirmationEnds(t *testing.T) {
	w := newWorld(t)
	y := recovered(t, w, 0)
	wantCode(t, y.b.AwaitConfirmation(), CodeNotFound)
	_, err := y.b.StartConfirmation()
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		wantCode(t, y.b.AwaitConfirmation(), CodeInvalid) // already waiting
		must(t, y.b.CancelConfirmation())
	}
	wantCode(t, y.b.AwaitConfirmation(), CodeCancelled)
	_, err = y.b.StartConfirmation()
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		_, err := y.b.StartConfirmation() // a new code replaces the waiting one
		must(t, err)
	}
	wantCode(t, y.b.AwaitConfirmation(), CodeCancelled)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		y.app.Lock()
	}
	wantCode(t, y.b.AwaitConfirmation(), CodeLocked)
	wantCode(t, y.b.CancelConfirmation(), CodeLocked)
	wantCode(t, y.b.AwaitConfirmation(), CodeLocked)
	must(t, y.b.Unlock())
	// The idle lock would end a long wait first; with a longer one nobody answers within the pairing timeout.
	must(t, y.b.SetSettings(Settings{IdleLockMinutes: 60, ClipboardSeconds: 30}))
	_, err = y.b.StartConfirmation()
	must(t, err)
	wantCode(t, y.b.AwaitConfirmation(), CodeNotFound) // the server discarded the code after 10 minutes
	_, err = y.b.StartConfirmation()
	must(t, err)
	w.net.notReady = true // a server that keeps it
	wantCode(t, y.b.AwaitConfirmation(), CodeCancelled)
	w.net.notReady = false
	if y.app.s.confirm != nil {
		t.Fatal("the timed-out confirmation is kept")
	}
	w.net.down = errInjected
	_, err = y.b.StartConfirmation()
	wantCode(t, err, CodeUnknown)
}

// TestConfirmationFails: a refused answer, a sync that fails after the confirmation and a recovery whose upload
// breaks off (RB-4: the app locks, the next unlock completes it).
func TestConfirmationFails(t *testing.T) {
	w, x := paired(t)
	y := recovered(t, w, 1)
	code, err := y.b.StartConfirmation()
	must(t, err)
	v, err := x.b.GetConfirmationRequest(code.Code)
	must(t, err)
	must(t, x.b.ApproveConfirmation(code.Code, v.DeviceID))
	w.net.appends, w.net.appendFailAt = 0, 3 // the removal and the rotate reach the server, the personal vault's not
	must(t, y.b.AwaitConfirmation())         // the device is confirmed all the same
	if y.app.LockState() != Locked || y.lockEvents()[len(y.lockEvents())-1] != Locked {
		t.Fatal("not locked after a broken upload")
	}
	w.net.appendFailAt = 0
	must(t, y.b.Unlock())
	if y.app.s.d.Saved().Recovery != nil || y.app.s.d.AKEpoch() != 1 {
		t.Fatal("recovery not completed after the unlock")
	}
	// The used code stays revoked; a sync completes nothing more.
	st, err := y.b.SyncNow()
	must(t, err)
	if st.Problem != nil {
		t.Fatalf("sync %+v", st)
	}
	// A confirmation whose answer does not verify (a lying server) is refused.
	z := recovered(t, w, 2)
	code, err = z.b.StartConfirmation()
	must(t, err)
	v, err = x.b.GetConfirmationRequest(code.Code)
	must(t, err)
	must(t, x.b.ApproveConfirmation(code.Code, v.DeviceID))
	w.net.logTamper = func(raw [][]byte) [][]byte { return raw[:1] }
	err = z.b.AwaitConfirmation()
	w.net.logTamper = nil
	if err == nil || z.app.s.d.Status() == account.StatusConfirmed {
		t.Fatalf("confirmed against a cut log: %v", err)
	}
}

// TestCompleteRecoveryOrgs: the org logs are synced before the recovery's rotation; an org the account no longer
// reads is skipped, a failing one stops the completion until the next sync.
func TestCompleteRecoveryOrgs(t *testing.T) {
	for err, skip := range map[error]bool{nil: true, logs.ErrAnchorPending: true, logs.ErrUnauthorised: false,
		sync.ErrForbidden: true, sync.ErrNotFound: true, errInjected: false} {
		if skippableOrg(err) != skip {
			t.Fatalf("%v: skip %v", err, !skip)
		}
	}
	w, x, _ := secretsWorld(t)
	y := recovered(t, w, 4)
	code, err := y.b.StartConfirmation()
	must(t, err)
	v, err := x.b.GetConfirmationRequest(code.Code)
	must(t, err)
	must(t, x.b.ApproveConfirmation(code.Code, v.DeviceID))
	w.net.hideLog = orgOf(t, y)
	w.net.logTamper = nil
	err = y.b.AwaitConfirmation()
	if err != nil {
		t.Fatal(err) // a refused org log is skipped
	}
	if y.app.s.d.Saved().Recovery != nil {
		t.Fatal("recovery not completed")
	}
}

// orgOf returns the org of the desk's directory.
func orgOf(t *testing.T, x *desk) logs.ID {
	t.Helper()
	orgs := x.app.s.anchorOrgs()
	if len(orgs) != 1 {
		t.Fatalf("orgs %v", orgs)
	}
	return orgs[0].ID
}
