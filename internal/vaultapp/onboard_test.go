package vaultapp

import (
	"os"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
)

// newAccount is the request for the account "carol" on a fresh desk.
func newAccount() AccountRequest {
	return AccountRequest{Server: origin, Handle: "carol", DeviceName: "laptop", Invite: "invite-1"}
}

// TestCreateAccount (05 §1, CD-1…CD-4; OI-75): the app shows the sheet of the new account once, creates nothing
// until a code is typed back, then creates the account at the server and opens it; a code of the sheet recovers it.
func TestCreateAccount(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	sheet, err := x.b.StartAccount(newAccount())
	must(t, err)
	if len(sheet.Codes) != account.RecoverySetSize || sheet.Server != origin || sheet.Handle != "carol" ||
		sheet.RPID != rpid.Default || sheet.Replaces != 0 {
		t.Fatalf("sheet %+v", sheet)
	}
	if st, _ := x.b.GetSetup(); st.Kind != "new" || len(x.store.secrets) != 1 {
		t.Fatalf("setup %+v", st)
	}
	r, err := x.b.ConfirmAccount("wrong")
	must(t, err)
	if r.Stored || r.AttemptsLeft != 2 || x.app.LockState() != Locked {
		t.Fatalf("wrong code %+v", r)
	}
	if _, ok := w.net.handles["carol"]; ok {
		t.Fatal("the account exists before the confirmation")
	}
	r, err = x.b.ConfirmAccount(sheet.Codes[6])
	must(t, err)
	if !r.Stored || x.app.LockState() != Unlocked || x.lockEvents()[len(x.lockEvents())-1] != Unlocked {
		t.Fatalf("created %+v", r)
	}
	st, err := x.b.GetSyncStatus()
	must(t, err)
	if st.Device != "confirmed" || st.Problem != nil {
		t.Fatalf("status %+v", st)
	}
	rep, err := x.b.GetSecurityReport()
	must(t, err)
	if rep.RecoveryCodes.Remaining != account.RecoverySetSize || len(rep.Devices) != 1 || rep.Devices[0].Name != "laptop" {
		t.Fatalf("report %+v", rep)
	}
	if x.app.s.eng.RPID() != rpid.Default || x.app.onboard != nil {
		t.Fatal("state after the creation")
	}
	id, err := x.b.CreateItem(x.app.s.personal().String(), ItemDraft{Type: "note", Title: "erste Notiz"})
	must(t, err)
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	if _, err := x.b.GetItem(id); err != nil {
		t.Fatal(err)
	}
	// A code of the sheet recovers the account on another installation (05 §4).
	y := w.desk()
	check, err := y.b.StartRecovery(RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"})
	must(t, err)
	if check.Fingerprint != sheet.Fingerprint {
		t.Fatalf("fingerprint %s, sheet %s", check.Fingerprint, sheet.Fingerprint)
	}
	must(t, y.b.FinishRecovery(sheet.Codes[0]))
	if _, err := y.b.GetItem(id); err != nil {
		t.Fatal(err)
	}
}

// TestCreateAccountRefused: inputs that cannot work are refused before anything exists; a server with another RP
// ID is named (RI-8), one too old to report it is not compared.
func TestCreateAccountRefused(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	for _, req := range []AccountRequest{
		{Server: "http://vault.example.org", Handle: "carol", DeviceName: "laptop", Invite: "i"},
		{Server: origin, Handle: " ", DeviceName: "laptop", Invite: "i"},
		{Server: origin, Handle: "carol", DeviceName: "", Invite: "i"},
		{Server: origin, Handle: "carol", DeviceName: "laptop", Invite: " "},
		{Server: origin, Handle: "carol", DeviceName: "laptop", Invite: "i", RPID: "Passkey.Example.org"},
	} {
		_, err := x.b.StartAccount(req)
		wantCode(t, err, CodeInvalid)
	}
	w.net.rpID = "passkey.example.org"
	_, err := x.b.StartAccount(newAccount())
	wantCode(t, err, CodeRPMismatch)
	req := newAccount()
	req.RPID = " passkey.example.org "
	sheet, err := x.b.StartAccount(req)
	must(t, err)
	if sheet.RPID != "passkey.example.org" {
		t.Fatalf("rp id %s", sheet.RPID)
	}
	w.net.rpID = "Kaputt"
	_, err = x.b.StartAccount(req)
	wantCode(t, err, CodeInvalid) // the server reports no valid RP ID
	w.net.rpErr = client.ErrUnimplemented
	_, err = x.b.StartAccount(newAccount())
	must(t, err)
	w.net.rpErr = client.ErrUnavailable
	_, err = x.b.StartAccount(newAccount())
	wantCode(t, err, CodeUnavailable)
	if x.app.onboard != nil || len(x.store.secrets) != 0 {
		t.Fatal("a refused start left a platform secret")
	}
	w.net.rpErr, w.net.rpID = nil, ""
	x.store.createErr = errInjected
	_, err = x.b.StartAccount(newAccount())
	wantCode(t, err, CodeUnknown)
	x.store.createErr = nil
	for x.app.allowSecret() == nil {
	}
	_, err = x.b.StartAccount(newAccount())
	wantCode(t, err, CodeQuota)
	noStore := New(Config{Dir: t.TempDir(), Net: w.net, Clock: w.clock})
	_, err = NewBindings(noStore).StartAccount(newAccount())
	wantCode(t, err, CodeUnavailable)
	// A paired installation and a running pairing get no account.
	_, p := paired(t)
	_, err = p.b.StartAccount(newAccount())
	wantCode(t, err, CodeInvalid)
	z := p.w.desk()
	_, err = z.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(t, err)
	_, err = z.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	wantCode(t, err, CodeInvalid)
}

// TestCreateAccountDropped: three wrong codes, a cancel, a pairing and a server that refuses drop the new account and
// its platform secret; nothing is stored.
func TestCreateAccountDropped(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	sheet, err := x.b.StartAccount(newAccount())
	must(t, err)
	for _, left := range []int{2, 1, 0} {
		r, err := x.b.ConfirmAccount("AAAA")
		must(t, err)
		if r.AttemptsLeft != left {
			t.Fatalf("attempts %+v", r)
		}
	}
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	wantCode(t, err, CodeNotFound)
	if len(x.store.secrets) != 0 {
		t.Fatal("platform secret left")
	}
	_, err = x.b.StartAccount(newAccount())
	must(t, err)
	must(t, x.b.CancelSetup())
	must(t, x.b.CancelSetup())
	if x.app.onboard != nil || len(x.store.secrets) != 0 {
		t.Fatal("cancel left the account")
	}
	_, err = x.b.StartAccount(newAccount())
	must(t, err)
	code, err := x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(t, err)
	if code.Code == "" || x.app.onboard != nil || len(x.store.secrets) != 1 {
		t.Fatal("the pairing kept the new account")
	}
	must(t, x.b.CancelPairing())
	sheet, err = x.b.StartAccount(newAccount())
	must(t, err)
	err = x.b.FinishRecovery(sheet.Codes[0])
	wantCode(t, err, CodeNotFound) // no recovery runs
	w.net.createErr = client.ErrUnauthenticated
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	wantCode(t, err, CodeUnlockFailed)
	if x.app.onboard != nil || len(x.store.secrets) != 0 || fileExists(x.dir+"/"+fileDevice) {
		t.Fatal("a refused account left state")
	}
	w.net.createErr = nil
	// A data directory that cannot be created.
	sheet, err = x.b.StartAccount(newAccount())
	must(t, err)
	must(t, os.WriteFile(x.dir, nil, 0o600))
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	wantCode(t, err, CodeUnknown)
	must(t, os.Remove(x.dir))
	// Failures after the account exists at the server, call by call (uploads, keyring), until it works.
	for at := 1; ; at++ {
		sheet, err = x.b.StartAccount(newAccount())
		must(t, err)
		w.net.calls, w.net.failAt = 0, at
		_, err = x.b.ConfirmAccount(sheet.Codes[0])
		w.net.failAt = 0
		if err == nil {
			break
		}
		wantCode(t, err, CodeUnknown)
		if x.app.LockState() != Locked || fileExists(x.dir+"/"+fileDevice) {
			t.Fatalf("failure at call %d left a device", at)
		}
	}
	if x.app.LockState() != Unlocked {
		t.Fatal("not created")
	}
}

// TestRecoverWithCode (05 §4; OI-75): the app shows the account fingerprint, joins with a recovery code as an
// unconfirmed device (read-only, UC-2) and keeps the recovery for another code when one does not fit.
func TestRecoverWithCode(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	check, err := x.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	must(t, err)
	if check.Fingerprint != crypto.Fingerprint(w.phone.d.Log().GenesisKid()) || len(x.store.secrets) != 0 {
		t.Fatalf("check %+v", check)
	}
	foreign, err := crypto.FormatCode(crypto.GenerateCode())
	must(t, err)
	wantCode(t, x.b.FinishRecovery(foreign), CodeInvalid)
	wantCode(t, x.b.FinishRecovery("kein Code"), CodeInvalid)
	if x.app.onboard == nil || len(x.store.secrets) != 0 {
		t.Fatal("a wrong code dropped the recovery or left a secret")
	}
	_, err = x.b.ConfirmAccount(w.phone.codes[0])
	wantCode(t, err, CodeNotFound) // no account is created
	must(t, x.b.FinishRecovery(w.phone.codes[2]))
	if x.app.LockState() != Unlocked || x.app.onboard != nil {
		t.Fatal("not unlocked after the recovery")
	}
	st, err := x.b.GetSyncStatus()
	must(t, err)
	if st.Device != "unconfirmed" || st.Problem != nil {
		t.Fatalf("status %+v", st)
	}
	_, err = x.b.CreateItem(x.app.s.personal().String(), ItemDraft{Type: "note", Title: "x"})
	wantCode(t, err, CodeInvalid)
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	if x.app.s.d.Status() != account.StatusUnconfirmed || x.app.s.d.Saved().Recovery == nil {
		t.Fatal("the recovery state did not survive the lock")
	}
}

// TestRecoverRefused: a handle the server does not know, recovery material that does not validate, a server that
// refuses the session and a key store that fails stop the recovery.
func TestRecoverRefused(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	req := RecoveryRequest{Server: origin, Handle: handle, DeviceName: "tablet"}
	bad := req
	bad.RPID = "x"
	_, err := x.b.StartRecovery(bad)
	wantCode(t, err, CodeInvalid)
	w.net.anonErr = errInjected
	_, err = x.b.StartRecovery(req)
	wantCode(t, err, CodeUnknown)
	w.net.anonErr = nil
	_, err = x.b.StartRecovery(RecoveryRequest{Server: origin, Handle: "niemand", DeviceName: "tablet"})
	wantCode(t, err, CodeNotFound)
	w.net.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Entries = append(m.Entries, []byte{0xff}) }
	_, err = x.b.StartRecovery(req)
	wantCode(t, err, CodeIntegrity)
	w.net.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Entries = m.Entries[1:] } // no genesis
	_, err = x.b.StartRecovery(req)
	wantCode(t, err, CodeIntegrity)
	w.net.recoveryTamper = nil
	_, err = x.b.StartRecovery(req)
	must(t, err)
	x.store.createErr = errInjected
	wantCode(t, x.b.FinishRecovery(w.phone.codes[0]), CodeUnknown)
	x.store.createErr = nil
	if x.app.onboard == nil {
		t.Fatal("a key store failure dropped the recovery")
	}
	w.net.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Envelopes = nil }
	_, err = x.b.StartRecovery(req)
	must(t, err)
	if err := x.b.FinishRecovery(w.phone.codes[0]); err == nil || x.app.onboard != nil {
		t.Fatalf("recovered without envelopes: %v", err)
	}
	w.net.recoveryTamper = nil
	_, err = x.b.StartRecovery(req)
	must(t, err)
	must(t, os.WriteFile(x.dir, nil, 0o600))
	wantCode(t, x.b.FinishRecovery(w.phone.codes[0]), CodeUnknown)
	must(t, os.Remove(x.dir))
	_, err = x.b.StartRecovery(req)
	must(t, err)
	w.net.signInErr = client.ErrUnauthenticated
	wantCode(t, x.b.FinishRecovery(w.phone.codes[0]), CodeUnlockFailed)
	w.net.signInErr = nil
	if x.app.onboard != nil || len(x.store.secrets) != 0 {
		t.Fatal("a refused session left the recovery")
	}
	_, err = x.b.StartRecovery(req)
	must(t, err)
	w.net.calls, w.net.failAt = 0, 1
	wantCode(t, x.b.FinishRecovery(w.phone.codes[0]), CodeUnknown)
	w.net.failAt = 0
	if fileExists(x.dir+"/"+fileDevice) || x.app.onboard != nil {
		t.Fatal("a failed upload left a device")
	}
	wantCode(t, x.b.FinishRecovery(w.phone.codes[0]), CodeNotFound)
}

// TestRecoverMaterial: entries that do not decode or do not validate are refused; envelopes without a position, with
// a recipient that is no kid or beyond the log are left out.
func TestRecoverMaterial(t *testing.T) {
	_, err := decodeEntries([][]byte{{0xff}})
	if err == nil {
		t.Fatal("garbage decoded")
	}
	w := newWorld(t)
	mat, err := w.srv.Session(logs.ID{}).FetchRecovery(w.ctx, handle)
	must(t, err)
	entries, err := decodeEntries(mat.Entries)
	must(t, err)
	l, err := logs.ReplayAccount(mat.Account, entries)
	must(t, err)
	n := len(recoveryEnvelopes(l, mat))
	far := uint64(1000)
	mat.Envelopes = append(mat.Envelopes, sync.Envelope{Recipient: []byte{1}, LogSeq: &far},
		sync.Envelope{Recipient: make([]byte, crypto.KidSize)},
		sync.Envelope{Recipient: make([]byte, crypto.KidSize), LogSeq: &far},
		sync.Envelope{Recipient: []byte{1}, LogSeq: new(uint64)})
	if got := len(recoveryEnvelopes(l, mat)); got != n || n == 0 {
		t.Fatalf("envelopes %d of %d", got, n)
	}
}
