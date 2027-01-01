package vaultapp

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap"
)

// keyAccountSheet is keyAccount with the key registered as a passkey authority (05 §1.1 step 7) and the recovery
// sheet kept.
func keyAccountSheet(t *testing.T, w *world) (*keyDesk, RecoverySheet) {
	t.Helper()
	x := newKeyDesk(t, w)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	must(t, x.b.RegisterKeyAuthority("", "k"))
	if len(passkeys(x)) != 1 {
		t.Fatal("the key is no authority")
	}
	return x, sheet
}

// joiner is a fresh installation that uses x's confirmed key and its attestation list, without a key store when
// keysOnly is set.
func joiner(t *testing.T, w *world, x *keyDesk, keysOnly bool) *keyDesk {
	t.Helper()
	y := newKeyDesk(t, w)
	y.app.cfg.Attestation = x.app.cfg.Attestation
	y.plug(x.confirmed)
	if keysOnly {
		y.app.cfg.Store = nil
	}
	return y
}

func pairCarol(name string) PairingRequest {
	return PairingRequest{Server: origin, Handle: "carol", DeviceName: name}
}

// approveOnSleep lets x approve the pairing code on the first poll of the new device (05 §3 steps 3–4, PR-10).
func approveOnSleep(t *testing.T, w *world, x *keyDesk, code string) {
	t.Helper()
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		v, err := x.b.ReceivePairing(code)
		must(t, err)
		must(t, x.b.ApprovePairing(v.AuthorityID))
	}
}

// TestKeyPairing (05 §1.1, §3, 07 KS-14, KS-13b, OI-282): the keys are anchored before the device joins, U carries
// their storage, the record is one of the security-key store without a key store item; the key that already is a
// passkey authority of the account is taken as the device's authority entry without a second passkey, and the first
// unlock with it removes the anchor.
func TestKeyPairing(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	_, err := y.b.StartKeyPairing()
	wantCode(t, err, CodeNotFound) // nothing begun
	st, err := y.b.BeginKeyPairing(pairCarol("tablet"), false)
	must(t, err)
	if len(st.Keys) != 0 || st.Storage != logs.StorageSoftware {
		t.Fatalf("begin %+v", st)
	}
	_, err = y.b.StartKeyPairing()
	wantCode(t, err, CodeInvalid) // no key yet
	_, err = y.b.FinishKeySetup()
	wantCode(t, err, CodeNotFound) // a pairing, not a new account
	wantCode(t, y.b.FinishRecovery("code", nil), CodeNotFound)
	_, err = y.b.RecoverWithKeys(false)
	wantCode(t, err, CodeNotFound)
	st, err = y.b.EnrollSetupKey("")
	must(t, err)
	if len(st.Keys) != 1 || st.Storage != logs.StorageHardware {
		t.Fatalf("enrolled %+v", st)
	}
	code, err := y.b.StartKeyPairing()
	must(t, err)
	if y.app.onboard != nil || y.app.pairing == nil || y.app.pairing.keys == nil || y.app.pairing.stored.id != "" {
		t.Fatal("the pairing does not hold the keys")
	}
	_, err = y.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound) // the rendezvous runs: no more keys
	approveOnSleep(t, w, x, code.Code)
	must(t, y.b.AwaitPairing())
	rec, err := y.app.loadRecord()
	must(t, err)
	if rec.KeyStore != keyStoreKeys || rec.StoreID != "" || len(rec.SecurityKeys) != 1 ||
		rec.SecurityKeys[0].Authority != nil || !rec.SecurityKeys[0].Check.Passed {
		t.Fatalf("record %+v", rec)
	}
	if a, ok := y.app.s.d.Log().Authority(rec.Authority); !ok || a.Storage != logs.StorageHardware {
		t.Fatalf("authority %+v", a)
	}
	ks, err := y.b.GetSecurityKey()
	must(t, err)
	if !ks.AuthorityPending || len(ks.Keys) != 1 || !ks.Keys[0].CanRegister || ks.Keys[0].DeviceOnly {
		t.Fatalf("keys %+v", ks)
	}
	stored := len(w.net.wa.creds)
	must(t, y.b.RegisterKeyAuthority("", "ignored"))
	pk := passkeys(x)[0]
	if len(w.net.wa.creds) != stored || len(passkeys(y)) != 1 {
		t.Fatal("a second passkey for a key that is an authority")
	}
	entries := y.app.s.rec.SecurityKeys
	if len(entries) != 2 || entries[1].Authority == nil || *entries[1].Authority != pk.ID ||
		!bytes.Equal(entries[1].Credential, pk.CredentialID) || !y.app.s.paired(logs.HashOf(entries[0].Credential)) {
		t.Fatalf("entries %+v", entries)
	}
	wantCode(t, y.b.RegisterKeyAuthority("", "k"), CodeInvalid) // no anchor left to register
	must(t, y.b.Lock())
	must(t, y.b.UnlockWithSecurityKey(""))
	if entries = y.app.s.rec.SecurityKeys; len(entries) != 1 || entries[0].Authority == nil || len(y.app.s.anchors) != 0 {
		t.Fatalf("after the unlock %+v", entries)
	}
}

// TestKeyPairingDeviceOnly: "protect only this device" keeps the anchor the key's entry and offers no registration
// (05 §1.1 step 1); a key store is not needed and not touched.
func TestKeyPairingDeviceOnly(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := joiner(t, w, x, false)
	_, err := y.b.BeginKeyPairing(pairCarol("tablet"), true)
	must(t, err)
	_, err = y.b.EnrollSetupKey("")
	must(t, err)
	code, err := y.b.StartKeyPairing()
	must(t, err)
	approveOnSleep(t, w, x, code.Code)
	must(t, y.b.AwaitPairing())
	ks, err := y.b.GetSecurityKey()
	must(t, err)
	if ks.AuthorityPending || len(ks.Keys) != 1 || !ks.Keys[0].DeviceOnly || len(y.store.secrets) != 0 {
		t.Fatalf("keys %+v", ks)
	}
}

// TestKeyPairingRefusals: without keys, with bad inputs, an unknown handle or another RP ID nothing begins; a failed
// rendezvous keeps the anchored keys for another try; a cancelled or timed-out pairing drops everything.
func TestKeyPairingRefusals(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	keys := y.app.cfg.SecurityKeys
	y.app.cfg.SecurityKeys = nil
	_, err := y.b.BeginKeyPairing(pairCarol("tablet"), false)
	wantCode(t, err, CodeUnavailable)
	y.app.cfg.SecurityKeys = keys
	_, err = y.b.BeginKeyPairing(pairCarol(""), false)
	wantCode(t, err, CodeInvalid)
	req := pairCarol("tablet")
	req.Handle = "nobody"
	_, err = y.b.BeginKeyPairing(req, false)
	wantCode(t, err, CodeNotFound)
	req = pairCarol("tablet")
	req.RPID = "example.org"
	_, err = y.b.BeginKeyPairing(req, false)
	if err == nil {
		t.Fatal("an RP ID the server does not report")
	}
	_, err = y.b.BeginKeyPairing(pairCarol("tablet"), false)
	must(t, err)
	_, err = y.b.EnrollSetupKey("")
	must(t, err)
	w.net.anonErr = errInjected
	_, err = y.app.StartKeyPairing(t.Context())
	if !errors.Is(err, errInjected) || y.app.onboard == nil || len(y.app.onboard.keys) != 1 {
		t.Fatalf("a failed rendezvous: %v", err)
	}
	w.net.anonErr = nil
	_, err = y.b.StartKeyPairing()
	must(t, err)
	_, err = y.b.StartPairing(pairCarol("tablet"))
	wantCode(t, err, CodeInvalid) // one pairing at a time
	must(t, y.b.CancelPairing())
	if y.app.pairing != nil || y.app.onboard != nil {
		t.Fatal("the cancelled pairing is kept")
	}
	// The other device never answers: the pairing ends with the timeout and keeps nothing.
	_, err = y.b.BeginKeyPairing(pairCarol("tablet"), false)
	must(t, err)
	_, err = y.b.EnrollSetupKey("")
	must(t, err)
	_, err = y.b.StartKeyPairing()
	must(t, err)
	w.net.notReady = true
	wantCode(t, y.b.AwaitPairing(), CodeCancelled)
	w.net.notReady = false
	if y.app.pairing != nil || fileExists(y.dir+"/"+fileDevice) {
		t.Fatal("a timed-out pairing is kept")
	}
	// CancelSetup before the rendezvous drops the anchored keys.
	_, err = y.b.BeginKeyPairing(pairCarol("tablet"), false)
	must(t, err)
	must(t, y.b.CancelSetup())
	_, err = y.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound)
}

// TestKeyRecovery (05 §1.1, §4, OI-282): a recovery switched to keys anchors them before it joins with the code and
// the keys' authority id; a wrong code keeps the keys; the device is unconfirmed, opens with its key and registers
// nothing until the head confirmation.
func TestKeyRecovery(t *testing.T) {
	w := newWorld(t)
	x, sheet := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	_, err := y.b.RecoverWithKeys(false)
	wantCode(t, err, CodeNotFound) // no recovery begun
	rreq := RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"}
	_, err = y.b.StartRecovery(rreq)
	must(t, err)
	wantCode(t, y.b.FinishRecovery(sheet.Codes[1], nil), CodeUnavailable) // no key store and no keys
	st, err := y.b.RecoverWithKeys(false)
	must(t, err)
	if len(st.Keys) != 0 || y.app.onboard.authority == (logs.ID{}) || len(y.app.onboard.ps) == 0 {
		t.Fatalf("with keys %+v", st)
	}
	_, err = y.b.RecoverWithKeys(true)
	wantCode(t, err, CodeInvalid) // already with keys
	wantCode(t, y.b.FinishRecovery(sheet.Codes[1], nil), CodeInvalid)
	_, err = y.b.EnrollSetupKey("")
	must(t, err)
	_, err = y.b.StartKeyPairing()
	wantCode(t, err, CodeNotFound) // a recovery, not a pairing
	_, err = y.b.FinishKeySetup()
	wantCode(t, err, CodeNotFound)
	authority := y.app.onboard.authority
	if err := y.app.FinishRecovery(t.Context(), "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", nil); !errors.Is(err, account.ErrCode) {
		t.Fatalf("a wrong code: %v", err)
	}
	if y.app.onboard == nil || len(y.app.onboard.keys) != 1 || y.app.onboard.authority != authority {
		t.Fatal("a wrong code drops the keys")
	}
	must(t, y.b.FinishRecovery(sheet.Codes[1], nil))
	rec, err := y.app.loadRecord()
	must(t, err)
	if rec.Authority != authority || rec.KeyStore != keyStoreKeys || len(rec.SecurityKeys) != 1 {
		t.Fatalf("record %+v", rec)
	}
	if y.app.s.d.Status() != account.StatusUnconfirmed {
		t.Fatal("a recovered device is confirmed at once")
	}
	if a, ok := y.app.s.d.Log().Authority(authority); !ok || a.Storage != logs.StorageHardware {
		t.Fatalf("authority %+v", a)
	}
	wantCode(t, y.b.RegisterKeyAuthority("", "k"), CodeInvalid) // only a confirmed device (UC-2)
	must(t, y.b.Lock())
	must(t, y.b.UnlockWithSecurityKey(""))
}

// TestKeyRecoveryFailures: a recovery with keys that fails after the code fits drops everything; a recovery without
// security keys cannot switch to them.
func TestKeyRecoveryFailures(t *testing.T) {
	w := newWorld(t)
	x, sheet := keyAccountSheet(t, w)
	y := joiner(t, w, x, true)
	rreq := RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"}
	_, err := y.b.StartRecovery(rreq)
	must(t, err)
	_, err = y.b.RecoverWithKeys(false)
	must(t, err)
	_, err = y.b.EnrollSetupKey("")
	must(t, err)
	w.net.signInErr = errInjected
	if err := y.app.FinishRecovery(t.Context(), sheet.Codes[1], nil); !errors.Is(err, errInjected) {
		t.Fatalf("sign-in: %v", err)
	}
	w.net.signInErr = nil
	if y.app.onboard != nil || fileExists(y.dir+"/"+fileDevice) {
		t.Fatal("a failed recovery is kept")
	}
	// Material without the AK envelopes: the code fits, the join fails, nothing is kept.
	w.net.recoveryTamper = func(m *sync.RecoveryMaterial) { m.Envelopes = nil }
	_, err = y.b.StartRecovery(rreq)
	must(t, err)
	w.net.recoveryTamper = nil
	_, err = y.b.RecoverWithKeys(false)
	must(t, err)
	_, err = y.b.EnrollSetupKey("")
	must(t, err)
	if err := y.app.FinishRecovery(t.Context(), sheet.Codes[1], nil); err == nil || y.app.onboard != nil {
		t.Fatalf("without envelopes: %v", err)
	}
	_, err = y.b.StartRecovery(rreq)
	must(t, err)
	y.app.cfg.SecurityKeys = nil
	_, err = y.b.RecoverWithKeys(false)
	wantCode(t, err, CodeUnavailable)
}

// TestKnownPasskeys: only active passkey authorities with a credential that no entry of the device uses yet are
// candidates of KS-13b.
func TestKnownPasskeys(t *testing.T) {
	ids := []logs.ID{logs.NewID(), logs.NewID(), logs.NewID(), logs.NewID(), logs.NewID()}
	au := func(i int, kind logs.AuthorityKind, removed bool, cred string) *logs.Authority {
		return &logs.Authority{AuthorityRecord: logs.AuthorityRecord{ID: ids[i], Kind: kind, CredentialID: []byte(cred)},
			Removed: removed}
	}
	auths := []*logs.Authority{
		au(0, logs.AuthorityDevice, false, ""),
		au(1, logs.AuthorityPasskey, true, "removed"),
		au(2, logs.AuthorityPasskey, false, ""),
		au(3, logs.AuthorityPasskey, false, "used"),
		au(4, logs.AuthorityPasskey, false, "free"),
	}
	got := knownPasskeys(auths, []securityKeyRecord{{Credential: []byte("anchor")}, {Credential: []byte("used"),
		Authority: &ids[3]}})
	if len(got) != 1 || got["free"] != ids[4] {
		t.Fatalf("known %v", got)
	}
}

// pairedWith pairs a fresh installation with the key k anchored (05 §1.1, §3), approved by x.
func pairedWith(t *testing.T, w *world, x *keyDesk, plug func(*keyDesk)) *keyDesk {
	t.Helper()
	y := joiner(t, w, x, true)
	plug(y)
	_, err := y.b.BeginKeyPairing(pairCarol("tablet"), false)
	must(t, err)
	_, err = y.b.EnrollSetupKey("")
	must(t, err)
	code, err := y.b.StartKeyPairing()
	must(t, err)
	approveOnSleep(t, w, x, code.Code)
	must(t, y.b.AwaitPairing())
	return y
}

// TestKeyPairingOtherKey (KS-13a after a pairing): a key that holds no credential of an authority is registered as a
// new passkey; without a connection that registers passkeys it is refused before anything is stored.
func TestKeyPairingOtherKey(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := pairedWith(t, w, x, func(y *keyDesk) { y.plug(x.plain) })
	conn := y.app.s.conn
	y.app.s.conn = offlineConn{}
	wantCode(t, y.b.RegisterKeyAuthority("", "plain"), CodeUnavailable) // x's passkey is not on this key
	y.app.s.conn = conn
	must(t, y.b.RegisterKeyAuthority("", "plain"))
	if len(passkeys(y)) != 2 {
		t.Fatalf("%d passkeys", len(passkeys(y)))
	}
}

// TestKeyTakeFaults (KS-13b): a key that fails the probe for the authority's credential or the assertion ends the
// ceremony with nothing stored; an output that does not derive the authority, a lock in between and an anchor removed
// in between store nothing either.
func TestKeyTakeFaults(t *testing.T) {
	w := newWorld(t)
	x, _ := keyAccountSheet(t, w)
	y := pairedWith(t, w, x, func(*keyDesk) {})
	fail := failKey(x)
	for _, n := range []int{2, 3} { // the probe for the authority's credential, the assertion
		fail(0x02, n)
		if err := y.b.RegisterKeyAuthority("", "k"); err == nil || len(y.app.s.rec.SecurityKeys) != 1 {
			t.Fatalf("fault %d: %v", n, err)
		}
	}
	fail(0, 0)
	s := y.app.s
	anchor := logs.HashOf(s.rec.SecurityKeys[0].Credential)
	pk := passkeys(x)[0]
	r := &registered{authority: pk.ID, prf: bytes.Repeat([]byte{1}, 32), taken: true, anchor: anchor}
	if err := y.app.takeAuthority(s, r, nil); !errors.Is(err, logs.ErrBinding) {
		t.Fatalf("another output: %v", err)
	}
	wantCode(t, y.app.takeAuthority(&session{}, r, nil), CodeLocked)
	if err := y.app.takeAuthority(s, r, errInjected); !errors.Is(err, errInjected) {
		t.Fatalf("ceremony: %v", err)
	}
	auths, err := y.app.securityKeys(t.Context())
	must(t, err)
	rp, err := ctap.NewRP(s.eng.RPID())
	must(t, err)
	r, err = takeConnected(t.Context(), auths[0], rp, s.d.Log().Account(), s.rec.Authority, pk.ID, pk.CredentialID,
		logs.Hash{}, y.app.keyPrompt(""))
	ctap.CloseAll(auths)
	must(t, err)
	wantCode(t, y.app.takeAuthority(s, r, nil), CodeChanged) // the anchor is gone
	if len(s.rec.SecurityKeys) != 1 {
		t.Fatal("an entry was stored")
	}
}
