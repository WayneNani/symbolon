package vaultapp

import (
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// TestPhoneKey (05 SK-4, SK-7): a device with a key store registers a security key as a passkey of the account without making
// it a lock, and a new one signs in with that key, a new platform secret in its key store and nothing on the key.
func TestPhoneKey(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	m := NewMobile(x.app)
	wantCode(t, m.AddSecurityKey("", "k", false), CodeLocked)
	sheet, err := x.b.StartAccount(newAccount())
	must(t, err)
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	x.plug(x.confirmed)
	wantCode(t, m.AddSecurityKey("", "", false), CodeInvalid)
	m.CancelSecurityKey() // nothing runs
	open := x.app.cfg.SecurityKeys
	x.app.cfg.SecurityKeys = func() ([]ctap.Conn, error) {
		m.CancelSecurityKey() // while the key waits
		return open()
	}
	wantCode(t, m.AddSecurityKey("", "yubi", false), CodeCancelled)
	x.app.cfg.SecurityKeys = open
	if ps := passkeys(x); len(ps) != 0 {
		t.Fatalf("cancelled, but there: %+v", ps)
	}
	x.plug(x.plain)
	wantCode(t, m.AddSecurityKey("", "fake", false), CodeKeyUnconfirmed) // SK-4a: before the server or the account has it
	if ps := passkeys(x); len(ps) != 0 || len(w.net.wa.creds) != 0 {
		t.Fatalf("passkeys %+v, at the server %+v", ps, w.net.wa.creds)
	}
	must(t, m.AddSecurityKey("", "fake", true))
	x.plug(x.confirmed)
	w.net.wa.lost = errInjected
	wantCode(t, m.AddSecurityKey("", "yubi", false), CodeUnknown)
	w.net.wa.lost = nil                     // the credential the server kept is gone again, or the key would count as registered
	w.net.wa.onFinish = m.CancelSecurityKey // too late: the server has it
	must(t, m.AddSecurityKey("", "yubi", false))
	w.net.wa.onFinish = nil
	if ps := passkeys(x); len(ps) != 2 || len(x.app.s.rec.SecurityKeys) != 0 {
		t.Fatalf("passkeys %+v, entries %+v", ps, x.app.s.rec.SecurityKeys)
	}
	wantCode(t, m.AddSecurityKey("", "again", false), CodeKeyEnrolled)
	must(t, x.b.Lock())
	must(t, x.b.Unlock()) // the key store alone opens it

	y := joiner(t, w, x, false)
	n := NewMobile(y.app)
	req := RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "phone"}
	wantCode(t, n.StartKeySignIn(RecoveryRequest{Server: origin, Handle: "nobody", DeviceName: "phone"}), CodeNotFound)
	if y.app.onboard != nil {
		t.Fatal("a sign-in to no account waits")
	}
	wantCode(t, y.b.FinishKeySignIn(""), CodeNotFound)
	must(t, n.StartKeySignIn(req))
	_, err = y.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound) // a phone anchors no keys
	store := y.app.cfg.Store
	y.app.cfg.Store = nil
	wantCode(t, y.b.FinishKeySignIn(""), codeOf(keystore.ErrUnavailable))
	y.app.cfg.Store = store
	w.net.appends, w.net.appendFailAt = 0, 1
	wantCode(t, y.b.FinishKeySignIn(""), CodeUnknown)
	w.net.appendFailAt = 0
	must(t, n.StartKeySignIn(req)) // the failed one is over
	must(t, y.b.FinishKeySignIn(""))
	rec, err := y.app.loadRecord()
	must(t, err)
	d := y.app.s.d
	if y.app.LockState() != Unlocked || rec.KeyStore != store.Kind() || len(rec.SecurityKeys) != 0 ||
		d.Status() != account.StatusUnconfirmed || d.Joined() != account.JoinedPasskey {
		t.Fatalf("record %+v, device %s %s", rec, d.Status(), d.Joined())
	}
	wantCode(t, n.AddSecurityKey("", "k", false), CodeInvalid) // an unconfirmed device only reads (UC-2)
	must(t, y.b.Lock())
	must(t, y.b.Unlock())
}
