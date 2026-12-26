package vaultapp

import (
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/idpflow"
)

// TestAddDevice: this app approves a new device in two steps (05 PR-10): the request it shows is the one it
// adds; typed and scanned codes (PR-9) reach the same request; declined, mismatched and used codes add nothing.
func TestAddDevice(t *testing.T) {
	w, x := paired(t)
	m := NewMobile(x.app)
	start := func() (*desk, string) {
		t.Helper()
		y := w.desk()
		c, err := y.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "tablet\u202e"})
		must(t, err)
		return y, c.Code
	}
	y, code := start()
	qr, err := account.PairingQR(code)
	must(t, err)
	v, err := m.ReceivePairingQR(qr)
	must(t, err)
	if v.Name != "tablet\\u202e" || v.Storage == "" || v.AuthorityID == "" {
		t.Fatalf("%+v", v)
	}
	// The same code again on this device: used once (PR-5); the kept request is gone.
	_, err = x.b.ReceivePairing(code)
	wantCode(t, err, CodeInvalid)
	wantCode(t, x.b.ApprovePairing(v.AuthorityID), CodeNotFound)
	must(t, y.b.CancelPairing())

	y, code = start()
	v, err = x.b.ReceivePairing(code)
	must(t, err)
	wantCode(t, x.b.ApprovePairing(logs.NewID().String()), CodeIntegrity) // not the request shown
	wantCode(t, x.b.ApprovePairing(v.AuthorityID), CodeNotFound)          // discarded
	must(t, y.b.CancelPairing())

	y, code = start()
	_, err = x.b.ReceivePairing(code)
	must(t, err)
	must(t, x.b.DeclinePairing())
	wantCode(t, x.b.ApprovePairing(v.AuthorityID), CodeNotFound)
	must(t, y.b.CancelPairing())

	_, err = m.ReceivePairingQR(code) // a code without the prefix is no pairing QR
	wantCode(t, err, CodeInvalid)
	_, err = x.b.ReceivePairing("not a code")
	wantCode(t, err, CodeInvalid)

	y, code = start()
	v, err = x.b.ReceivePairing(code)
	must(t, err)
	must(t, x.b.ApprovePairing(v.AuthorityID))
	must(t, y.b.AwaitPairing())
	if y.app.LockState() != Unlocked {
		t.Fatal("new device not unlocked")
	}
	// The approval was saved: after a lock and unlock the account log still has the new device.
	x.app.Lock()
	must(t, x.b.Unlock())
	r, err := x.b.GetSecurityReport()
	must(t, err)
	if len(r.Devices) != 3 {
		t.Fatalf("devices %+v", r.Devices)
	}
	// A lock discards a kept request.
	y, code = start()
	v, err = x.b.ReceivePairing(code)
	must(t, err)
	x.app.Lock()
	must(t, x.b.Unlock())
	wantCode(t, x.b.ApprovePairing(v.AuthorityID), CodeNotFound)
	must(t, y.b.CancelPairing())
	// Locked: nothing.
	x.app.Lock()
	_, err = x.b.ReceivePairing(code)
	wantCode(t, err, CodeLocked)
	_, err = m.ReceivePairingQR(qr)
	wantCode(t, err, CodeLocked)
	wantCode(t, x.b.ApprovePairing(v.AuthorityID), CodeLocked)
	wantCode(t, x.b.DeclinePairing(), CodeLocked)
}

// TestAddDeviceWindow (05 PR-11): while no device of the account has "add device" open the server refuses the new
// device's request (CodeNoPairingWindow, nothing kept on the new device); ExpectPairing opens the window, a completed
// pairing closes it; a locked or offline app opens none.
func TestAddDeviceWindow(t *testing.T) {
	w, x := paired(t)
	w.net.noWindow = true
	req := PairingRequest{Server: origin, Handle: handle, DeviceName: "tablet"}
	y := w.desk()
	_, err := y.b.StartPairing(req)
	wantCode(t, err, CodeNoPairingWindow)
	if len(y.store.secrets) != 0 {
		t.Fatal("a refused start left a platform secret")
	}
	must(t, x.b.ExpectPairing())
	c, err := y.b.StartPairing(req)
	must(t, err)
	v, err := x.b.ReceivePairing(c.Code)
	must(t, err)
	must(t, x.b.ApprovePairing(v.AuthorityID))
	must(t, y.b.AwaitPairing())
	z := w.desk()
	_, err = z.b.StartPairing(req)
	wantCode(t, err, CodeNoPairingWindow) // the completed pairing closed the window
	_, _ = with(x.app, func(s *session) (struct{}, error) {
		s.local = errInjected
		return struct{}{}, nil
	})
	wantCode(t, x.b.ExpectPairing(), CodeUnavailable)
	_, _ = with(x.app, func(s *session) (struct{}, error) {
		s.local = nil
		return struct{}{}, nil
	})
	x.app.Lock()
	wantCode(t, x.b.ExpectPairing(), CodeLocked)
}

// TestAddDeviceRefusals: an unconfirmed or offline device approves nothing, and a failed completion is reported.
func TestAddDeviceRefusals(t *testing.T) {
	w, x := paired(t)
	y := w.desk()
	c, err := y.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	must(t, err)
	v, err := x.b.ReceivePairing(c.Code)
	must(t, err)
	// The local session (07 CS-18) refuses the write.
	_, _ = with(x.app, func(s *session) (struct{}, error) {
		s.local = errInjected
		return struct{}{}, nil
	})
	wantCode(t, x.b.ApprovePairing(v.AuthorityID), CodeUnavailable)
	_, err = x.b.ReceivePairing(c.Code)
	wantCode(t, err, CodeUnavailable)
	// Online again: the completion fails at the server.
	_, _ = with(x.app, func(s *session) (struct{}, error) {
		s.local = nil
		return struct{}{}, nil
	})
	must(t, y.b.CancelPairing())
	c, err = y.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	must(t, err)
	v, err = x.b.ReceivePairing(c.Code)
	must(t, err)
	w.net.failAt = w.net.calls + 1
	wantCode(t, x.b.ApprovePairing(v.AuthorityID), CodeUnknown)
	if idpTimeout(idpflow.Config{}) != idpflow.DefaultTimeout {
		t.Fatal("default IdP wait")
	}
}
