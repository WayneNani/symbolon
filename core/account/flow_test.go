package account

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

func TestFlowSmoke(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred-1"), true, "yubikey")
	ok(t, err)
	w.store(out)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	_ = w.personal()

	// New device by passkey.
	u, out, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk, PRF: prf(1)}, opts("phone"))
	ok(t, err)
	w.store(out)
	if u.Status() != StatusUnconfirmed {
		t.Fatal("not unconfirmed")
	}
	_, _, err = u.AddRecoveryCodes()
	is(t, err, logs.ErrUnconfirmed)
	err = d.Sync(w.served())
	ok(t, err)
	s, err := u.StartConfirmation()
	ok(t, err)
	q, mac := s.Upload()
	req, err := d.ReceiveConfirmation(s.Code(), q, mac)
	ok(t, err)
	resp, err := d.ApproveConfirmation(req, nil)
	ok(t, err)
	_, err = s.Finish(*resp, w.served())
	ok(t, err)
	if u.Status() != StatusConfirmed {
		t.Fatal("not confirmed")
	}

	// Recovery.
	r, out, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: codes[3]}, opts("new laptop"))
	ok(t, err)
	w.store(out)
	ok(t, r.ConfirmByHistory(r.Log().Head()))
	out, err = r.CompleteRecovery(w.personal(), d.Authority())
	ok(t, err)
	w.store(out)
	pv := w.personal()
	if pv.Epoch() != 1 {
		t.Fatal("epoch", pv.Epoch())
	}

	// Pairing with r as existing device.
	n, err := StartPairing(w.account, opts("tablet"))
	ok(t, err)
	up, umac := n.Upload()
	pr, err := r.ReceivePairing(n.Code(), up, umac)
	ok(t, err)
	presp, out, err := r.ApprovePairing(pr, nil)
	ok(t, err)
	w.store(out)
	nd, _, err := n.Finish(*presp, w.served())
	ok(t, err)
	if nd.Status() != StatusConfirmed {
		t.Fatal("paired not confirmed")
	}
	// u (removed? no, d was removed) syncs and sees rotation; d is removed.
	err = u.Sync(w.served())
	ok(t, err)
	t.Log(len(w.entries))
}

// TestContinueConfirmation (07 CS-4a): while the user carries the code, another process of the unconfirmed device
// syncs. The session goes on with the device as it was restored again; another or a confirmed device is refused.
func TestContinueConfirmation(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	u, out, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(1)}, opts("phone"))
	ok(t, err)
	w.store(out)
	ok(t, d.Sync(w.served()))
	ok(t, u.Sync(w.served()))
	s, err := u.StartConfirmation()
	ok(t, err)
	q, mac := s.Upload()

	again, err := Restore(u.Log(), u.Saved(), opts("phone"))
	ok(t, err)
	is(t, s.Continue(d), ErrState)
	other := d.Saved()
	other.Status = StatusUnconfirmed
	unconfirmed, err := Restore(d.Log(), other, opts("laptop"))
	ok(t, err)
	is(t, s.Continue(unconfirmed), ErrState)
	ok(t, s.Continue(again))
	req, err := d.ReceiveConfirmation(s.Code(), q, mac)
	ok(t, err)
	resp, err := d.ApproveConfirmation(req, nil)
	ok(t, err)
	_, err = s.Finish(*resp, w.served())
	ok(t, err)
	if again.Status() != StatusConfirmed || u.Status() != StatusUnconfirmed {
		t.Fatalf("restored device %s, the earlier copy %s", again.Status(), u.Status())
	}
	is(t, s.Continue(again), ErrState)
}
