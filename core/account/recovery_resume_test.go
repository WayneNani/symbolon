package account

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// TestCompleteRecoveryRemovalLanded (05 §4 step 9, §18): a completion of a recovery whose remove-authority entry
// reached the server but whose rotate did not leaves a restarted device with the recovery marker and the used code
// removed in the log (rotation pending, AL-5). Completing again does not remove the code twice (AL-4): it rotates,
// and the marker is gone.
func TestCompleteRecoveryRemovalLanded(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	r, out, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: codes[0]}, opts("r"))
	ok(t, err)
	w.store(out)
	ok(t, r.ConfirmByHistory(r.Log().Head()))
	id, _ := r.RecoveryAuthority()
	before := r.Saved()
	out, err = r.CompleteRecovery(w.personal())
	ok(t, err)
	w.entries = append(w.entries, out.Account[0]) // only the remove-authority entry landed
	l, err := logs.ReplayAccount(w.account, w.served())
	ok(t, err)
	rr, err := Restore(l, before, opts("r"))
	ok(t, err)
	if a, _ := rr.Log().Authority(id); !a.Removed || !rr.Log().PendingRotation() {
		t.Fatal("not the state of an interrupted completion")
	}
	out, err = rr.CompleteRecovery(w.personal())
	ok(t, err)
	if len(out.Account) != 1 || rr.Log().PendingRotation() {
		t.Fatalf("want only the rotate entry: %d entries", len(out.Account))
	}
	if _, has := rr.RecoveryAuthority(); has {
		t.Fatal("recovery marker kept")
	}
	w.store(out)
	l, err = logs.ReplayAccount(w.account, w.served())
	ok(t, err)
	// A marker that names no authority of the log is not dropped silently: the removal is refused.
	odd := rr.Saved()
	unknown := logs.NewID()
	odd.Recovery = &unknown
	ro, err := Restore(l, odd, opts("r"))
	ok(t, err)
	if _, err := ro.CompleteRecovery(w.personal()); err == nil {
		t.Fatal("completed with an unknown recovery authority")
	}
}
