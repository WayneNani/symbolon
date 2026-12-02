package vaultapp

import (
	"fmt"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// recoveryIDs returns the active recovery authorities of the app's device.
func recoveryIDs(x *desk) []logs.ID {
	x.app.mu.Lock()
	defer x.app.mu.Unlock()
	var out []logs.ID
	for _, a := range x.app.s.d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery && !a.Removed {
			out = append(out, a.ID)
		}
	}
	return out
}

// TestNewRecoveryCodes (05 §7, RC-K2, OI-75): the app shows the sheet of an unsigned set once, takes one code typed
// back (a wrong one is counted) and then replaces the old codes like the CLI: they are removed and revoked at the
// server, the account rotates and the vaults are re-anchored.
func TestNewRecoveryCodes(t *testing.T) {
	w, x, v := secretsWorld(t)
	old := recoveryIDs(x)
	sheet, err := x.b.NewRecoveryCodes()
	must(t, err)
	if len(sheet.Codes) != account.RecoverySetSize || sheet.Server != origin || sheet.Handle != handle ||
		sheet.Fingerprint != crypto.Fingerprint(w.phone.d.Log().GenesisKid()) || sheet.RPID != rpid.Default ||
		sheet.Replaces != len(old) {
		t.Fatalf("sheet %+v", sheet)
	}
	n := x.app.s.d.Log().Len()
	r, err := x.b.ConfirmRecoveryCodes("not a code")
	must(t, err)
	if r.Stored || r.AttemptsLeft != 2 || x.app.s.d.Log().Len() != n {
		t.Fatalf("wrong code: %+v", r)
	}
	r, err = x.b.ConfirmRecoveryCodes(strings.ToLower(sheet.Codes[3]))
	must(t, err)
	if !r.Stored || r.Removed != len(old) {
		t.Fatalf("stored %+v", r)
	}
	if len(w.net.revoked) != len(old) || x.app.s.d.AKEpoch() != 1 || x.app.s.reanchor {
		t.Fatalf("revoked %d, epoch %d", len(w.net.revoked), x.app.s.d.AKEpoch())
	}
	if err := x.app.s.eng.VaultLog(v).Pending(); err != nil {
		t.Fatalf("vault not re-anchored: %v", err)
	}
	now := recoveryIDs(x)
	if len(now) != account.RecoverySetSize || now[0] == old[0] {
		t.Fatalf("active codes %v", now)
	}
	_, err = x.b.ConfirmRecoveryCodes(sheet.Codes[0])
	wantCode(t, err, CodeNotFound) // the set is gone
	rep, err := x.b.GetSecurityReport()
	must(t, err)
	if rep.RecoveryCodes.Remaining != account.RecoverySetSize {
		t.Fatalf("report %+v", rep.RecoveryCodes)
	}
	// The new keys and codes are in the device record: the app opens again.
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
}

// TestNewRecoveryCodesDropped: a cancelled set, a set replaced by a newer one, three wrong codes and the lock drop
// the set; nothing is signed. A locked app has nothing to discard.
func TestNewRecoveryCodesDropped(t *testing.T) {
	_, x := paired(t)
	n := x.app.s.d.Log().Len()
	first, err := x.b.NewRecoveryCodes()
	must(t, err)
	must(t, x.b.DiscardRecoveryCodes())
	_, err = x.b.ConfirmRecoveryCodes(first.Codes[0])
	wantCode(t, err, CodeNotFound)
	first, err = x.b.NewRecoveryCodes()
	must(t, err)
	second, err := x.b.NewRecoveryCodes()
	must(t, err)
	if second.Codes[0] == first.Codes[0] {
		t.Fatal("the same codes twice")
	}
	for i, left := range []int{2, 1, 0} {
		r, err := x.b.ConfirmRecoveryCodes(first.Codes[i]) // codes of the dropped set
		must(t, err)
		if r.Stored || r.AttemptsLeft != left {
			t.Fatalf("attempt %d: %+v", i, r)
		}
	}
	_, err = x.b.ConfirmRecoveryCodes(second.Codes[0])
	wantCode(t, err, CodeNotFound)
	_, err = x.b.NewRecoveryCodes()
	must(t, err)
	set := x.app.s.codes.set
	must(t, x.b.Lock())
	if len(set.Codes()) != 0 {
		t.Fatal("the lock left the codes")
	}
	must(t, x.b.DiscardRecoveryCodes())
	_, err = x.b.NewRecoveryCodes()
	wantCode(t, err, CodeLocked)
	_, err = x.b.ConfirmRecoveryCodes(second.Codes[0])
	wantCode(t, err, CodeLocked)
	must(t, x.b.Unlock())
	if x.app.s.d.Log().Len() != n || x.app.s.codes != nil {
		t.Fatal("a dropped set was signed")
	}
}

// TestNewRecoveryCodesRefused: an unconfirmed device gets no codes (UC-2), and the codes count against the limit of
// secrets that leave Go (OI-78).
func TestNewRecoveryCodesRefused(t *testing.T) {
	_, x := paired(t)
	unconfirm(t, x)
	_, err := x.b.NewRecoveryCodes()
	wantCode(t, err, CodeInvalid)
	if x.app.s.codes != nil {
		t.Fatal("a set for an unconfirmed device")
	}
	// A set whose device changed before the code was typed back is not signed.
	_, x = paired(t)
	sheet, err := x.b.NewRecoveryCodes()
	must(t, err)
	unconfirm(t, x)
	_, err = x.b.ConfirmRecoveryCodes(sheet.Codes[0])
	wantCode(t, err, CodeInvalid)
	if x.app.s.codes != nil {
		t.Fatal("the set was kept")
	}
	_, x = paired(t)
	for range secretWindows[0].N - 1 {
		must(t, x.app.allowSecret())
	}
	_, err = x.b.NewRecoveryCodes()
	must(t, err)
	_, err = x.b.NewRecoveryCodes()
	wantCode(t, err, CodeQuota)
}

// TestNewRecoveryCodesWithoutOld: an account without active codes only gets the set, without a rotation; an upload
// that fails leaves the device as it was, and the next attempt stores the set.
func TestNewRecoveryCodesWithoutOld(t *testing.T) {
	w := newWorld(t)
	ph := w.phone
	_, err := ph.eng.SyncVault(w.ctx, ph.personal())
	must(t, err)
	var codes []logs.ID
	for _, a := range ph.d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery {
			codes = append(codes, a.ID)
		}
	}
	out, err := ph.d.RemoveAndRotate(logs.ReasonRemoval, ph.eng.VaultLog(ph.personal()), codes...)
	must(t, err)
	must(t, ph.eng.Publish(w.ctx, out))
	x := w.desk()
	x.pair()
	n := x.app.s.d.Log().Len()
	sheet, err := x.b.NewRecoveryCodes()
	must(t, err)
	if sheet.Replaces != 0 {
		t.Fatalf("replaces %d", sheet.Replaces)
	}
	w.net.appends, w.net.appendFailAt = 0, 1
	_, err = x.b.ConfirmRecoveryCodes(sheet.Codes[1])
	wantCode(t, err, CodeUnknown)
	if x.app.LockState() != Unlocked || x.app.s.d.Log().Len() != n || len(x.app.s.d.Pending()) != 0 {
		t.Fatal("a failed upload changed the device")
	}
	w.net.appendFailAt = 0
	sheet, err = x.b.NewRecoveryCodes()
	must(t, err)
	r, err := x.b.ConfirmRecoveryCodes(sheet.Codes[7])
	must(t, err)
	if !r.Stored || r.Removed != 0 || x.app.s.d.AKEpoch() != 1 || len(recoveryIDs(x)) != account.RecoverySetSize {
		t.Fatalf("stored %+v, epoch %d", r, x.app.s.d.AKEpoch())
	}
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	if len(recoveryIDs(x)) != account.RecoverySetSize {
		t.Fatal("the set is not in the device record")
	}
}

// TestNewRecoveryCodesJournal (RB-4): an upload of the replacement that breaks off after the rotate locks the app;
// the next unlock completes it from the journal.
func TestNewRecoveryCodesJournal(t *testing.T) {
	w, x := paired(t)
	sheet, err := x.b.NewRecoveryCodes()
	must(t, err)
	w.net.appends, w.net.appendFailAt = 0, 2*account.RecoverySetSize+2 // 17 account entries reach the server, the personal vault's rotate not
	_, err = x.b.ConfirmRecoveryCodes(sheet.Codes[0])
	wantCode(t, err, CodeUnavailable)
	if x.app.LockState() != Locked || x.lockEvents()[len(x.lockEvents())-1] != Locked {
		t.Fatal("not locked after a broken upload")
	}
	if j, _ := devicelayer.LoadJournal(x.app.files()); j == nil {
		t.Fatal("no journal")
	}
	w.net.appendFailAt = 0
	must(t, x.b.Unlock())
	if x.app.s.d.AKEpoch() != 1 || len(recoveryIDs(x)) != account.RecoverySetSize {
		t.Fatalf("epoch %d", x.app.s.d.AKEpoch())
	}
}

// TestNewRecoveryCodesSyncFails: a sync that fails after the upload and the revocation leaves the re-anchoring to
// the next sync (AN-2).
func TestNewRecoveryCodesSyncFails(t *testing.T) {
	w, x, v := secretsWorld(t)
	sheet, err := x.b.NewRecoveryCodes()
	must(t, err)
	w.net.onRevoke = func() {
		if len(w.net.revoked) == account.RecoverySetSize { // the last old code
			w.net.down = errInjected
		}
	}
	_, err = x.b.ConfirmRecoveryCodes(sheet.Codes[2])
	wantCode(t, err, CodeUnknown)
	w.net.onRevoke, w.net.down = nil, nil
	if !x.app.s.reanchor || len(recoveryIDs(x)) != account.RecoverySetSize {
		t.Fatalf("re-anchoring pending %v", x.app.s.reanchor)
	}
	_, err = x.b.SyncNow()
	must(t, err)
	if x.app.s.reanchor {
		t.Fatal("re-anchoring not done")
	}
	if err := x.app.s.eng.VaultLog(v).Pending(); err != nil {
		t.Fatalf("vault not re-anchored: %v", err)
	}
}

// TestRecoveryCodeErrors: the refusals of the core map to "invalid" (the user can act: confirm the device, finish
// a recovery, sync), a fork to "integrity".
func TestRecoveryCodeErrors(t *testing.T) {
	for err, c := range map[error]Code{account.ErrAuthorityLimit: CodeInvalid, account.ErrState: CodeInvalid,
		account.ErrAKOutdated: CodeInvalid, account.ErrPersonalVault: CodeInvalid, logs.ErrPendingRotation: CodeInvalid,
		logs.ErrUnconfirmed: CodeInvalid, logs.ErrFork: CodeIntegrity,
		// An entry of a later format version, as the engine wraps it (OI-154): "update", not "integrity".
		fmt.Errorf("vault: %w", &logs.RuleError{Rule: "LV-1", Seq: 3, Err: logs.ErrUnsupportedVersion}): CodeUpdate} {
		if got := codeOf(err); got != c {
			t.Fatalf("%v: %s", err, got)
		}
	}
}
