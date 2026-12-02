package account

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// activeRecovery returns the ids of the active recovery authorities of the device's log.
func activeRecovery(d *Device) []logs.ID {
	var out []logs.ID
	for _, a := range d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery && !a.Removed {
			out = append(out, a.ID)
		}
	}
	return out
}

// TestReplaceRecoveryCodes (05 §7, RC-K1, AL-4, AL-6, OI-75): a new set is added, the old codes are removed and
// the account rotates with reason "scheduled"; old codes no longer recover, new ones do and open the new AK.
// Without old codes the set is only added.
func TestReplaceRecoveryCodes(t *testing.T) {
	w, d := newWorld(t)
	// No code yet: only added, no rotation (the personal vault is not needed).
	first, out, removed, err := d.ReplaceRecoveryCodes(nil)
	ok(t, err)
	w.store(out)
	if len(first) != RecoverySetSize || removed != nil || d.AKEpoch() != 0 || len(out.Account) != RecoverySetSize {
		t.Fatalf("add only: %d codes, removed %v, epoch %d", len(first), removed, d.AKEpoch())
	}
	old := activeRecovery(d)
	// With old codes the rotation needs the personal vault; nothing is signed without it.
	n := d.Log().Len()
	_, _, _, err = d.ReplaceRecoveryCodes(nil)
	is(t, err, ErrPersonalVault)
	if d.Log().Len() != n {
		t.Fatal("signed without a personal vault")
	}
	codes, out, removed, err := d.ReplaceRecoveryCodes(w.personal())
	ok(t, err)
	w.store(out)
	if !slices.Equal(removed, old) || len(codes) != RecoverySetSize || d.AKEpoch() != 1 {
		t.Fatalf("replace: removed %v, epoch %d", removed, d.AKEpoch())
	}
	// 8 add-authority, 8 remove-authority, rotate; envelopes: 8 for the additions, 8 for the rotation (every
	// active authority but this device).
	if len(out.Account) != 2*RecoverySetSize+1 || len(out.Envelopes) != 2*RecoverySetSize || len(out.Vault) != 1 {
		t.Fatalf("output: %d entries, %d envelopes", len(out.Account), len(out.Envelopes))
	}
	if ep := d.Log().Epoch(); ep.Reason != logs.ReasonScheduled || ep.Since != uint64(n)+2*RecoverySetSize {
		t.Fatalf("rotation %+v", ep)
	}
	for _, id := range old {
		if !removedIn(d.Log(), id) {
			t.Fatal("old code still active")
		}
	}
	rec := func(code string) (*Device, error) {
		r, _, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: code}, opts("new"))
		return r, err
	}
	_, err = rec(first[3])
	is(t, err, ErrCode)
	r, err := rec(codes[5])
	ok(t, err)
	if !bytes.Equal(r.AK(), d.AK()) {
		t.Fatal("the new code does not open the new AK")
	}
	// A second replacement skips the removed codes and removes only the current set.
	_, out, removed, err = d.ReplaceRecoveryCodes(w.personal())
	ok(t, err)
	w.store(out)
	if len(removed) != RecoverySetSize || slices.Contains(removed, old[0]) || len(activeRecovery(d)) != RecoverySetSize {
		t.Fatalf("second replacement removed %v", removed)
	}
}

// TestReplaceRecoveryCodesGates: unconfirmed devices, a pending rotation and a recovery in progress are refused
// before anything is signed.
func TestReplaceRecoveryCodesGates(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	r, out, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: codes[0]}, opts("new"))
	ok(t, err)
	w.store(out)
	_, _, _, err = r.ReplaceRecoveryCodes(w.personal())
	is(t, err, logs.ErrUnconfirmed)
	ok(t, r.ConfirmByHistory(r.Log().Head()))
	n := r.Log().Len()
	_, _, _, err = r.ReplaceRecoveryCodes(w.personal())
	is(t, err, ErrState) // the used code is removed by CompleteRecovery first
	if r.Log().Len() != n {
		t.Fatal("signed during a recovery")
	}
	b := newBuilder(d.log, 0)
	b.add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: activeRecovery(d)[0]}, d.keys)
	ok(t, d.commit(b.out))
	_, _, _, err = d.ReplaceRecoveryCodes(w.personal())
	is(t, err, logs.ErrPendingRotation)
}

// TestReplaceRecoveryCodesLimit (AL-2): old and new codes are active together until the removals, so the new set
// needs room for 8 more authorities: 56 active authorities are the most that still work.
func TestReplaceRecoveryCodesLimit(t *testing.T) {
	w, d := newWorld(t)
	for range 6 {
		_, out, err := d.AddRecoveryCodes()
		ok(t, err)
		w.store(out)
	}
	for i := range 7 {
		out, err := d.AddPasskey(prf(byte(10+i)), logs.NewID(), []byte{byte(i)}, false, "key")
		ok(t, err)
		w.store(out)
	}
	_, out, removed, err := d.ReplaceRecoveryCodes(w.personal()) // 1 + 48 + 7 = 56 active, 64 at the peak
	ok(t, err)
	w.store(out)
	if len(removed) != 6*RecoverySetSize {
		t.Fatalf("removed %d", len(removed))
	}
	// 1 + 8 + 7 = 16 active; five more sets and a passkey make 57.
	for range 5 {
		_, out, err := d.AddRecoveryCodes()
		ok(t, err)
		w.store(out)
	}
	out, err = d.AddPasskey(prf(30), logs.NewID(), []byte("one more"), false, "key")
	ok(t, err)
	w.store(out)
	n := d.Log().Len()
	_, _, _, err = d.ReplaceRecoveryCodes(w.personal())
	is(t, err, ErrAuthorityLimit)
	if d.Log().Len() != n {
		t.Fatal("signed beyond the limit")
	}
}

// TestResolveForkRemovedCode (FR-5, OI-66): a recovery authority that a branch the device leaves removed, or that
// it distrusts from an earlier switch, cannot sign a resolution; it is refused before anything is signed.
func TestResolveForkRemovedCode(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	ok(t, e.Sync(w.served()))
	own, err := e.RemoveAndRotate(logs.ReasonRemoval, w.personal(), w.recoveryID(d, 1))
	ok(t, err)
	ok(t, e.Acknowledge(e.Log().Head())) // acknowledged, then the server serves another branch
	out, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	w.store(out)
	is(t, e.Sync(w.served()), logs.ErrFork)
	resolve := func(x *Device, code string, abandoned []*logs.Entry) error {
		_, err := x.ResolveFork(ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: code,
			Envelopes: w.envs, Personal: w.personal(), Abandoned: abandoned})
		return err
	}
	head, forked, pending := e.Log().Head(), e.Forked(), len(d.Pending())
	err = resolve(e, codes[1], nil) // removed on e's own branch
	is(t, err, ErrCode)
	is(t, err, logs.ErrUnauthorised)
	abandoned := slices.Concat(w.served()[:own.Account[0].Seq], own.Account)
	is(t, resolve(d, codes[1], abandoned), logs.ErrUnauthorised) // removed on the abandoned branch d is given
	e.distrust[recoveryKid(t, d, 2)] = true                      // distrusted after an earlier switch
	is(t, resolve(e, codes[2], nil), logs.ErrUnauthorised)
	e.distrust[recoveryKid(t, d, 1)] = true // removed on e's branch and distrusted
	is(t, resolve(e, codes[1], nil), logs.ErrUnauthorised)
	if e.Log().Head() != head || e.Forked() != forked || len(d.Pending()) != pending {
		t.Fatal("a refused resolution changed the device")
	}
	ok(t, resolve(e, codes[3], nil))
}

// recoveryKid returns the kid of the i-th recovery authority of the device's log.
func recoveryKid(t *testing.T, d *Device, i int) crypto.Kid {
	t.Helper()
	w := &world{t: t}
	a, _ := d.Log().Authority(w.recoveryID(d, i))
	return a.Kid()
}

// TestRecoverySetSignedLater (05 §7, OI-75): a client shows the codes of a RecoverySet before anything is signed,
// checks the typed-back code with Contains and signs the same set afterwards; the codes it showed recover the
// account. CheckRecoveryCodes refuses what ReplaceRecoveryCodesWith would refuse and signs nothing; a wiped set
// shows no codes and is not signed.
func TestRecoverySetSignedLater(t *testing.T) {
	w, d := newWorld(t)
	s := NewRecoverySet()
	codes := s.Codes()
	if len(codes) != RecoverySetSize || codes[0] == codes[1] {
		t.Fatalf("codes %v", codes)
	}
	if !s.Contains(codes[2]) || !s.Contains(strings.ToLower(codes[7])) {
		t.Fatal("a shown code is not contained")
	}
	if s.Contains("not a code") || s.Contains(freshCode(t)) {
		t.Fatal("a foreign text is contained")
	}
	n := d.Log().Len()
	ok(t, d.CheckRecoveryCodes(nil)) // no old code: no rotation, no personal vault needed
	if d.Log().Len() != n {
		t.Fatal("the check signed")
	}
	out, removed, err := d.ReplaceRecoveryCodesWith(s, nil)
	ok(t, err)
	w.store(out)
	if removed != nil || len(activeRecovery(d)) != RecoverySetSize {
		t.Fatalf("removed %v", removed)
	}
	r, _, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: codes[4]}, opts("new"))
	ok(t, err)
	if !bytes.Equal(r.AK(), d.AK()) {
		t.Fatal("a shown code does not open the AK")
	}
	// With old codes the check needs the personal vault, as the rotation does.
	is(t, d.CheckRecoveryCodes(nil), ErrPersonalVault)
	ok(t, d.CheckRecoveryCodes(w.personal()))
	next := NewRecoverySet()
	first := next.codes[0]
	next.Wipe()
	if !bytes.Equal(first, make([]byte, len(first))) {
		t.Fatal("Wipe left a code in memory")
	}
	if len(next.Codes()) != 0 || next.Contains(codes[0]) {
		t.Fatal("a wiped set still has codes")
	}
	_, _, err = d.ReplaceRecoveryCodesWith(next, w.personal())
	is(t, err, ErrState)
	if d.Log().Len() != n+RecoverySetSize {
		t.Fatal("a wiped set was signed")
	}
	// The gates of ReplaceRecoveryCodes: a recovering device, the limit (TestReplaceRecoveryCodesGates/Limit).
	is(t, r.CheckRecoveryCodes(w.personal()), logs.ErrUnconfirmed)
	ok(t, r.ConfirmByHistory(r.Log().Head()))
	is(t, r.CheckRecoveryCodes(w.personal()), ErrState)
	_, _, err = r.ReplaceRecoveryCodesWith(NewRecoverySet(), w.personal())
	is(t, err, ErrState)
	for range 6 {
		_, out, err := d.AddRecoveryCodes()
		ok(t, err)
		w.store(out)
	}
	is(t, d.CheckRecoveryCodes(w.personal()), ErrAuthorityLimit)
}

// freshCode returns the text form of a fresh code (one that no set contains).
func freshCode(t *testing.T) string {
	t.Helper()
	c, err := crypto.FormatCode(crypto.GenerateCode())
	ok(t, err)
	return c
}
