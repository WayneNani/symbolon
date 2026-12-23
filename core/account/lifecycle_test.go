package account

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// pairWith pairs a new device with d through the world and returns it (confirmed, everything acknowledged).
func pairWith(t *testing.T, w *world, d *Device, name string) *Device {
	t.Helper()
	n, err := StartPairing(w.account, opts(name))
	ok(t, err)
	u, mac := n.Upload()
	req, err := d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, out, err := d.ApprovePairing(req, nil)
	ok(t, err)
	w.store(out)
	e, _, err := n.Finish(*resp, w.served())
	ok(t, err)
	err = d.Sync(w.served())
	ok(t, err)
	return e
}

// personalPending replays the personal vault log that waits for an anchor (AN-1).
func (w *world) personalPending() *logs.VaultLog {
	w.t.Helper()
	acct, err := logs.ReplayAccount(w.account, w.served())
	ok(w.t, err)
	dir := logs.NewDirectory()
	ok(w.t, dir.AddAccount(acct))
	pv, _ := acct.PersonalVault()
	v, err := logs.ReplayVault(pv, dir, roundTrip(w.t, w.vault))
	is(w.t, err, logs.ErrAnchorPending)
	return v
}

// loadIdentity loads the identity of the device's current epoch from the stored identity wraps.
func (w *world) loadIdentity(d *Device) error {
	var err error = ErrIdentity
	for _, b := range w.kinds[BlobIdentity] {
		if err = d.LoadIdentity(b); err == nil {
			return nil
		}
	}
	return err
}

func ruleOf(err error) string {
	var re *logs.RuleError
	if errors.As(err, &re) {
		return re.Rule
	}
	return ""
}

// TestAdoptRotation: device e adopts the AK of a rotation device d appended (AL-6, AK-2, AK-3).
func TestAdoptRotation(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	if e.Keys().Kid() != e.Kid() || e.AKEpoch() != 0 {
		t.Fatal("keys")
	}
	local, err := e.AdoptRotation(w.envs)
	ok(t, err)
	if local != nil {
		t.Fatal("nothing to adopt")
	}
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	err = e.Sync(w.served())
	ok(t, err)
	if e.AKEpoch() != 0 || e.Log().Epoch().Epoch != 1 {
		t.Fatal("epochs")
	}
	_, err = e.AddCredential([]byte("c"), "c")
	is(t, err, ErrAKOutdated)
	is(t, w.loadIdentity(e), ErrAKOutdated)
	rot := e.Log().Head()
	key := EnvelopeKey{Entry: rot.Hash, Recipient: e.Kid()}
	acct := e.Log().Account()
	added, _ := e.Log().Authority(e.Authority())
	for name, env := range map[string][]byte{
		"missing": nil,
		// Sealed by an authority that did not sign the rotate entry (SC-2, AK-3).
		"wrong-sender": sealAK(acct, crypto.GenerateAuthorityKeys(), e.keys.Bundle(), rot.Hash, nil,
			logs.AKPayload{AK: d.AK()}).Bytes,
		// The rotate signer's envelope naming another entry (e's add-authority).
		"wrong-entry": sealAK(acct, d.keys, e.keys.Bundle(), added.AddedEntry, nil, logs.AKPayload{AK: d.AK()}).Bytes,
		// The right sender and entry, but an AK that does not match ak_commit of epoch 1.
		"commit": sealAK(acct, d.keys, e.keys.Bundle(), rot.Hash, nil, logs.AKPayload{AK: prf(3)}).Bytes,
	} {
		_, err := e.AdoptRotation(Envelopes{key: env})
		is(t, err, logs.ErrEnvelope)
		if name == "commit" && ruleOf(err) != "AK-2" {
			t.Fatal(name, err)
		}
		if e.AKEpoch() != 0 {
			t.Fatal(name, "changed the device")
		}
	}
	local, err = e.AdoptRotation(w.envs)
	ok(t, err)
	if local.AKEpoch != 1 || !bytes.Equal(e.AK(), d.AK()) || e.Identity() != nil {
		t.Fatal("adopted")
	}
	ok(t, w.loadIdentity(e))
	if e.Identity().Kid() != e.Log().Epoch().Identity.Kid() {
		t.Fatal("identity")
	}
	out, err = e.AddCredential([]byte("c"), "c")
	ok(t, err)
	w.store(out)
	err = d.Sync(w.served())
	ok(t, err)
	// A removed device has no delivery: ErrState.
	out, err = d.RemoveAndRotate(logs.ReasonRemoval, w.personal(), e.Authority())
	ok(t, err)
	w.store(out)
	err = e.Sync(w.served())
	ok(t, err)
	_, err = e.AdoptRotation(w.envs)
	is(t, err, ErrState)
}

// TestAdoptRotationOwnLost: the newest rotation is the device's own and its AK was lost (restored from a state saved
// before): the newest delivery is older than the current epoch.
func TestAdoptRotationOwnLost(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	err = e.Sync(w.served())
	ok(t, err)
	_, err = e.AdoptRotation(w.envs)
	ok(t, err)
	ok(t, w.loadIdentity(e))
	saved := e.Saved()
	out, err = e.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	l, err := logs.ReplayAccount(w.account, w.served())
	ok(t, err)
	r, err := Restore(l, saved, opts("e"))
	ok(t, err)
	_, err = r.AdoptRotation(w.envs)
	is(t, err, ErrAKOutdated)
}

func TestSetAK(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	ak0 := d.AK()
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	is(t, d.SetAK(5, ak0), ErrAK)    // no such epoch
	is(t, d.SetAK(1, prf(1)), ErrAK) // AK-2
	is(t, d.SetAK(1, ak0), ErrAK)    // the AK of another epoch
	ok(t, d.SetAK(0, ak0))           // older: history only
	if d.AKEpoch() != 1 {
		t.Fatal("history must not replace the current AK")
	}
	if _, held := d.heldAK(0); !held {
		t.Fatal("history")
	}
	err = e.Sync(w.served())
	ok(t, err)
	ok(t, e.SetAK(1, d.AK())) // newer: current
	if e.AKEpoch() != 1 || e.Identity() != nil {
		t.Fatal("newer")
	}
	if _, held := e.heldAK(0); !held {
		t.Fatal("the replaced AK joins the history")
	}
	// A current AK that no longer matches the log (as after a branch switch) is replaced even by an older epoch.
	e.ak = prf(2)
	ok(t, e.SetAK(0, ak0))
	if e.AKEpoch() != 0 {
		t.Fatal("invalid current AK kept")
	}
}

// rotateWith appends a rotate whose ak_prev references prevWrap (as a faulty or malicious own device could).
func rotateWith(t *testing.T, d *Device, prevWrap []byte, ak1 crypto.Secret) {
	t.Helper()
	l := d.log
	acct, cur := l.Account(), l.Epoch().Epoch
	_, pe := l.PersonalVault()
	id1 := crypto.GenerateAuthorityKeys()
	b := newBuilder(l, 0)
	b.add(logs.TypeRotate, logs.RotateBody{Epoch: cur + 1, AKCommit: logs.AKCommit(acct, cur+1, ak1),
		AKPrev: logs.HashOf(prevWrap), Identity: logs.KeyOf(id1.Bundle()), PersonalEpoch: pe + 1,
		Reason: logs.ReasonScheduled}, d.keys, id1)
	ok(t, d.commit(b.out))
	d.prev[cur] = d.ak
	d.ak, d.akEpoch, d.identity = ak1, cur+1, id1
}

// TestRule_AK4_Chain: a device that holds only the newest AK reads keyring wraps of older epochs through the
// ak-prev chain (AK-4, TK-2).
func TestRule_AK4_Chain(t *testing.T) {
	w, d := newWorld(t)
	pv := w.personal()
	wrap0 := w.kinds[BlobKeyring][0]
	tk0, err := d.OpenKeyring(pv, 0, wrap0)
	ok(t, err)
	n, err := d.LoadAKChain(nil)
	ok(t, err)
	if n != 0 {
		t.Fatal("epoch 0 has no chain")
	}
	for range 2 {
		out, err := d.Rotate(logs.ReasonScheduled, w.personal())
		ok(t, err)
		w.store(out)
	}
	f := pairWith(t, w, d, "fresh")
	if f.AKEpoch() != 2 {
		t.Fatal("fresh device epoch")
	}
	_, err = f.OpenKeyring(pv, 0, wrap0)
	is(t, err, crypto.ErrAuth)
	n, err = f.LoadAKChain(w.kinds[BlobIdentity]) // no ak-prev wrap among them
	is(t, err, ErrAK)
	if n != 0 {
		t.Fatal(n)
	}
	n, err = f.LoadAKChain(w.kinds[BlobAKPrev])
	ok(t, err)
	if n != 2 {
		t.Fatal(n)
	}
	tk, err := f.OpenKeyring(pv, 0, wrap0)
	ok(t, err)
	if !bytes.Equal(tk, tk0) {
		t.Fatal("tk")
	}
	n, err = f.LoadAKChain(nil) // everything held
	ok(t, err)
	if n != 0 {
		t.Fatal(n)
	}
	// A current AK that does not match the log: no chain and no keyring.
	f.ak = prf(1)
	f.prev = map[uint64]crypto.Secret{}
	_, err = f.LoadAKChain(w.kinds[BlobAKPrev])
	is(t, err, ErrAK)
	_, err = f.OpenKeyring(pv, 0, wrap0)
	is(t, err, ErrAK)
}

func TestRule_AK4_ChainFaults(t *testing.T) {
	_, d := newWorld(t)
	// The referenced wrap does not open under AK_1.
	garbage := []byte("not a wrap")
	rotateWith(t, d, garbage, prf(11))
	d.prev = map[uint64]crypto.Secret{}
	n, err := d.LoadAKChain([][]byte{garbage})
	is(t, err, ErrAK)
	is(t, err, crypto.ErrAuth)
	if n != 0 {
		t.Fatal(n)
	}
	// The referenced wrap opens but carries an AK that does not match ak_commit of epoch 1.
	_, d2 := newWorld(t)
	acct := d2.Log().Account()
	ak1 := prf(12)
	wrong := wrapKey(ak1, "ak-prev", akPrevAD{acct, 0}, prf(13))
	rotateWith(t, d2, wrong, ak1)
	d2.prev = map[uint64]crypto.Secret{}
	_, err = d2.LoadAKChain([][]byte{wrong})
	is(t, err, ErrAK)
}

// TestRebase covers 05 §18: pending entries, acknowledgement (RB-1), a lost race (RB-2, RB-3) and a failed or
// partial upload (RB-4).
func TestRebase(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	if len(d.Pending()) != 0 || len(e.Pending()) != 0 {
		t.Fatal("pending after pairing")
	}
	// Lost race: d's entry never reaches the server, e appends at the same seq.
	lost, err := d.AddCredential([]byte("d"), "d")
	ok(t, err)
	if !slices.Equal(d.Pending(), lost.Account) {
		t.Fatal("pending")
	}
	out, err := e.AddCredential([]byte("e"), "e")
	ok(t, err)
	w.store(out)
	head := d.Log().Head()
	err = d.Sync(w.served())
	is(t, err, ErrUnacknowledged)
	if d.Forked() || d.Log().Head() != head {
		t.Fatal("a lost race is no fork and changes nothing")
	}
	_, err = d.AddCredential([]byte("x"), "x") // writing on top of pending entries is still possible
	ok(t, err)
	ok(t, d.Discard())
	if len(d.Pending()) != 0 || d.Log().Len() != uint64(len(w.entries))-1 {
		t.Fatal("discard")
	}
	ok(t, d.Discard()) // nothing pending
	err = d.Sync(w.served())
	ok(t, err)
	out, err = d.AddCredential([]byte("d"), "d") // re-derived on top of the server state
	ok(t, err)
	// Failed upload, nobody else wrote: the entries stay pending and are uploaded again.
	err = d.Sync(w.served())
	ok(t, err)
	if len(d.Pending()) != 1 {
		t.Fatal("still pending")
	}
	w.store(out)
	err = d.Sync(w.served())
	ok(t, err)
	if len(d.Pending()) != 0 || d.base != nil {
		t.Fatal("acknowledged by sync")
	}
	// Partial upload: 3 of 8 recovery codes reach the server, then e wins the race for the next seq.
	_, out, err = d.AddRecoveryCodes()
	ok(t, err)
	w.entries = append(w.entries, out.Account[:3]...)
	err = d.Sync(w.served())
	ok(t, err)
	if len(d.Pending()) != 5 {
		t.Fatal("partial", len(d.Pending()))
	}
	err = e.Sync(w.served())
	ok(t, err)
	out, err = e.AddCredential([]byte("e2"), "e2")
	ok(t, err)
	w.store(out)
	err = d.Sync(w.served())
	is(t, err, ErrUnacknowledged)
	ok(t, d.Discard())
	if d.Log().Len() != uint64(len(w.entries))-1 || len(d.Pending()) != 0 {
		t.Fatal("discard keeps the acknowledged part")
	}
	err = d.Sync(w.served())
	ok(t, err)
}

// TestAcknowledge: acknowledgement by the caller or by a served entry (RB-1).
func TestAcknowledge(t *testing.T) {
	w, d := newWorld(t)
	ok(t, d.Acknowledge(d.Log().Head()))
	if len(d.Pending()) != 0 {
		t.Fatal("genesis acknowledged")
	}
	_, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	ok(t, d.Acknowledge(out.Account[2].Ref()))
	if len(d.Pending()) != 5 || d.base == nil {
		t.Fatal("partial acknowledgement")
	}
	ok(t, d.Acknowledge(out.Account[0].Ref())) // older: no change
	if len(d.Pending()) != 5 {
		t.Fatal("acknowledged position went back")
	}
	is(t, d.Acknowledge(logs.LogRef{Seq: 99}), logs.ErrRollback)
	is(t, d.Acknowledge(logs.LogRef{Seq: 1}), logs.ErrFork)
	ok(t, d.Acknowledge(d.Log().Head()))
	if len(d.Pending()) != 0 || d.base != nil {
		t.Fatal("full acknowledgement")
	}
}

func TestDiscardRotation(t *testing.T) {
	w, d := newWorld(t)
	ok(t, d.Acknowledge(d.Log().Head()))
	ak0, id0 := d.AK(), d.Identity()
	_, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	ok(t, d.Discard())
	if d.AKEpoch() != 0 || !bytes.Equal(d.AK(), ak0) || d.Identity() != id0 || d.Log().Len() != 1 {
		t.Fatal("rotation not undone")
	}
	_, err = d.AddCredential([]byte("c"), "c")
	ok(t, err)
	// The genesis itself was never acknowledged: nothing to return to.
	_, f := newWorld(t)
	is(t, f.Discard(), ErrState)
}

// TestSyncPendingFaults (RB-2): with pending entries, a fork or rollback in the acknowledged prefix is still one.
func TestSyncPendingFaults(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	mine, err := d.AddCredential([]byte("d"), "d")
	ok(t, err)
	ok(t, d.Acknowledge(mine.Account[0].Ref())) // the server acknowledged it …
	_, err = d.AddCredential([]byte("d2"), "d2")
	ok(t, err)
	err = d.Sync(w.served()[:1])
	is(t, err, logs.ErrRollback)
	if d.Forked() {
		t.Fatal("rollback is no fork")
	}
	out, err := e.AddCredential([]byte("e"), "e") // … and serves another entry at that seq
	ok(t, err)
	w.store(out)
	err = d.Sync(w.served())
	is(t, err, logs.ErrFork)
	if !d.Forked() {
		t.Fatal("fork")
	}
}

// TestRebaseBranchSwitch: a device with pending entries on an abandoned branch accepts the resolution (FR-5, pending
// entries are dropped) and then adopts the rotation of the resolution.
func TestRebaseBranchSwitch(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	personal := w.personal()
	own, err := e.AddCredential([]byte("e1"), "e1")
	ok(t, err)
	ok(t, e.Acknowledge(own.Account[0].Ref())) // acknowledged, then withheld: a fork
	_, err = e.AddCredential([]byte("e2"), "e2")
	ok(t, err)
	out, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	w.store(out)
	err = d.Sync(w.served())
	ok(t, err)
	err = e.Sync(w.served())
	is(t, err, logs.ErrFork)
	p := ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: codes[0], Envelopes: w.envs,
		Personal: personal}
	// e resolves and discards (the upload failed): back to the state before its first pending entry.
	_, err = e.ResolveFork(p)
	ok(t, err)
	ok(t, e.Discard())
	if e.Log().Head() != own.Account[0].Ref() {
		t.Fatal("discarded resolution")
	}
	// d resolves (it is an active device on the kept branch).
	out, err = d.ResolveFork(p)
	ok(t, err)
	w.store(out)
	err = d.Sync(w.served())
	ok(t, err)
	_, err = e.AddCredential([]byte("e3"), "e3") // pending again on the abandoned branch
	ok(t, err)
	is(t, e.Sync(w.served()), logs.ErrFork) // never switched automatically (FR-4)
	_, err = e.AcceptResolution(w.served())
	ok(t, err)
	if e.Forked() || len(e.Pending()) != 0 {
		t.Fatal("switch")
	}
	_, err = e.AdoptRotation(w.envs)
	ok(t, err)
	if !bytes.Equal(e.AK(), d.AK()) {
		t.Fatal("AK after switch")
	}
}

// TestResolveForkDiscard (RB-5): a discarded fork resolution returns the device to its forked state.
func TestResolveForkDiscard(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	personal := w.personal()
	own, err := e.AddCredential([]byte("e1"), "e1")
	ok(t, err)
	ok(t, e.Acknowledge(own.Account[0].Ref()))
	out, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	w.store(out)
	err = e.Sync(w.served())
	is(t, err, logs.ErrFork)
	_, err = e.ResolveFork(ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: codes[0],
		Envelopes: w.envs, Personal: personal})
	ok(t, err)
	if e.Forked() {
		t.Fatal("resolved")
	}
	ok(t, e.Discard())
	if !e.Forked() || e.Log().Head() != own.Account[0].Ref() || e.AKEpoch() != 0 {
		t.Fatal("not back in the forked state")
	}
	// Writes stay stopped; accepting a served resolution lifts the stop (FR-5).
	_, err = e.AddCredential([]byte("x"), "x")
	is(t, err, logs.ErrFork)
	out, err = d.ResolveFork(ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: codes[1],
		Envelopes: w.envs, Personal: personal})
	ok(t, err)
	w.store(out)
	is(t, e.Sync(w.served()), logs.ErrFork)
	_, err = e.AcceptResolution(w.served())
	ok(t, err)
	if e.Forked() {
		t.Fatal("switch")
	}
}

// TestCompletePersonalRotation (RB-6): the account-log rotate was acknowledged, its personal-vault rotate was lost.
func TestCompletePersonalRotation(t *testing.T) {
	w, d := newWorld(t)
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	out.Vault = nil
	w.store(out)
	err = d.Sync(w.served())
	ok(t, err)
	// The personal vault waits for its anchor (AN-1): the rotate by the new identity is missing.
	lagging := w.personalPending()
	_, err = d.Rotate(logs.ReasonScheduled, lagging)
	is(t, err, ErrPersonalVault) // one epoch behind the account's personal epoch
	pv, _ := d.Log().PersonalVault()
	empty, _ := logs.ReplayVault(pv, logs.NewDirectory(), nil)
	_, err = d.CompletePersonalRotation(empty)
	is(t, err, ErrPersonalVault)
	_, err = d.CompletePersonalRotation(otherVault(t))
	is(t, err, ErrPersonalVault)
	_, err = d.CompletePersonalRotation(nil)
	is(t, err, ErrPersonalVault)
	id := d.identity
	d.identity = nil
	_, err = d.CompletePersonalRotation(lagging)
	is(t, err, ErrState)
	d.identity = id
	d.status = StatusUnconfirmed
	_, err = d.CompletePersonalRotation(lagging)
	is(t, err, logs.ErrUnconfirmed)
	d.status = StatusConfirmed
	out, err = d.CompletePersonalRotation(lagging)
	ok(t, err)
	w.store(out)
	v := w.personal()
	if v.Epoch() != 1 {
		t.Fatal("personal epoch")
	}
	_, err = d.OpenKeyring(v, 1, out.Blobs[0].Bytes)
	ok(t, err)
	_, err = d.CompletePersonalRotation(v)
	is(t, err, ErrPersonalVault) // nothing missing any more
	// Once more, for a personal vault that was rotated before: its last rotate, by the replaced identity, waits too.
	out, err = d.Rotate(logs.ReasonScheduled, v)
	ok(t, err)
	out.Vault = nil
	w.store(out)
	ok(t, d.Sync(w.served()))
	out, err = d.CompletePersonalRotation(w.personalPending())
	ok(t, err)
	w.store(out)
	if v = w.personal(); v.Epoch() != 2 {
		t.Fatalf("personal epoch %d", v.Epoch())
	}
	_, err = d.OpenKeyring(v, 2, out.Blobs[0].Bytes)
	ok(t, err)
}

func TestSavedRoundTrip(t *testing.T) {
	w, d := newWorld(t)
	n, err := StartPairing(w.account, opts("n"))
	ok(t, err)
	u, mac := n.Upload()
	_, err = d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	n2, err := StartPairing(w.account, opts("n2"))
	ok(t, err)
	u2, mac2 := n2.Upload()
	_, err = d.ReceivePairing(n2.Code(), u2, mac2)
	ok(t, err)
	s := d.Saved()
	if len(s.Used) != 2 || compareID(s.Used[0], s.Used[1]) >= 0 {
		t.Fatal("used")
	}
	got, err := DecodeSaved(s.Encode())
	ok(t, err)
	if !bytes.Equal(got.Encode(), s.Encode()) {
		t.Fatal("round trip")
	}
	r, err := Restore(d.Log(), got, opts("laptop"))
	ok(t, err)
	if r.Kid() != d.Kid() || !bytes.Equal(r.AK(), d.AK()) || r.Status() != d.Status() || r.Joined() != d.Joined() {
		t.Fatal("restored")
	}
	_, err = r.ReceivePairing(n.Code(), u, mac)
	is(t, err, ErrPairing) // PR-5: the used pairing id survives
	ok(t, w.loadIdentity(r))
	_, err = r.AddCredential([]byte("c"), "c")
	ok(t, err)
	// A nil Used encodes as an empty list.
	s.Used = nil
	got, err = DecodeSaved(s.Encode())
	ok(t, err)
	if got.Used == nil {
		t.Fatal("used")
	}
	// Recovery marker and CF-5 flag.
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	rd, out, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: codes[0]}, opts("r"))
	ok(t, err)
	w.store(out)
	ok(t, rd.ConfirmByHistory(rd.Log().Head()))
	got, err = DecodeSaved(rd.Saved().Encode())
	ok(t, err)
	r, err = Restore(rd.Log(), got, opts("r"))
	ok(t, err)
	if r.recovery == nil || *r.recovery != *rd.recovery || !r.ConfirmedByHistory() || r.Joined() != JoinedRecovery {
		t.Fatal("recovery")
	}
}

func TestDecodeSavedRejects(t *testing.T) {
	_, d := newWorld(t)
	good := d.Saved()
	wire := func(f func(*savedWire)) []byte {
		x := savedWire{V: savedVersion, Authority: good.Authority, Status: good.Status, Joined: good.Joined,
			Used: []logs.ID{}, AuthorityWrap: good.Local.AuthorityWrap, AKWrap: good.Local.AKWrap}
		f(&x)
		return mustCBOR(x)
	}
	many := make([]logs.ID, MaxUsed+1)
	for i := range many {
		many[i] = logs.ID{byte(i >> 8), byte(i)}
	}
	for name, b := range map[string][]byte{
		"too-large":  make([]byte, MaxSaved+1),
		"not-cbor":   {0xff},
		"version":    wire(func(x *savedWire) { x.V = 2 }),
		"status":     wire(func(x *savedWire) { x.Status = "maybe" }),
		"joined":     wire(func(x *savedWire) { x.Joined = "security-key" }),
		"used-null":  wire(func(x *savedWire) { x.Used = nil }),
		"used-many":  wire(func(x *savedWire) { x.Used = many }),
		"used-order": wire(func(x *savedWire) { x.Used = []logs.ID{{2}, {1}} }),
		"used-dup":   wire(func(x *savedWire) { x.Used = []logs.ID{{1}, {1}} }),
	} {
		if _, err := DecodeSaved(b); !errors.Is(err, ErrSaved) {
			t.Fatal(name, err)
		}
	}
	if _, err := DecodeSaved(wire(func(x *savedWire) { x.Used = many[:MaxUsed] })); err != nil {
		t.Fatal("MaxUsed ids", err)
	}
}

func TestRestoreRejects(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	l := d.Log()
	acct := l.Account()
	kek := opts("x").kek(d.Authority())
	good := d.Saved()
	mod := func(f func(*Saved)) *Saved {
		s := *good
		f(&s)
		return &s
	}
	pkKeys := deriveKeys(prf(1), pk[:])
	fake := logs.NewID()
	other, od := newWorld(t)
	_ = other
	for name, tc := range map[string]struct {
		s     *Saved
		cause error
	}{
		"status":         {mod(func(s *Saved) { s.Status = "x" }), nil},
		"joined":         {mod(func(s *Saved) { s.Joined = "x" }), nil},
		"authority-wrap": {mod(func(s *Saved) { s.Local.AuthorityWrap = []byte("x") }), crypto.ErrAuth},
		"seed-size": {mod(func(s *Saved) {
			s.Local.AuthorityWrap = wrapSeed(kek, "authority", authorityAD{s.Authority}, prf(1))
		}), nil},
		"other-account": {od.Saved(), nil},
		"other-id": {mod(func(s *Saved) {
			s.Authority = fake
			s.Local.AuthorityWrap = wrapSeed(opts("x").kek(fake), "authority", authorityAD{fake}, d.keys.Seed())
		}), nil},
		"passkey": {mod(func(s *Saved) {
			s.Authority = pk
			s.Local.AuthorityWrap = wrapSeed(opts("x").kek(pk), "authority", authorityAD{pk}, pkKeys.Seed())
		}), nil},
		"ak-wrap":  {mod(func(s *Saved) { s.Local.AKWrap = []byte("x") }), crypto.ErrAuth},
		"ak-epoch": {mod(func(s *Saved) { s.Local.AKEpoch = 1 }), crypto.ErrAuth},
		"ak-commit": {mod(func(s *Saved) {
			s.Local.AKWrap = wrapKey(kek, "ak", nameAD{acct, s.Authority, 0}, prf(3))
		}), ErrAK},
		"ak-beyond": {mod(func(s *Saved) {
			s.Local.AKEpoch = 5
			s.Local.AKWrap = wrapKey(kek, "ak", nameAD{acct, s.Authority, 5}, d.ak)
		}), ErrAK},
	} {
		_, err := Restore(l, tc.s, opts("x"))
		if !errors.Is(err, ErrSaved) {
			t.Fatal(name, err)
		}
		if tc.cause != nil && !errors.Is(err, tc.cause) {
			t.Fatal(name, err)
		}
	}
	bad := opts("x")
	bad.Platform = []byte{1}
	_, err = Restore(l, good, bad)
	is(t, err, ErrOptions)
	// A removed device authority.
	e := pairWith(t, w, d, "e")
	saved := e.Saved()
	out, err = d.RemoveAndRotate(logs.ReasonRemoval, w.personal(), e.Authority())
	ok(t, err)
	w.store(out)
	l2, err := logs.ReplayAccount(w.account, w.served())
	ok(t, err)
	_, err = Restore(l2, saved, opts("e"))
	is(t, err, ErrSaved)
}

// TestRendezvousIDs: the exported derivations equal the ids the pairing and confirmation sessions use (PR-7).
func TestRendezvousIDs(t *testing.T) {
	w, d := newWorld(t)
	n, err := StartPairing(w.account, opts("n"))
	ok(t, err)
	pid, err := PairingID(n.Code())
	ok(t, err)
	if pid != n.PairingID() {
		t.Fatal("pid")
	}
	_, err = PairingID("not a code")
	is(t, err, crypto.ErrCodeFormat)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("c"), true, "k")
	ok(t, err)
	w.store(out)
	u, _, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(1)}, opts("u"))
	ok(t, err)
	s, err := u.StartConfirmation()
	ok(t, err)
	cid, err := ConfirmationID(s.Code())
	ok(t, err)
	if cid != s.ID() || cid == pid {
		t.Fatal("cid")
	}
	_, err = ConfirmationID("bad")
	is(t, err, crypto.ErrCodeFormat)
}

// TestSyncFromInsidePending (RB-2): a caller that fetches the log from its own length serves entries that start inside the
// pending entries (core/sync does).
func TestSyncFromInsidePending(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	base := d.Log().Len()
	_, out, err := d.AddRecoveryCodes() // seqs base … base+7
	ok(t, err)
	err = d.Sync(nil) // nothing served: cannot tell a failed upload from a lost race
	is(t, err, ErrUnacknowledged)
	w.entries = append(w.entries, out.Account[:3]...)
	err = d.Sync(w.served()[base+1:]) // starts at the second own entry: the server holds the first
	ok(t, err)
	if len(d.Pending()) != 5 {
		t.Fatal("pending", len(d.Pending()))
	}
	w.entries = append(w.entries, out.Account[3:]...)
	err = d.Sync(w.served()[base+7:])
	ok(t, err)
	if len(d.Pending()) != 0 {
		t.Fatal("acknowledged")
	}
	// Lost race seen from inside: two own pending entries, the server holds e's entries at both seqs.
	err = e.Sync(w.served())
	ok(t, err)
	at := d.Log().Len()
	_, err = d.AddCredential([]byte("d1"), "d1")
	ok(t, err)
	_, err = d.AddCredential([]byte("d2"), "d2")
	ok(t, err)
	for _, c := range []string{"e1", "e2", "e3"} {
		out, err := e.AddCredential([]byte(c), c)
		ok(t, err)
		w.store(out)
	}
	err = d.Sync(w.served()[at+1:])
	is(t, err, ErrUnacknowledged)
	err = d.Sync(w.served()[at+2:]) // beyond the own log: a gap
	is(t, err, logs.ErrChain)
	ok(t, d.Discard())
	err = d.Sync(w.served())
	ok(t, err)
}

// TestRestoreUnconfirmed: an unconfirmed passkey device keeps its status and how it joined.
func TestRestoreUnconfirmed(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("c"), true, "k")
	ok(t, err)
	w.store(out)
	u, out, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(1)}, opts("u"))
	ok(t, err)
	w.store(out)
	s, err := DecodeSaved(u.Saved().Encode())
	ok(t, err)
	r, err := Restore(u.Log(), s, opts("u"))
	ok(t, err)
	if r.Status() != StatusUnconfirmed || r.Joined() != JoinedPasskey {
		t.Fatal("restored state")
	}
	_, err = r.AddCredential([]byte("x"), "x")
	is(t, err, logs.ErrUnconfirmed)
}

// TestSignInAccessors: the keys and ids a new device and a recovering device sign in with (05 §17 SV-2).
func TestSignInAccessors(t *testing.T) {
	w, d := newWorld(t)
	n, err := StartPairing(w.account, opts("n"))
	ok(t, err)
	u, mac := n.Upload()
	req, err := d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, out, err := d.ApprovePairing(req, nil)
	ok(t, err)
	w.store(out)
	e, _, err := n.Finish(*resp, w.served())
	ok(t, err)
	if n.Authority() != e.Authority() || n.Signer().Kid() != e.Keys().Kid() {
		t.Fatal("new device signer")
	}
	if _, ok := e.RecoveryAuthority(); ok || e.RecoverySigner() != nil {
		t.Fatal("not a recovery device")
	}
	err = d.Sync(w.served())
	ok(t, err)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	r, out, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: codes[2]}, opts("r"))
	ok(t, err)
	w.store(out)
	id, has := r.RecoveryAuthority()
	ra, _ := r.Log().Authority(id)
	if !has || ra.Kind != logs.AuthorityRecovery || r.RecoverySigner().Kid() != ra.Kid() {
		t.Fatal("recovery signer")
	}
	// Restored: the id survives, the keys do not.
	s, err := DecodeSaved(r.Saved().Encode())
	ok(t, err)
	rr, err := Restore(r.Log(), s, opts("r"))
	ok(t, err)
	if got, has := rr.RecoveryAuthority(); !has || got != id || rr.RecoverySigner() != nil {
		t.Fatal("restored recovery")
	}
	ok(t, r.ConfirmByHistory(r.Log().Head()))
	out, err = r.CompleteRecovery(w.personal())
	ok(t, err)
	w.store(out)
	if _, has := r.RecoveryAuthority(); has || r.RecoverySigner() != nil {
		t.Fatal("recovery completed")
	}
}

// TestAcceptResolutionDistrust (security review, rule 4): e removed p on a branch the server later abandons; after
// e's user accepts the resolution, p is active on the accepted branch, but e never seals an AK to it again, also
// after a restart (Saved.Distrust).
func TestAcceptResolutionDistrust(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	p := pairWith(t, w, d, "p")
	ok(t, e.Sync(w.served()))
	personal := w.personal()
	own, err := e.RemoveAndRotate(logs.ReasonRemoval, personal, p.Authority())
	ok(t, err)
	ok(t, e.Acknowledge(e.Log().Head())) // acknowledged, then the server serves another branch
	out, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	w.store(out)
	is(t, e.Sync(w.served()), logs.ErrFork)
	// e resolving with a code itself (keeping the server's branch) distrusts p as well; the upload fails.
	_, err = e.ResolveFork(ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: codes[1],
		Envelopes: w.envs, Personal: w.personal()})
	ok(t, err)
	if len(e.Saved().Distrust) != 1 {
		t.Fatal("ResolveFork did not distrust p")
	}
	ok(t, e.Discard())
	// Formal finding F3: d resolves keeping the server's branch, on which p was never removed. A resolution that
	// does not carry e's removal of p over is refused by e (FR-5 vi).
	keep, keepEnvs := w.served(), w.envs
	bad, err := d.ResolveFork(ResolveParams{Keep: keep, Abandon: own.Account[0].Ref(), Code: codes[0],
		Envelopes: keepEnvs, Personal: w.personal()})
	ok(t, err)
	_, err = e.AcceptResolution(slices.Concat(keep, bad.Account))
	is(t, err, logs.ErrFork)
	ok(t, d.Discard())
	// With e's branch as served to it (05 §5 step 4), d removes p as well; e accepts.
	abandoned := slices.Concat(keep[:own.Account[0].Seq], own.Account)
	out, err = d.ResolveFork(ResolveParams{Keep: keep, Abandon: own.Account[0].Ref(), Code: codes[0],
		Envelopes: keepEnvs, Personal: w.personal(), Abandoned: abandoned})
	ok(t, err)
	w.store(out)
	_, err = e.AcceptResolution(w.served())
	ok(t, err)
	if _, active := e.Log().ActiveByKid(p.Kid()); active {
		t.Fatal("p is active on the accepted branch")
	}
	// An AK delivered by a distrusted authority is not adopted.
	e.distrust[d.Kid()] = true
	_, err = e.AdoptRotation(w.envs)
	is(t, err, logs.ErrEnvelope)
	delete(e.distrust, d.Kid())
	_, err = e.AdoptRotation(w.envs)
	ok(t, err)
	saved := e.Saved()
	if len(saved.Distrust) != 1 || saved.Distrust[0] != p.Kid() {
		t.Fatalf("distrust %v", saved.Distrust)
	}
	back, err := DecodeSaved(saved.Encode())
	ok(t, err)
	r, err := Restore(e.Log(), back, opts("e"))
	ok(t, err)
	for _, dev := range []*Device{e, r} {
		rot, err := dev.Rotate(logs.ReasonScheduled, w.personal())
		ok(t, err)
		for _, env := range rot.Envelopes {
			if env.Recipient == p.Kid() {
				t.Fatal("AK sealed to an authority removed on the abandoned branch")
			}
		}
		ok(t, dev.Discard())
	}

	// p's kid re-added under a new id by d (AL-2 allows it, p is not active): e syncs it, never seals an AK to it,
	// and refuses entries p signs (distrust applies to validation, formal finding F3).
	rec := logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(p.Keys().Bundle()),
		Name: encryptName(d.ak, d.log.Account(), logs.ID{}, d.log.Epoch().Epoch, "p again"), Storage: logs.StorageHardware}
	b := newBuilder(d.log, 0)
	b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: rec}, d.keys)
	ok(t, d.commit(b.out))
	w.entries = append(w.entries, b.out...)
	ok(t, e.Sync(w.served()))
	rot, err := e.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	for _, env := range rot.Envelopes {
		if env.Recipient == p.Kid() {
			t.Fatal("AK sealed to a distrusted, re-added authority")
		}
	}
	ok(t, e.Discard())
	b = newBuilder(d.log, 0)
	b.add(logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("p"), Name: encryptName(d.ak,
		d.log.Account(), logs.ID{}, 0, "x")}, p.keys)
	ok(t, d.commit(b.out))
	w.entries = append(w.entries, b.out...)
	is(t, e.Sync(w.served()), logs.ErrUnauthorised)
}

// TestCarryRemovals: the removals a resolution carries over skip the resolving device, the signing recovery
// authority, authorities not active on the kept branch and duplicates.
func TestCarryRemovals(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	l := d.Log()
	var rk crypto.Kid
	for _, a := range l.Authorities() {
		if a.Kind == logs.AuthorityRecovery {
			rk = a.Kid()
			break
		}
	}
	ea, _ := l.ActiveByKid(e.Kid())
	got := carryRemovals(l, []logs.ID{ea.ID}, []crypto.Kid{d.Kid(), rk, e.Kid(), {9}}, d.Kid(), rk)
	if len(got) != 1 || got[0] != ea.ID {
		t.Fatalf("carried %v", got)
	}
	got = carryRemovals(l, nil, []crypto.Kid{e.Kid()}, d.Kid(), rk)
	if len(got) != 1 || got[0] != ea.ID {
		t.Fatalf("carried %v", got)
	}
	// ResolveFork refuses an abandoned branch that does not validate.
	_, err = d.ResolveFork(ResolveParams{Keep: w.served(), Abandon: logs.LogRef{Seq: 1}, Code: codes[0],
		Envelopes: w.envs, Personal: w.personal(), Abandoned: w.served()[1:]})
	is(t, err, logs.ErrChain)
}

// TestOI35Accessors: the per-authority device KEK (02 §7), the per-epoch AK accessor, AKCurrent and the keyring-wrap
// builder (TK-2), and the bounds of Saved.Distrust.
func TestOI35Accessors(t *testing.T) {
	_, err := DeviceKEK([]byte{1}, logs.ID{1})
	is(t, err, ErrOptions)
	k1, err := DeviceKEK(opts("x").Platform, logs.ID{1})
	ok(t, err)
	k2, _ := DeviceKEK(opts("x").Platform, logs.ID{2})
	if bytes.Equal(k1, k2) || len(k1) != crypto.KeySize {
		t.Fatal("KEK not per authority")
	}

	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	ak0, held := d.AKOf(0)
	if !held || !bytes.Equal(ak0, d.AK()) || !d.AKCurrent() {
		t.Fatal("AKOf(0)")
	}
	if _, held := d.AKOf(1); held {
		t.Fatal("AKOf(1) before a rotation")
	}
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	if got, held := d.AKOf(0); !held || !bytes.Equal(got, ak0) {
		t.Fatal("older AK after the own rotation")
	}
	ok(t, e.Sync(w.served()))
	if e.AKCurrent() {
		t.Fatal("AKCurrent after another device rotated")
	}

	// KeyringWrap: only writable devices, only TKs that match tk_commit.
	v := w.personal()
	tk := bytes.Repeat([]byte{9}, 32)
	_, err = e.KeyringWrap(v, 0, tk)
	is(t, err, ErrAKOutdated)
	_, err = d.KeyringWrap(v, 0, tk)
	is(t, err, logs.ErrTKCommit)
	tk0, err := d.OpenKeyring(v, 0, w.kinds[BlobKeyring][0])
	ok(t, err)
	b, err := d.KeyringWrap(v, 0, tk0)
	ok(t, err)
	if b.Kind != BlobKeyring || b.Epoch != 0 || b.Vault != v.Vault() || b.Ref != logs.HashOf(b.Bytes) {
		t.Fatalf("blob %+v", b)
	}
	got, err := d.OpenKeyring(v, 0, b.Bytes)
	ok(t, err)
	if !bytes.Equal(got, tk0) {
		t.Fatal("wrap does not open to the TK")
	}

	// Saved.Distrust: sorted, unique, bounded.
	s := d.Saved()
	s.Distrust = []crypto.Kid{{1}, {2}}
	back, err := DecodeSaved(s.Encode())
	ok(t, err)
	if len(back.Distrust) != 2 {
		t.Fatal("distrust round trip")
	}
	s.Distrust = []crypto.Kid{{2}, {1}}
	_, err = DecodeSaved(s.Encode())
	is(t, err, ErrSaved)
	s.Distrust = []crypto.Kid{{1}, {1}}
	_, err = DecodeSaved(s.Encode())
	is(t, err, ErrSaved)
	s.Distrust = make([]crypto.Kid, MaxDistrust)
	for i := range s.Distrust {
		s.Distrust[i][0], s.Distrust[i][1] = byte(i>>8), byte(i)
	}
	_, err = DecodeSaved(s.Encode())
	ok(t, err)
	s.Distrust = make([]crypto.Kid, MaxDistrust+1)
	for i := range s.Distrust {
		s.Distrust[i][0], s.Distrust[i][1] = byte(i>>8), byte(i)
	}
	_, err = DecodeSaved(s.Encode())
	is(t, err, ErrSaved)
}
