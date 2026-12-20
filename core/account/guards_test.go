package account

import (
	"bytes"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// bare requires err to be exactly the sentinel, without a wrapped cause: the guard under test rejected the input,
// not a later check whose error would wrap the cause.
func bare(t *testing.T, err, sentinel error) {
	t.Helper()
	if err != sentinel {
		t.Fatalf("got %v, want exactly %v", err, sentinel)
	}
}

// TestMessageGuards: the code, size and decoding guards of the pairing and confirmation messages reject before
// anything else looks at the input. Every input carries a valid MAC, so only the guard under test can reject it.
func TestMessageGuards(t *testing.T) {
	_, d := newWorld(t)
	// An unparsable code keeps the parser's cause.
	_, err := d.ReceivePairing("garbage", nil, nil)
	is(t, err, ErrPairing)
	is(t, err, crypto.ErrCodeFormat)
	_, err = d.ReceiveConfirmation("garbage", nil, nil)
	is(t, err, ErrConfirm)
	is(t, err, crypto.ErrCodeFormat)
	// Oversized U and Q with a valid MAC: rejected by the size limit, not by the decoder.
	code := crypto.GenerateCode()
	kp, _ := deriveCode(code, "pairing")
	big := make([]byte, MaxUpload+1)
	_, err = d.ReceivePairing(must(crypto.FormatCode(code)), big, must(crypto.MAC(kp, "pairing-upload", big)))
	bare(t, err, ErrPairing)
	code = crypto.GenerateCode()
	kc, _ := deriveCode(code, "confirm")
	_, err = d.ReceiveConfirmation(must(crypto.FormatCode(code)), big, must(crypto.MAC(kc, "confirm-request", big)))
	bare(t, err, ErrConfirm)
	// A handover one byte over the limit that is canonical CBOR: rejected by the limit.
	h := mustCBOR(make([]byte, MaxHandover-2))
	if len(h) != MaxHandover+1 {
		t.Fatal(len(h))
	}
	bare(t, checkHandover(h), ErrOptions)
	// envelopeSender: an oversized envelope with a decodable header, and undecodable bytes.
	env := mustCBOR(envHeader{Sender: d.Kid(), Ct: make([]byte, crypto.MaxEnvelopeSize)})
	if _, ok := envelopeSender(env); ok {
		t.Fatal("oversized envelope accepted")
	}
	if _, ok := envelopeSender(env[:len(env)-1]); ok {
		t.Fatal("truncated envelope accepted")
	}
}

// TestPairingFinishGuards: every PR-2/PR-3 check of NewDevice.Finish is the one that rejects (the response is
// otherwise valid), including attacks a malicious E can mount with K_p (the MAC is valid): N's bundle under another
// authority id, a head after N's add-authority (a rotate that also delivers an AK to N) and a head before it (an
// earlier add of the same kid under a removed id).
func TestPairingFinishGuards(t *testing.T) {
	w, e := newWorld(t)
	request := func() (*NewDevice, *PairingRequest) {
		n, err := StartPairing(w.account, opts("tablet"))
		ok(t, err)
		u, mac := n.Upload()
		req, err := e.ReceivePairing(n.Code(), u, mac)
		ok(t, err)
		return n, req
	}
	approve := func(req *PairingRequest) *PairingResponse {
		resp, out, err := e.ApprovePairing(req, nil)
		ok(t, err)
		w.store(out)
		return resp
	}
	remac := func(n *NewDevice, r *PairingResponse) {
		sender, _ := envelopeSender(r.Envelope)
		r.MAC = must(crypto.MAC(n.kp, "pairing-confirm", mustCBOR(pairingConfirm{Pairing: n.pid, Account: n.account,
			Authority: n.authority, Bundle: n.keys.Kid(), Sender: sender, Head: r.Head, Envelope: logs.HashOf(r.Envelope)})))
	}
	n, req := request()
	first := approve(req)
	served := w.served()

	// The response's envelope does not decode: rejected before the MAC check.
	r := *first
	r.Envelope = []byte{0xff}
	_, _, err := n.Finish(r, served)
	bare(t, err, ErrPairing)
	r.Envelope = mustCBOR(envHeader{Sender: e.Kid(), Ct: make([]byte, crypto.MaxEnvelopeSize)})
	_, _, err = n.Finish(r, served)
	bare(t, err, ErrPairing)
	// Only the MAC is wrong.
	r = *first
	r.MAC = append([]byte{}, r.MAC...)
	r.MAC[0] ^= 1
	_, _, err = n.Finish(r, served)
	is(t, err, crypto.ErrAuth)
	// The served log does not replay, or ends before the head.
	_, _, err = n.Finish(*first, served[1:])
	is(t, err, logs.ErrChain)
	_, _, err = n.Finish(*first, served[:len(served)-1])
	is(t, err, logs.ErrRollback)

	// Malicious E: N's bundle registered under another authority id. The envelope opens for N (the entry at head
	// adds N's bundle), only PR-3 (N's own authority id) rejects it.
	n, req = request()
	req.up.Authority = logs.NewID()
	resp := approve(req)
	remac(n, resp)
	_, _, err = n.Finish(*resp, w.served())
	bare(t, err, ErrPairing)

	// Malicious E: head names E's rotate after N's add-authority, with a pairing envelope for that rotate under the
	// new AK (OpenAK accepts it: N is active there and E signed it).
	n, req = request()
	resp = approve(req)
	rot, err := e.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(rot)
	r = *resp
	r.Head = rot.Account[len(rot.Account)-1].Ref()
	r.Envelope = sealAK(w.account, e.keys, n.keys.Bundle(), r.Head.Hash, &n.pid, logs.AKPayload{AK: e.AK()}).Bytes
	remac(n, &r)
	_, _, err = n.Finish(r, w.served())
	bare(t, err, ErrPairing)

	// Malicious E: N's bundle first added under an id X, X removed (with rotation), then N's real add-authority;
	// head and envelope name X's add-authority (OpenAK accepts it with the AK of epoch 1, now stale).
	n, req = request()
	fake := *req
	fake.up.Authority = logs.NewID()
	respX := approve(&fake)
	rm, err := e.RemoveAndRotate(logs.ReasonRemoval, w.personal(), fake.up.Authority)
	ok(t, err)
	w.store(rm)
	_ = approve(req)
	r = *respX
	remac(n, &r)
	_, _, err = n.Finish(r, w.served())
	bare(t, err, ErrPairing)
}

// TestOptionsGuards: a platform secret longer than the minimum is valid, and the clock sets entry times.
func TestOptionsGuards(t *testing.T) {
	o := opts("x")
	o.Platform = bytes.Repeat([]byte{7}, MinPlatformSecret+1)
	ok(t, o.check())
	_, err := DeviceKEK(o.Platform, logs.ID{1})
	ok(t, err)
	_, out, err := Create(opts("x"))
	ok(t, err)
	if out.Account[0].Time != 1700000000 || out.Vault[0].Time != 1700000000 {
		t.Fatal("entry time")
	}
	o = opts("x")
	o.Now = nil
	if o.now() != 0 {
		t.Fatal("nil clock")
	}
}

// TestSyncGuards: Sync without pending entries reports a rollback for an empty served log (not a lost race),
// acknowledges synced entries, and refuses entries of a distrusted authority only beyond the acknowledged copy.
func TestSyncGuards(t *testing.T) {
	w, d := newWorld(t)
	ok(t, d.Acknowledge(d.Log().Head()))
	is(t, d.Sync(nil), logs.ErrRollback)
	e := pairWith(t, w, d, "e")
	f := pairWith(t, w, d, "f")
	ok(t, e.Sync(w.served()))
	if len(d.Pending()) != 0 || d.base != nil {
		t.Fatal("pending after pairing")
	}
	out, err := e.AddCredential([]byte("e"), "e")
	ok(t, err)
	w.store(out)
	ok(t, d.Sync(w.served()))
	if len(d.Pending()) != 0 {
		t.Fatal("synced entries not acknowledged")
	}
	// Discard leaves nothing pending: an empty served log is again a rollback.
	_, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	ok(t, d.Discard())
	is(t, d.Sync(nil), logs.ErrRollback)
	// e signed acknowledged entries; distrusting it refuses only new ones.
	d.distrust[e.Kid()] = true
	ok(t, d.Sync(w.served()))
	// The first new entry (at the acknowledged position) is signed by e, the next by the distrusted f.
	ok(t, e.Sync(w.served()))
	out, err = e.AddCredential([]byte("e2"), "e2")
	ok(t, err)
	w.store(out)
	ok(t, f.Sync(w.served()))
	out, err = f.AddCredential([]byte("f"), "f")
	ok(t, err)
	w.store(out)
	delete(d.distrust, e.Kid())
	d.distrust[f.Kid()] = true
	is(t, d.Sync(w.served()), logs.ErrUnauthorised)
}

// TestDiscardPartialResolution: a fork resolution of which the server acknowledged only a part is discarded as a
// whole (back to the forked state, 05 §18), and Discard leaves nothing to discard again.
func TestDiscardPartialResolution(t *testing.T) {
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
	is(t, e.Sync(w.served()), logs.ErrFork)
	res, err := e.ResolveFork(ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: codes[0],
		Envelopes: w.envs, Personal: personal})
	ok(t, err)
	ok(t, e.Acknowledge(res.Account[0].Ref())) // the resolve-fork reached the server, the rotate did not
	ok(t, e.Discard())
	if !e.Forked() || e.Log().Head() != own.Account[0].Ref() || e.AKEpoch() != 0 || len(e.Pending()) != 0 {
		t.Fatal("partially acknowledged resolution not discarded as a whole")
	}
}

// TestDiscardKeepsAcknowledgedRotation: two pending own rotations, the first acknowledged, then Discard: the log
// keeps epoch 1, the device returns to AK_0 and still holds AK_1 from its history.
func TestDiscardKeepsAcknowledgedRotation(t *testing.T) {
	_, d := newWorld(t)
	ok(t, d.Acknowledge(d.Log().Head()))
	acct := d.Log().Account()
	ak0, ak1, ak2 := d.AK(), prf(21), prf(22)
	rotateWith(t, d, wrapKey(ak1, "ak-prev", akPrevAD{acct, 0}, ak0), ak1)
	first := d.Log().Head()
	rotateWith(t, d, wrapKey(ak2, "ak-prev", akPrevAD{acct, 1}, ak1), ak2)
	ok(t, d.Acknowledge(first))
	ok(t, d.Discard())
	if d.Log().Head() != first || d.AKEpoch() != 0 {
		t.Fatal("discard")
	}
	got, held := d.AKOf(1)
	if !held || !bytes.Equal(got, ak1) {
		t.Fatal("AK_1 from the history")
	}
}

// TestSetAKState: SetAK copies the key, keeps the identity for the same epoch and unloads it for another one.
func TestSetAKState(t *testing.T) {
	w, d := newWorld(t)
	e := pairWith(t, w, d, "e")
	id := d.Identity()
	ok(t, d.SetAK(0, d.AK())) // the same epoch and key: nothing changes
	if d.Identity() != id || id == nil {
		t.Fatal("identity unloaded for the same epoch")
	}
	ak0 := d.AK()
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	ok(t, e.Sync(w.served()))
	e.identity = id
	ak1 := d.AK()
	ok(t, e.SetAK(1, ak1))
	ak1[0] ^= 1 // the caller's slice is not kept
	if got, held := e.AKOf(1); !held || !bytes.Equal(got, d.AK()) {
		t.Fatal("SetAK kept the caller's slice")
	}
	if e.Identity() != nil {
		t.Fatal("identity kept for a newer epoch")
	}
	// An invalid current AK replaced by an older epoch: the identity is unloaded as well.
	e.ak = prf(2)
	e.identity = id
	ok(t, e.SetAK(0, ak0))
	if e.AKEpoch() != 0 || e.Identity() != nil {
		t.Fatal("identity kept after replacing an invalid current AK")
	}
}

// TestLoadAKChainBare: a missing held AK or a missing wrap stops the walk with ErrAK itself (no unwrap attempted).
func TestLoadAKChainBare(t *testing.T) {
	w, d := newWorld(t)
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	f := pairWith(t, w, d, "f")
	_, err = f.LoadAKChain(w.kinds[BlobIdentity])
	bare(t, err, ErrAK)
	f.ak = prf(1)
	_, err = f.LoadAKChain(w.kinds[BlobAKPrev])
	bare(t, err, ErrAK)
}

// TestUnwrapCauses: a wrap that does not open keeps crypto.ErrAuth in the chain (the seed is never decoded).
func TestUnwrapCauses(t *testing.T) {
	_, d := newWorld(t)
	err := d.LoadIdentity([]byte("not a wrap"))
	is(t, err, ErrIdentity)
	is(t, err, crypto.ErrAuth)
	_, err = d.IdentityOf(0, []byte("not a wrap"))
	is(t, err, ErrIdentity)
	is(t, err, crypto.ErrAuth)
	_, err = DecodeSaved([]byte{0xff})
	is(t, err, ErrSaved)
	if err == ErrSaved {
		t.Fatal("decoder cause dropped")
	}
}

// TestRotateRecipients: a rotation seals the new AK to every active authority except the device itself and the
// removed ones, and returns the new local wraps.
func TestRotateRecipients(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	f := pairWith(t, w, d, "f")
	pkKeys := must(crypto.DeriveAuthorityKeys(prf(1), pk[:]))
	out, err = d.RemoveAndRotate(logs.ReasonRemoval, w.personal(), f.Authority())
	ok(t, err)
	var got []crypto.Kid
	for _, env := range out.Envelopes {
		got = append(got, env.Recipient)
	}
	want := []crypto.Kid{pkKeys.Kid(), e.Kid()}
	slices.SortFunc(got, compareKid)
	slices.SortFunc(want, compareKid)
	if !slices.Equal(got, want) {
		t.Fatalf("recipients %v, want %v", got, want)
	}
	if out.Local == nil || out.Local.AKEpoch != 1 {
		t.Fatal("local wraps of the new epoch")
	}
}

// TestJoinKindGuards: a recovery code is no passkey and a passkey is no recovery code, even if one secret derives
// both (the binding tag covers the kind the record claims); PK-4 rejects a passkey record whose bundle is not the
// derived one although its binding tag matches.
func TestJoinKindGuards(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	code, err := crypto.ParseCode(codes[0])
	ok(t, err)
	_, _, err = UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs,
		Authority: w.recoveryID(d, 0), PRF: code}, opts("p"))
	bare(t, err, logs.ErrBinding)
	// A passkey whose PRF output equals a recovery code's secret.
	secret := crypto.GenerateCode()
	out, err = d.AddPasskey(secret, logs.NewID(), []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	_, _, err = Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs,
		Code: must(crypto.FormatCode(secret))}, opts("r"))
	bare(t, err, ErrCode)
	// A passkey record with another bundle but a binding tag under the PRF output.
	pk := logs.NewID()
	l := d.Log()
	synced := true
	out, err = d.addAuthorities([]boundRecord{{AuthorityRecord: logs.AuthorityRecord{ID: pk,
		Kind: logs.AuthorityPasskey, Bundle: logs.KeyOf(crypto.GenerateAuthorityKeys().Bundle()),
		Name: encryptName(d.ak, l.Account(), pk, 0, "k"), CredentialID: []byte("cred2"), Synced: &synced},
		kb: BindKey(prf(5), pk)}})
	ok(t, err)
	w.store(out)
	_, _, err = UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(5)}, opts("p"))
	bare(t, err, logs.ErrBinding)
}

// TestSavedDistrust: Saved lists the used pairing ids and the distrusted kids sorted (DecodeSaved requires it),
// Restore restores them.
func TestSavedDistrust(t *testing.T) {
	_, d := newWorld(t)
	for i := range 16 {
		d.distrust[crypto.Kid{byte(16 - i)}] = true
		d.used[logs.ID{byte(16 - i)}] = true
	}
	s, err := DecodeSaved(d.Saved().Encode())
	ok(t, err)
	r, err := Restore(d.Log(), s, opts("laptop"))
	ok(t, err)
	if len(r.distrust) != 16 || !r.distrust[crypto.Kid{1}] || len(r.used) != 16 {
		t.Fatal("distrust not restored")
	}
}

// TestRestoreIdentityGuards: saved states whose wraps are all consistent under the claimed authority id, but whose
// seed belongs to another authority (a device under another id, or a passkey), are refused by the id and kind
// checks alone.
func TestRestoreIdentityGuards(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	pkKeys := must(crypto.DeriveAuthorityKeys(prf(1), pk[:]))
	l := d.Log()
	claim := func(id logs.ID, seed crypto.Secret) *Saved {
		s := *d.Saved()
		kek := opts("x").kek(id)
		s.Authority = id
		s.Local.AuthorityWrap = wrapKey(kek, "authority", authorityAD{id}, seed)
		s.Local.AKWrap = wrapKey(kek, "ak", nameAD{l.Account(), id, 0}, d.ak)
		return &s
	}
	_, err = Restore(l, claim(d.Authority(), d.keys.Seed()), opts("x"))
	ok(t, err) // the construction itself is valid
	_, err = Restore(l, claim(logs.NewID(), d.keys.Seed()), opts("x"))
	bare(t, err, ErrSaved)
	_, err = Restore(l, claim(pk, pkKeys.Seed()), opts("x"))
	bare(t, err, ErrSaved)
}

// TestAcceptResolutionState: a device whose abandoned branch removed an authority and that has a pending rotation
// on it accepts the resolution: the removed authority is distrusted (by AcceptResolution alone), the keys from
// before the pending rotation are back, and nothing is left to discard.
func TestAcceptResolutionState(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	p := pairWith(t, w, d, "p")
	ok(t, e.Sync(w.served()))
	ok(t, w.loadIdentity(e))
	ak0, id0 := e.AK(), e.Identity()
	// e removes p on its branch (acknowledged, then withheld) and has a further rotation pending.
	own, err := e.RemoveAndRotate(logs.ReasonRemoval, w.personal(), p.Authority())
	ok(t, err)
	ok(t, e.Acknowledge(own.Account[0].Ref())) // only the removal reached the server
	out, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	w.store(out)
	abandoned := slices.Concat(w.served()[:own.Account[0].Seq], own.Account)
	out, err = d.ResolveFork(ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: codes[0],
		Envelopes: w.envs, Personal: w.personal(), Abandoned: abandoned})
	ok(t, err)
	w.store(out)
	is(t, e.Sync(w.served()), logs.ErrFork)
	if len(e.distrust) != 0 {
		t.Fatal("distrust before the switch")
	}
	_, err = e.AcceptResolution(w.served())
	ok(t, err)
	if !e.distrust[p.Kid()] {
		t.Fatal("p not distrusted after the switch")
	}
	if e.AKEpoch() != 0 || !bytes.Equal(e.AK(), ak0) || e.Identity() != id0 {
		t.Fatal("keys from before the pending rotation not restored")
	}
	is(t, e.Sync(nil), logs.ErrRollback) // nothing pending any more
	head := e.Log().Head()
	ok(t, e.Discard())
	if e.Log().Head() != head {
		t.Fatal("Discard after the switch")
	}
}

// TestResolveForkAddEnvelope: a device that is not active on the kept branch gets the AK envelope of its
// add-authority from the recovery authority, first in the output.
func TestResolveForkAddEnvelope(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	e := pairWith(t, w, d, "e")
	personal := w.personal()
	// x is paired on e's copy only.
	n, err := StartPairing(w.account, opts("x"))
	ok(t, err)
	u, mac := n.Upload()
	req, err := e.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, outE, err := e.ApprovePairing(req, nil)
	ok(t, err)
	ok(t, e.Acknowledge(outE.Account[0].Ref()))
	x, _, err := n.Finish(*resp, append(w.served(), roundTrip(t, outE.Account)...))
	ok(t, err)
	out, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	w.store(out)
	is(t, x.Sync(w.served()), logs.ErrFork)
	out, err = x.ResolveFork(ResolveParams{Keep: w.served(), Abandon: outE.Account[0].Ref(), Code: codes[0],
		Envelopes: w.envs, Personal: personal})
	ok(t, err)
	if len(out.Envelopes) == 0 || out.Envelopes[0].Entry != out.Account[0].Hash() || out.Envelopes[0].Recipient != x.Kid() {
		t.Fatal("add-authority envelope")
	}
	l, err := logs.ReplayAccount(w.account, append(w.served(), roundTrip(t, out.Account)...))
	ok(t, err)
	if _, _, err := l.OpenAK(x.keys, out.Account[0].Hash(), nil, out.Envelopes[0].Bytes); err != nil {
		t.Fatal(err)
	}
}

// TestBindCoversPosition (02 §3.4, AB-2): the binding tag names the position its add-authority entry extends,
// {seq − 1, prev}. A record whose tag was made for another position (another prev at the same seq, or another seq)
// is refused before any envelope is opened; with the tag for its own position it is accepted.
func TestBindCoversPosition(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   func(logs.LogRef) logs.LogRef
		want error
	}{
		{"own position", func(r logs.LogRef) logs.LogRef { return r }, nil},
		{"other prev", func(r logs.LogRef) logs.LogRef { r.Hash[0] ^= 1; return r }, logs.ErrBinding},
		{"other seq", func(r logs.LogRef) logs.LogRef { r.Seq++; return r }, logs.ErrBinding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, d := newWorld(t)
			secret, id := prf(9), logs.NewID()
			keys := must(crypto.DeriveAuthorityKeys(secret, id[:]))
			l := d.Log()
			b := newBuilder(l, d.opts.now())
			bind := BindTag(BindKey(secret, id), l.Account(), l.GenesisHash(), id, logs.AuthorityPasskey, tc.at(b.at()))
			synced := true
			rec := logs.AuthorityRecord{ID: id, Kind: logs.AuthorityPasskey, Bundle: logs.KeyOf(keys.Bundle()),
				Name: encryptName(d.ak, l.Account(), id, 0, "k"), Bind: &bind, CredentialID: []byte("c"), Synced: &synced}
			e := b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: rec}, d.keys)
			ok(t, d.commit(b.out))
			env := sealAK(l.Account(), d.keys, keys.Bundle(), e.Hash(), nil, logs.AKPayload{AK: d.ak})
			w.store(&Output{Account: b.out, Envelopes: []Envelope{env}})
			_, _, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: id,
				PRF: secret}, opts("p"))
			if tc.want == nil {
				ok(t, err)
				return
			}
			bare(t, err, tc.want)
		})
	}
}

// TestBindKeysWiped: addRecords wipes every K_bind once it has computed the tag (02 §3.4: K_bind is not kept; a
// writer that loses the append race runs the operation again).
func TestBindKeysWiped(t *testing.T) {
	_, d := newWorld(t)
	recs := d.recoveryRecords(NewRecoverySet())
	_, err := d.addAuthorities(recs)
	ok(t, err)
	for _, r := range recs {
		if !bytes.Equal(r.kb, make([]byte, len(r.kb))) || len(r.kb) != crypto.KeySize {
			t.Fatal("K_bind not wiped")
		}
	}
}

// TestRecoverySetBindPositions: the eight records of a recovery set are added by eight entries in a row; each tag
// names the position its own entry extends, so the logged AddedAt of every record is that entry's {seq − 1, prev},
// all different. (Recovery with codes of every index is covered by the recovery tests.)
func TestRecoverySetBindPositions(t *testing.T) {
	_, d := newWorld(t)
	_, out, err := d.AddRecoveryCodes()
	ok(t, err)
	l := d.Log()
	seen := map[logs.LogRef]bool{}
	for _, e := range out.Account {
		var body logs.AddAuthorityBody
		ok(t, cbor.Unmarshal(e.Body, &body))
		a, found := l.Authority(body.Authority.ID)
		if !found {
			t.Fatal("record not in the log")
		}
		want := logs.LogRef{Seq: e.Seq - 1, Hash: *e.Prev}
		if a.AddedAt != want || seen[want] {
			t.Fatalf("AddedAt %v, want %v", a.AddedAt, want)
		}
		seen[want] = true
	}
	if len(seen) != RecoverySetSize {
		t.Fatalf("%d positions", len(seen))
	}
}
