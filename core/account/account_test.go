package account

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

func TestOptions(t *testing.T) {
	bad := []Options{
		{Platform: []byte{1}, Storage: logs.StorageHardware},
		{Platform: bytes.Repeat([]byte{1}, 32), Storage: logs.StorageHardware, Name: strings.Repeat("x", MaxName+1)},
		{Platform: bytes.Repeat([]byte{1}, 32), Storage: "cloud"},
	}
	for _, o := range bad {
		if _, _, err := Create(o); err != ErrOptions {
			t.Fatal(err)
		}
		if _, err := StartPairing(logs.ID{}, o); err != ErrOptions {
			t.Fatal(err)
		}
		if _, _, err := UnlockWithPasskey(logs.ID{}, PasskeyUnlock{}, o); err != ErrOptions {
			t.Fatal(err)
		}
		if _, _, err := Recover(logs.ID{}, RecoveryParams{}, o); err != ErrOptions {
			t.Fatal(err)
		}
	}
	o := opts("x")
	o.Storage = logs.StorageSoftware
	o.Now = nil
	if o.check() != nil || o.now() != 0 {
		t.Fatal("software storage, nil clock")
	}
	if ErrPairing.Error() != "account: pairing failed" {
		t.Fatal("error text")
	}
}

func TestCreate(t *testing.T) {
	w, d := newWorld(t)
	if d.Joined() != JoinedGenesis || d.Status() != StatusConfirmed || d.Forked() || d.ConfirmedByHistory() {
		t.Fatal("state")
	}
	if d.Kid() != d.keys.Kid() || len(d.AK()) != 32 || d.Identity() == nil {
		t.Fatal("keys")
	}
	pv := w.personal()
	if pv.Kind() != logs.VaultPersonal {
		t.Fatal("personal vault")
	}
	// Keyring and identity wraps.
	var keyring, identity []byte
	for _, b := range w.blobsByKind(BlobKeyring) {
		keyring = b
	}
	for _, b := range w.blobsByKind(BlobIdentity) {
		identity = b
	}
	tk, err := d.OpenKeyring(pv, 0, keyring)
	ok(t, err)
	if len(tk) != 32 {
		t.Fatal("tk")
	}
	_, err = d.OpenKeyring(pv, 0, identity)
	is(t, err, crypto.ErrAuth)
	// A keyring wrap of a TK that does not match tk_commit (a wrap made by an AK holder for another TK).
	l := d.Log()
	pvid, _ := l.PersonalVault()
	forged := keyringBlob(d.ak, l.Account(), 0, pvid, 0, prf(5))
	_, err = d.OpenKeyring(pv, 0, forged.Bytes)
	is(t, err, logs.ErrTKCommit)
	ok(t, d.LoadIdentity(identity))
	is(t, d.LoadIdentity(keyring), ErrIdentity)
	// A wrap of a 32-byte value under the identity AD is not a seed.
	ep := l.Epoch()
	short := wrapKey(d.ak, "identity", identityAD{l.Account(), 0, ep.Identity.Kid()}, prf(1))
	is(t, d.LoadIdentity(short), ErrIdentity)
	// A valid seed of another identity under the right AD.
	other := wrapKey(d.ak, "identity", identityAD{l.Account(), 0, ep.Identity.Kid()}, crypto.GenerateAuthorityKeys().Seed())
	is(t, d.LoadIdentity(other), ErrIdentity)
	// Names.
	a, _ := l.Authority(d.Authority())
	name, err := DecryptName(d.ak, l.Account(), a, 0)
	ok(t, err)
	if name != "laptop" {
		t.Fatal(name)
	}
	_, err = DecryptName(d.ak, l.Account(), a, 1)
	is(t, err, crypto.ErrAuth)
	if len(PRFInput(logs.ID{1}, logs.ID{2})) != 15+32 {
		t.Fatal("prf input")
	}
	if d.LocalKeys().AKEpoch != 0 {
		t.Fatal("local")
	}
}

func (w *world) blobsByKind(kind string) [][]byte { return w.kinds[kind] }

func TestAddCredentialAndGates(t *testing.T) {
	w, d := newWorld(t)
	out, err := d.AddCredential([]byte("login-only"), "old key")
	ok(t, err)
	w.store(out)
	_, err = d.AddCredential([]byte("login-only"), "again")
	is(t, err, logs.ErrMalformed)
	_, err = d.AddPasskey(prf(1), logs.NewID(), nil, false, "no credential id")
	is(t, err, logs.ErrMalformed)
	_, err = d.AddPasskey(prf(1)[:8], logs.NewID(), []byte("c"), false, "short prf")
	is(t, err, crypto.ErrKeySize)
	// Pending rotation: only rotations.
	_, out, err = d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	r := w.recoveryID(d, 0)
	_, err = d.RemoveAndRotate(logs.ReasonRemoval, w.personal(), logs.ID{9})
	is(t, err, logs.ErrMalformed) // AL-4: unknown authority
	_, err = d.Rotate(logs.ReasonScheduled, nil)
	is(t, err, ErrPersonalVault)
	_, err = d.Rotate(logs.ReasonScheduled, otherVault(t))
	is(t, err, ErrPersonalVault)
	// Make a pending rotation by appending remove-authority alone (as a client that crashed before rotating).
	b := newBuilder(d.log, 0)
	b.add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: r}, d.keys)
	ok(t, d.commit(b.out))
	w.entries = append(w.entries, b.out...)
	_, err = d.AddCredential([]byte("x"), "x")
	is(t, err, logs.ErrPendingRotation)
	out, err = d.Rotate(logs.ReasonRemoval, w.personal())
	ok(t, err)
	w.store(out)
	if d.Log().PendingRotation() {
		t.Fatal("still pending")
	}
	if w.personal().Epoch() != 1 {
		t.Fatal("personal epoch")
	}
}

func otherVault(t *testing.T) *logs.VaultLog {
	w, _ := newWorld(t)
	return w.personal()
}

// recoveryID returns the id of the i-th recovery authority of the device's log.
func (w *world) recoveryID(d *Device, i int) logs.ID {
	for _, a := range d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery {
			if i == 0 {
				return a.ID
			}
			i--
		}
	}
	w.t.Fatal("no recovery authority")
	return logs.ID{}
}

func TestRecoveryCodesLimit(t *testing.T) {
	_, d := newWorld(t)
	var err error
	for range 8 {
		if _, _, err = d.AddRecoveryCodes(); err != nil {
			break
		}
	}
	is(t, err, logs.ErrMalformed) // AL-2: more than 64 active authorities
}

func TestUnlockWithPasskey(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	u := func(id logs.ID, secret crypto.Secret, served []*logs.Entry, envs Envelopes) error {
		_, _, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: served, Envelopes: envs, Authority: id, PRF: secret},
			opts("phone"))
		return err
	}
	is(t, u(pk, prf(1), w.served()[1:], w.envs), logs.ErrChain)
	is(t, u(logs.ID{1}, prf(1), w.served(), w.envs), logs.ErrBinding)    // unknown authority
	is(t, u(d.Authority(), prf(1), w.served(), w.envs), logs.ErrBinding) // not a passkey
	is(t, u(pk, prf(1)[:4], w.served(), w.envs), crypto.ErrKeySize)      // PRF too short
	is(t, u(pk, prf(2), w.served(), w.envs), logs.ErrBinding)            // PK-4: wrong credential
	is(t, u(pk, prf(1), w.served(), Envelopes{}), logs.ErrEnvelope)      // no envelope
	ok(t, u(pk, prf(1), w.served(), w.envs))
	// A removed passkey is no authority any more.
	out, err = d.RemoveAndRotate(logs.ReasonRemoval, w.personal(), pk)
	ok(t, err)
	w.store(out)
	is(t, u(pk, prf(1), w.served(), w.envs), logs.ErrBinding)
}

// TestRule_AB_FakeAccount (F2): the server builds a fake genesis with the genuine account id and the genuine
// identity-0 kid (a removed authority holds the identity-0 key), copies the genuine passkey record with its binding
// tag and encrypts its own AK to the passkey. The binding tag covers the genuine genesis entry hash: ErrBinding
// before any envelope is opened.
func TestRule_AB_FakeAccount(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	genuine, _ := d.Log().Authority(pk)
	idKeys := d.Identity() // identity 0, known to the attacker
	attacker := crypto.GenerateAuthorityKeys()
	fakeAK := prf(9)
	l := d.Log()
	rec := logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(attacker.Bundle()),
		Name: encryptName(fakeAK, l.Account(), logs.ID{}, 0, "x"), Storage: logs.StorageHardware}
	pv, _ := l.PersonalVault()
	fake := &logs.AccountLog{}
	_ = fake
	b := &builder{account: l.Account(), now: 99}
	b.add(logs.TypeGenesis, logs.GenesisBody{Account: l.Account(), Identity: logs.KeyOf(idKeys.Bundle()), Authority: rec,
		AKCommit: logs.AKCommit(l.Account(), 0, fakeAK), PersonalVault: pv, MinVersion: 1}, idKeys, attacker)
	e := b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: genuine.AuthorityRecord}, attacker)
	fl, err := logs.ReplayAccount(l.Account(), b.out)
	ok(t, err)
	if fl.GenesisKid() != l.GenesisKid() {
		t.Fatal("fake genesis must reuse the genuine kid")
	}
	env := sealAK(l.Account(), attacker, genuine.Bundle.B, e.Hash(), nil, logs.AKPayload{AK: fakeAK})
	envs := Envelopes{{Entry: e.Hash(), Recipient: genuine.Kid()}: env.Bytes}
	_, _, err = UnlockWithPasskey(l.Account(), PasskeyUnlock{Served: b.out, Envelopes: envs, Authority: pk, PRF: prf(1)},
		opts("phone"))
	is(t, err, logs.ErrBinding)
	// The same with a recovery code.
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	var rrec logs.AuthorityRecord
	for _, a := range d.Log().Authorities() {
		if a.Kind == logs.AuthorityRecovery {
			rrec = a.AuthorityRecord
		}
	}
	b.add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: rrec}, attacker)
	_, _, err = Recover(l.Account(), RecoveryParams{Served: b.out, Envelopes: envs, Code: codes[7]}, opts("x"))
	is(t, err, logs.ErrBinding)
}

func TestRecover(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	rec := func(code string, served []*logs.Entry, envs Envelopes) (*Device, *Output, error) {
		return Recover(w.account, RecoveryParams{Served: served, Envelopes: envs, Code: code}, opts("new"))
	}
	_, _, err = rec("not a code", w.served(), w.envs)
	is(t, err, ErrCode)
	_, _, err = rec(codes[0], w.served()[1:], w.envs)
	is(t, err, logs.ErrChain)
	other, _ := newWorld(t)
	_, _, err = rec(must(crypto.FormatCode(crypto.GenerateCode())), w.served(), w.envs)
	is(t, err, ErrCode)
	_ = other
	_, _, err = rec(codes[0], w.served(), Envelopes{})
	is(t, err, logs.ErrEnvelope)
	r, out, err := rec(codes[0], w.served(), w.envs)
	ok(t, err)
	w.store(out)
	if r.Joined() != JoinedRecovery || r.Status() != StatusUnconfirmed {
		t.Fatal("state")
	}
	// UC-2 / UC-4: unconfirmed devices write nothing; recovery completes only after confirmation.
	_, err = r.CompleteRecovery(w.personal())
	is(t, err, logs.ErrUnconfirmed)
	_, _, err = r.AddRecoveryCodes()
	is(t, err, logs.ErrUnconfirmed)
	is(t, r.ConfirmByHistory(logs.LogRef{}), ErrConfirm)
	ok(t, r.ConfirmByHistory(r.Log().Head()))
	if !r.ConfirmedByHistory() {
		t.Fatal("history flag")
	}
	out, err = r.CompleteRecovery(w.personal(), d.Authority())
	ok(t, err)
	w.store(out)
	_, err = r.CompleteRecovery(w.personal())
	is(t, err, ErrState)
	_, err = d.CompleteRecovery(w.personal())
	is(t, err, ErrState)
	// The used code is removed: using it again fails with ErrCode like any code of no authority (OI-35).
	_, _, err = rec(codes[0], w.served(), w.envs)
	is(t, err, ErrCode)
	// Another code still works and gets the new AK.
	r2, _, err := rec(codes[1], w.served(), w.envs)
	ok(t, err)
	if !bytes.Equal(r2.AK(), r.AK()) {
		t.Fatal("AK after rotation")
	}
	// Joining while a rotation is pending fails (AL-5).
	b := newBuilder(r.log, 0)
	b.add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: w.recoveryID(r, 2)}, r.keys)
	ok(t, r.commit(b.out))
	w.entries = append(w.entries, b.out...)
	_, _, err = rec(codes[3], w.served(), w.envs)
	is(t, err, logs.ErrMalformed)
}

func TestPairing(t *testing.T) {
	w, e := newWorld(t)
	start := func() *NewDevice {
		n, err := StartPairing(w.account, opts("tablet"))
		ok(t, err)
		return n
	}
	n := start()
	if n.PairingID() == (logs.ID{}) {
		t.Fatal("pid")
	}
	u, mac := n.Upload()
	// PR-1 failures on E.
	_, err := e.ReceivePairing("garbage", u, mac)
	is(t, err, ErrPairing)
	_, err = e.ReceivePairing(n.Code(), make([]byte, MaxUpload+1), mac)
	is(t, err, ErrPairing)
	_, err = e.ReceivePairing(n.Code(), u, mac) // pid now used: E discards the code after one use
	is(t, err, ErrPairing)
	n = start()
	u, mac = n.Upload()
	_, err = e.ReceivePairing(n.Code(), u, append([]byte{}, mac[:31]...))
	is(t, err, ErrPairing)
	// Uploads with a valid MAC but wrong content (only someone with the code could make them).
	craft := func(mut func(up *pairingUpload, n *NewDevice)) (*NewDevice, []byte, []byte) {
		n := start()
		var up pairingUpload
		ok(t, cbor.Unmarshal(n.upload, &up))
		mut(&up, n)
		b := mustCBOR(up)
		return n, b, must(crypto.MAC(n.kp, "pairing-upload", b))
	}
	for name, mut := range map[string]func(up *pairingUpload, n *NewDevice){
		"pid":     func(up *pairingUpload, _ *NewDevice) { up.Pairing = logs.ID{1} },
		"account": func(up *pairingUpload, _ *NewDevice) { up.Account = logs.ID{1} },
		"name":    func(up *pairingUpload, _ *NewDevice) { up.Name = []byte{1} },
		"utf8": func(up *pairingUpload, n *NewDevice) {
			up.Name = must(crypto.CAEADSeal(n.kp, "pairing-name", mustCBOR(pairingNameAD{up.Pairing}), []byte{0xff}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, b, m := craft(mut)
			_, err := e.ReceivePairing(n.Code(), b, m)
			is(t, err, ErrPairing)
		})
	}
	// Non-canonical upload with a valid MAC.
	n = start()
	bad := append([]byte{}, n.upload...)
	bad = append(bad, 0)
	_, err = e.ReceivePairing(n.Code(), bad, must(crypto.MAC(n.kp, "pairing-upload", bad)))
	is(t, err, ErrPairing)
	if !validName([]byte("ok")) || validName(make([]byte, MaxName+1)) {
		t.Fatal("validName")
	}

	// Honest pairing with handover.
	n = start()
	u, mac = n.Upload()
	req, err := e.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	if req.Name != "tablet" || req.Storage != logs.StorageHardware {
		t.Fatal("request")
	}
	_, _, err = e.ApprovePairing(req, make([]byte, MaxHandover+1))
	is(t, err, ErrOptions)
	_, _, err = e.ApprovePairing(req, []byte{0xff})
	is(t, err, ErrOptions)
	resp, out, err := e.ApprovePairing(req, []byte{0xa0})
	ok(t, err)
	w.store(out)
	served := w.served()
	// PR-2: substituted envelope, head or MAC.
	r2 := *resp
	r2.Head.Seq = 0
	_, _, err = n.Finish(r2, served)
	is(t, err, ErrPairing)
	r3 := *resp
	r3.Envelope = []byte{0xff}
	_, _, err = n.Finish(r3, served)
	is(t, err, ErrPairing)
	r4 := *resp
	r4.Envelope = make([]byte, crypto.MaxEnvelopeSize+1)
	_, _, err = n.Finish(r4, served)
	is(t, err, ErrPairing)
	// PR-3: a log without the head (rollback) or an invalid log.
	_, _, err = n.Finish(*resp, served[:1])
	is(t, err, ErrPairing)
	_, _, err = n.Finish(*resp, served[1:])
	is(t, err, ErrPairing)
	nd, h, err := n.Finish(*resp, served)
	ok(t, err)
	if nd.Joined() != JoinedPairing || nd.Status() != StatusConfirmed || len(h) != 1 {
		t.Fatal("paired device")
	}
	// Unconfirmed or forked devices cannot approve.
	nd.status = StatusUnconfirmed
	_, _, err = nd.ApprovePairing(req, nil)
	is(t, err, logs.ErrUnconfirmed)
	nd.status, nd.forked = StatusConfirmed, true
	_, _, err = nd.ApprovePairing(req, nil)
	is(t, err, logs.ErrFork)
	// Approving the same request twice: the authority id is already in the log (AL-2).
	_, _, err = e.ApprovePairing(req, nil)
	is(t, err, logs.ErrMalformed)
}

// TestPairedEntryChecks covers PR-3 with responses whose MAC is valid (crafted with K_p).
func TestPairedEntryChecks(t *testing.T) {
	w, e := newWorld(t)
	pair := func() (*NewDevice, *PairingResponse) {
		n, err := StartPairing(w.account, opts("tablet"))
		ok(t, err)
		u, mac := n.Upload()
		req, err := e.ReceivePairing(n.Code(), u, mac)
		ok(t, err)
		resp, out, err := e.ApprovePairing(req, nil)
		ok(t, err)
		w.store(out)
		return n, resp
	}
	remac := func(n *NewDevice, r *PairingResponse, sender crypto.Kid) {
		r.MAC = must(crypto.MAC(n.kp, "pairing-confirm", mustCBOR(pairingConfirm{Pairing: n.pid, Account: n.account,
			Authority: n.authority, Bundle: n.keys.Kid(), Sender: sender, Head: r.Head, Envelope: logs.HashOf(r.Envelope)})))
	}
	// Head is another entry (genesis): N's authority is not at head.
	n, resp := pair()
	r := *resp
	r.Head = w.entries[0].Ref()
	remac(n, &r, e.Kid())
	_, _, err := n.Finish(r, w.served()[:len(w.entries)-1]) // N's authority is not in the served log
	bare(t, err, ErrPairing)
	_, _, err = n.Finish(r, w.served()) // N's authority was added after the head
	bare(t, err, ErrPairing)
	// Head names a later entry than N's add-authority.
	n, resp = pair()
	out, err := e.AddCredential([]byte("c"), "c")
	ok(t, err)
	w.store(out)
	r = *resp
	r.Head = w.entries[len(w.entries)-1].Ref()
	remac(n, &r, e.Kid())
	_, _, err = n.Finish(r, w.served())
	bare(t, err, ErrPairing)
	// Head names an entry that is not in the log at all.
	r = *resp
	r.Head = logs.LogRef{Seq: 1, Hash: logs.Hash{1}}
	remac(n, &r, e.Kid())
	_, _, err = n.Finish(r, w.served())
	is(t, err, logs.ErrFork)
	// Envelope sealed by another device than the signer of N's entry.
	other := crypto.GenerateAuthorityKeys()
	r = *resp
	r.Envelope = sealAK(w.account, other, n.keys.Bundle(), r.Head.Hash, &n.pid, logs.AKPayload{AK: e.ak}).Bytes
	remac(n, &r, other.Kid())
	_, _, err = n.Finish(r, w.served())
	bare(t, err, ErrPairing)
	// Envelope from the right sender but with a wrong AK: OpenAK fails.
	r = *resp
	r.Envelope = sealAK(w.account, e.keys, n.keys.Bundle(), r.Head.Hash, &n.pid, logs.AKPayload{AK: prf(3)}).Bytes
	remac(n, &r, e.Kid())
	_, _, err = n.Finish(r, w.served())
	is(t, err, logs.ErrEnvelope)
	// E records another bundle under N's authority id (malicious E): kid mismatch.
	n2, err := StartPairing(w.account, opts("tablet"))
	ok(t, err)
	u, mac := n2.Upload()
	req, err := e.ReceivePairing(n2.Code(), u, mac)
	ok(t, err)
	req.up.Bundle = logs.KeyOf(crypto.GenerateAuthorityKeys().Bundle())
	resp, out, err = e.ApprovePairing(req, nil)
	ok(t, err)
	w.store(out)
	remac(n2, resp, e.Kid())
	_, _, err = n2.Finish(*resp, w.served())
	bare(t, err, ErrPairing)
}

func TestConfirmation(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(1), pk, []byte("cred"), true, "key")
	ok(t, err)
	w.store(out)
	u, out, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(1)}, opts("phone"))
	ok(t, err)
	w.store(out)
	_, err = d.StartConfirmation()
	is(t, err, ErrState)
	err = d.Sync(w.served())
	ok(t, err)
	s, err := u.StartConfirmation()
	ok(t, err)
	if s.ID() == (logs.ID{}) {
		t.Fatal("cid")
	}
	q, mac := s.Upload()
	// CF-1 failures.
	_, err = d.ReceiveConfirmation("garbage", q, mac)
	is(t, err, ErrConfirm)
	_, err = d.ReceiveConfirmation(s.Code(), make([]byte, MaxUpload+1), mac)
	is(t, err, ErrConfirm)
	_, err = d.ReceiveConfirmation(s.Code(), q, mac[:5])
	is(t, err, ErrConfirm)
	craft := func(mut func(cq *confirmQuery)) ([]byte, []byte) {
		var cq confirmQuery
		ok(t, cbor.Unmarshal(q, &cq))
		mut(&cq)
		b := mustCBOR(cq)
		return b, must(crypto.MAC(s.kc, "confirm-request", b))
	}
	nonCanon := append(append([]byte{}, q...), 0)
	_, err = d.ReceiveConfirmation(s.Code(), nonCanon, must(crypto.MAC(s.kc, "confirm-request", nonCanon)))
	is(t, err, ErrConfirm)
	cases := []struct {
		name string
		mut  func(cq *confirmQuery)
		err  error
	}{
		{"cid", func(cq *confirmQuery) { cq.Confirm = logs.ID{1} }, ErrConfirm},
		{"account", func(cq *confirmQuery) { cq.Account = logs.ID{1} }, ErrConfirm},
		{"CF-2_head_fork", func(cq *confirmQuery) { cq.Head.Hash = logs.Hash{1} }, logs.ErrFork},
		{"CF-2_head_ahead", func(cq *confirmQuery) { cq.Head.Seq = 99 }, logs.ErrRollback},
		{"CF-2_entry_unknown", func(cq *confirmQuery) { cq.Entry = logs.Hash{1} }, logs.ErrFork},
		{"authority_not_device", func(cq *confirmQuery) { cq.Authority = crypto.Kid{1} }, ErrConfirm},
		{"entry_not_its_add", func(cq *confirmQuery) { cq.Entry = w.entries[1].Hash(); cq.Authority = d.Kid() }, ErrConfirm},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, m := craft(c.mut)
			_, err := d.ReceiveConfirmation(s.Code(), b, m)
			is(t, err, c.err)
		})
	}
	req, err := d.ReceiveConfirmation(s.Code(), q, mac)
	ok(t, err)
	if req.Device.ID != u.Authority() || req.AddedBy.ID != pk {
		t.Fatal("request info")
	}
	_, err = u.ApproveConfirmation(req, nil)
	is(t, err, logs.ErrUnconfirmed)
	_, err = d.ApproveConfirmation(req, []byte{0xff})
	is(t, err, ErrOptions)
	resp, err := d.ApproveConfirmation(req, []byte{0xa0})
	ok(t, err)
	// CF-3 failures on U.
	r := *resp
	r.Envelope = []byte{0xff}
	_, err = s.Finish(r, w.served())
	bare(t, err, ErrConfirm) // rejected before the MAC check
	r = *resp
	r.Head.Seq = 0
	_, err = s.Finish(r, w.served())
	is(t, err, ErrConfirm)
	remac := func(r *ConfirmResponse, sender crypto.Kid) {
		r.MAC = must(crypto.MAC(s.kc, "confirm-response", mustCBOR(confirmReply{Confirm: s.cid, Account: w.account,
			Authority: u.Kid(), Sender: sender, Head: r.Head, Envelope: logs.HashOf(r.Envelope)})))
	}
	ctx := mustCBOR(confirmContext{Op: "confirm", Account: w.account, Entry: req.q.Entry})
	// Served log does not extend U's copy (rollback).
	_, err = s.Finish(*resp, w.served()[:1])
	is(t, err, logs.ErrRollback)
	// Head beyond the served log.
	r = *resp
	r.Head = logs.LogRef{Seq: 99}
	remac(&r, d.Kid())
	_, err = s.Finish(r, w.served())
	is(t, err, logs.ErrRollback)
	// Sender is the passkey, not a device authority.
	pkKeys := must(crypto.DeriveAuthorityKeys(prf(1), pk[:]))
	r = *resp
	r.Envelope = must(crypto.SCSeal(pkKeys, u.keys.Bundle(), ctx, mustCBOR(confirmPayload{Head: r.Head})))
	remac(&r, pkKeys.Kid())
	_, err = s.Finish(r, w.served())
	is(t, err, logs.ErrUnauthorised)
	// Envelope with another ctx, with a payload that is not a confirm payload, with another head inside.
	r = *resp
	r.Envelope = must(crypto.SCSeal(d.keys, u.keys.Bundle(), mustCBOR(confirmContext{Op: "confirm"}), mustCBOR(confirmPayload{Head: r.Head})))
	remac(&r, d.Kid())
	_, err = s.Finish(r, w.served())
	is(t, err, logs.ErrEnvelope)
	is(t, err, crypto.ErrWrongContext)
	r = *resp
	r.Envelope = must(crypto.SCSeal(d.keys, u.keys.Bundle(), ctx, []byte{0xa0}))
	remac(&r, d.Kid())
	_, err = s.Finish(r, w.served())
	is(t, err, logs.ErrEnvelope)
	r = *resp
	r.Envelope = must(crypto.SCSeal(d.keys, u.keys.Bundle(), ctx, mustCBOR(confirmPayload{Head: logs.LogRef{Seq: 1}})))
	remac(&r, d.Kid())
	_, err = s.Finish(r, w.served())
	is(t, err, ErrConfirm)
	h, err := s.Finish(*resp, w.served())
	ok(t, err)
	if u.Status() != StatusConfirmed || len(h) != 1 {
		t.Fatal("confirmed")
	}
	// Without handover.
	u2, out, err := UnlockWithPasskey(w.account, PasskeyUnlock{Served: w.served(), Envelopes: w.envs, Authority: pk,
		PRF: prf(1)}, opts("phone 2"))
	ok(t, err)
	w.store(out)
	err = d.Sync(w.served())
	ok(t, err)
	s2, err := u2.StartConfirmation()
	ok(t, err)
	q2, m2 := s2.Upload()
	req2, err := d.ReceiveConfirmation(s2.Code(), q2, m2)
	ok(t, err)
	resp2, err := d.ApproveConfirmation(req2, nil)
	ok(t, err)
	h, err = s2.Finish(*resp2, w.served())
	ok(t, err)
	if h != nil {
		t.Fatal("handover")
	}
}

func TestForkResolution(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	// Pair e.
	n, err := StartPairing(w.account, opts("e"))
	ok(t, err)
	u, mac := n.Upload()
	req, err := d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, out, err := d.ApprovePairing(req, nil)
	ok(t, err)
	w.store(out)
	e, _, err := n.Finish(*resp, w.served())
	ok(t, err)
	personal := w.personal()
	// Pair x on e's copy only (the server never stores it), d writes the server's branch.
	n2, err := StartPairing(w.account, opts("x"))
	ok(t, err)
	u2, mac2 := n2.Upload()
	req2, err := e.ReceivePairing(n2.Code(), u2, mac2)
	ok(t, err)
	resp2, outE, err := e.ApprovePairing(req2, nil)
	ok(t, err)
	abandoned := outE.Account[0].Ref()
	ok(t, e.Acknowledge(abandoned)) // the server acknowledged the entry and later serves another branch: a fork
	branchE := append(w.served(), roundTrip(t, outE.Account)...)
	x, _, err := n2.Finish(*resp2, branchE)
	ok(t, err)
	out, err = d.AddCredential([]byte("server branch"), "c")
	ok(t, err)
	w.store(out)
	// FR-2/FR-4: e and x see a fork and stop writing.
	err = e.Sync(w.served())
	is(t, err, logs.ErrFork)
	if !e.Forked() {
		t.Fatal("not forked")
	}
	_, err = e.AddCredential([]byte("y"), "y")
	is(t, err, logs.ErrFork)
	err = x.Sync(w.served())
	is(t, err, logs.ErrFork)
	// Failures.
	p := ResolveParams{Keep: w.served(), Abandon: abandoned, Code: codes[0], Envelopes: w.envs, Personal: personal}
	bad := p
	bad.Code = "x"
	_, err = x.ResolveFork(bad)
	is(t, err, ErrCode)
	bad = p
	bad.Keep = w.served()[1:]
	_, err = x.ResolveFork(bad)
	is(t, err, logs.ErrChain)
	bad = p
	bad.Code = must(crypto.FormatCode(crypto.GenerateCode()))
	_, err = x.ResolveFork(bad)
	is(t, err, ErrCode)
	bad = p
	bad.Envelopes = Envelopes{}
	_, err = x.ResolveFork(bad)
	is(t, err, logs.ErrEnvelope)
	bad = p
	bad.Personal = nil // checked before anything is signed
	_, err = x.ResolveFork(bad)
	is(t, err, ErrPersonalVault)
	bad = p
	bad.Abandon = w.entries[1].Ref() // AL-9: an entry of the kept branch
	_, err = x.ResolveFork(bad)
	is(t, err, logs.ErrMalformed)
	if x.Log().Head() != branchE[len(branchE)-1].Ref() {
		t.Fatal("failed resolution changed the device")
	}
	x.status = StatusUnconfirmed
	_, err = x.ResolveFork(p)
	is(t, err, logs.ErrUnconfirmed)
	x.status = StatusConfirmed
	// x is not on the kept branch: the recovery authority adds it, then resolve-fork, removal of e, rotate.
	p.Remove = []logs.ID{e.Authority()}
	out, err = x.ResolveFork(p)
	ok(t, err)
	w.store(out)
	if x.Forked() || x.Log().PendingRotation() {
		t.Fatal("not resolved")
	}
	// d follows (its branch was kept); e on the abandoned branch stays stopped (FR-4) until its user accepts the
	// resolution (FR-5); it is removed there.
	err = d.Sync(w.served())
	ok(t, err)
	is(t, e.Sync(w.served()), logs.ErrFork)
	_, err = e.AcceptResolution(w.served()[:3])
	is(t, err, logs.ErrFork)
	if !e.Forked() {
		t.Fatal("rejected resolution lifted the stop")
	}
	res, err := e.AcceptResolution(w.served())
	ok(t, err)
	if e.Forked() || res.Abandoned != abandoned || e.Log().Head() != w.entries[len(w.entries)-1].Ref() {
		t.Fatal("e did not switch")
	}
	_ = x
}

func TestInvariantPanic(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	must(0, ErrState)
}

func TestUnconfirmedGates(t *testing.T) {
	_, d := newWorld(t)
	d.status = StatusUnconfirmed
	_, err := d.AddPasskey(prf(1), logs.NewID(), []byte("c"), true, "k")
	is(t, err, logs.ErrUnconfirmed)
	_, err = d.RemoveAndRotate(logs.ReasonScheduled, nil)
	is(t, err, logs.ErrUnconfirmed)
}

// TestForkResolutionActiveDevice: the resolving device is already an active device on the kept branch.
func TestForkResolutionActiveDevice(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	n, err := StartPairing(w.account, opts("e"))
	ok(t, err)
	u, mac := n.Upload()
	req, err := d.ReceivePairing(n.Code(), u, mac)
	ok(t, err)
	resp, out, err := d.ApprovePairing(req, nil)
	ok(t, err)
	w.store(out)
	e, _, err := n.Finish(*resp, w.served())
	ok(t, err)
	personal := w.personal()
	own, err := e.AddCredential([]byte("e"), "e") // acknowledged, then withheld: a fork
	ok(t, err)
	ok(t, e.Acknowledge(own.Account[0].Ref()))
	out, err = d.AddCredential([]byte("d"), "d")
	ok(t, err)
	w.store(out)
	err = e.Sync(w.served())
	is(t, err, logs.ErrFork)
	out, err = e.ResolveFork(ResolveParams{Keep: w.served(), Abandon: own.Account[0].Ref(), Code: codes[5],
		Envelopes: w.envs, Personal: personal})
	ok(t, err)
	if len(out.Account) != 2 { // resolve-fork and rotate, no add-authority
		t.Fatal("entries", len(out.Account))
	}
}

// TestIdentityOf: superseded identities open from their wraps with the AK of their epoch (ID-K1, AK-4).
func TestIdentityOf(t *testing.T) {
	w, d := newWorld(t)
	old := d.Identity()
	out, err := d.Rotate(logs.ReasonScheduled, w.personal())
	ok(t, err)
	w.store(out)
	wraps := w.blobsByKind(BlobIdentity)
	if len(wraps) != 2 {
		t.Fatalf("identity wraps %d", len(wraps))
	}
	id, err := d.IdentityOf(0, wraps[0])
	ok(t, err)
	if id.Kid() != old.Kid() {
		t.Fatal("epoch 0 identity")
	}
	id, err = d.IdentityOf(1, wraps[1])
	ok(t, err)
	if id.Kid() != d.Identity().Kid() {
		t.Fatal("current identity")
	}
	_, err = d.IdentityOf(0, wraps[1])
	is(t, err, ErrIdentity)
	_, err = d.IdentityOf(2, wraps[1])
	is(t, err, ErrIdentity)
	l := d.Log()
	ep, _ := l.EpochOf(0)
	ak0, _ := d.AKOf(0)
	short := wrapKey(ak0, "identity", identityAD{l.Account(), 0, ep.Identity.Kid()}, prf(1))
	_, err = d.IdentityOf(0, short)
	is(t, err, ErrIdentity)
	other := wrapKey(ak0, "identity", identityAD{l.Account(), 0, ep.Identity.Kid()}, crypto.GenerateAuthorityKeys().Seed())
	_, err = d.IdentityOf(0, other)
	is(t, err, ErrIdentity)
	// A device that holds only the newest AK (paired after the rotation) has no AK of epoch 0.
	fresh, err := Restore(l, d.Saved(), opts("laptop"))
	ok(t, err)
	_, err = fresh.IdentityOf(0, wraps[0])
	is(t, err, ErrAK)
}

// TestCreateWithAuthority: a device authority id chosen before the genesis (05 §1.1 step 3) is the one the genesis
// registers; the zero id draws a fresh one.
func TestCreateWithAuthority(t *testing.T) {
	o := opts("laptop")
	o.Authority = logs.NewID()
	d, _, err := Create(o)
	if err != nil {
		t.Fatal(err)
	}
	if d.Authority() != o.Authority {
		t.Fatalf("authority %v, want %v", d.Authority(), o.Authority)
	}
	if a, ok := d.Log().Authority(o.Authority); !ok || a.Kind != logs.AuthorityDevice {
		t.Fatal("the genesis does not register the chosen authority")
	}
	d2, _, err := Create(opts("laptop"))
	if err != nil {
		t.Fatal(err)
	}
	if d2.Authority() == (logs.ID{}) || d2.Authority() == o.Authority {
		t.Fatal("no fresh authority id")
	}
}

// TestJoinWithAuthority: pairing and recovery take a device authority id chosen before the device exists (05 §1.1,
// §3, §4: security keys are anchored to it first); the zero id draws a fresh one.
func TestJoinWithAuthority(t *testing.T) {
	w, d := newWorld(t)
	codes, out, err := d.AddRecoveryCodes()
	ok(t, err)
	w.store(out)
	o := opts("new")
	o.Authority = logs.NewID()
	n, err := StartPairing(w.account, o)
	ok(t, err)
	if n.Authority() != o.Authority {
		t.Fatalf("pairing authority %v, want %v", n.Authority(), o.Authority)
	}
	r, _, err := Recover(w.account, RecoveryParams{Served: w.served(), Envelopes: w.envs, Code: codes[0]}, o)
	ok(t, err)
	if r.Authority() != o.Authority {
		t.Fatalf("recovered authority %v, want %v", r.Authority(), o.Authority)
	}
	if a, has := r.Log().Authority(o.Authority); !has || a.Kind != logs.AuthorityDevice {
		t.Fatal("the recovery does not add the chosen authority")
	}
	n2, err := StartPairing(w.account, opts("new"))
	ok(t, err)
	if n2.Authority() == (logs.ID{}) || n2.Authority() == o.Authority {
		t.Fatal("no fresh authority id")
	}
}

// TestCheckPasskey: KS-13b accepts a key's output only for an active passkey authority of the log whose kid and
// binding tag it derives (PK-4, AB-2).
func TestCheckPasskey(t *testing.T) {
	w, d := newWorld(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prf(3), pk, []byte("credential"), false, "key")
	ok(t, err)
	w.store(out)
	l := d.Log()
	ok(t, CheckPasskey(l, pk, prf(3)))
	is(t, CheckPasskey(l, pk, prf(4)), logs.ErrBinding)            // another output: another kid
	is(t, CheckPasskey(l, logs.NewID(), prf(3)), logs.ErrBinding)  // not in the log
	is(t, CheckPasskey(l, d.Authority(), prf(3)), logs.ErrBinding) // a device, no passkey
	is(t, CheckPasskey(l, pk, prf(3)[:8]), crypto.ErrKeySize)      // no PRF output
	out, err = d.RemoveAndRotate(logs.ReasonRemoval, w.personal(), pk)
	ok(t, err)
	w.store(out)
	is(t, CheckPasskey(d.Log(), pk, prf(3)), logs.ErrBinding) // removed
}
