package harness_test

// Attack-matrix rows (spec/06-attack-matrix.md) decidable at the account-log, vault-log and org-log layer
// (core/logs, core/account). The server is an honest in-memory store (logServer) that the scenarios manipulate:
// they drop, substitute, fork and inject entries and envelopes. Where a row needs an adversary that holds keys (a
// removed device, a malicious member), the scenario obtains them the way an attacker would: from a device's local
// key material.

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

var logsKEK = bytes.Repeat([]byte{0x42}, 32)

func logsOpts(name string) account.Options {
	return account.Options{Platform: logsKEK, Storage: logs.StorageHardware, Name: name, Generation: testGeneration}
}

// logServer stores what clients upload for one account.
type logServer struct {
	t       *testing.T
	account logs.ID
	entries []*logs.Entry
	vault   []*logs.Entry
	envs    account.Envelopes
}

func newLogServer(t *testing.T) (*logServer, *account.Device) {
	t.Helper()
	d, out, err := account.Create(logsOpts("laptop"))
	logsOK(t, err)
	s := &logServer{t: t, account: d.Log().Account(), envs: account.Envelopes{}}
	s.store(out)
	return s, d
}

func (s *logServer) store(out *account.Output) {
	s.entries = append(s.entries, out.Account...)
	s.vault = append(s.vault, out.Vault...)
	out.AddTo(s.envs)
}

// served returns the stored entries as a client receives them (encoded and decoded).
func (s *logServer) served() []*logs.Entry { return wire(s.t, s.entries) }

func wire(t *testing.T, es []*logs.Entry) []*logs.Entry {
	t.Helper()
	out := make([]*logs.Entry, 0, len(es))
	for _, e := range es {
		d, err := logs.Decode(e.Encode())
		logsOK(t, err)
		out = append(out, d)
	}
	return out
}

func (s *logServer) log() *logs.AccountLog {
	l, err := logs.ReplayAccount(s.account, s.served())
	logsOK(s.t, err)
	return l
}

func (s *logServer) personal() *logs.VaultLog {
	dir := logs.NewDirectory()
	logsOK(s.t, dir.AddAccount(s.log()))
	pv, _ := s.log().PersonalVault()
	v, err := logs.ReplayVault(pv, dir, wire(s.t, s.vault))
	logsOK(s.t, err)
	return v
}

// pair pairs a new device through the existing device e and stores the result.
func (s *logServer) pair(e *account.Device, name string) *account.Device {
	n, err := account.StartPairing(s.account, logsOpts(name))
	logsOK(s.t, err)
	u, mac := n.Upload()
	req, err := e.ReceivePairing(n.Code(), u, mac)
	logsOK(s.t, err)
	resp, out, err := e.ApprovePairing(req, nil)
	logsOK(s.t, err)
	s.store(out)
	d, _, err := n.Finish(*resp, s.served())
	logsOK(s.t, err)
	return d
}

// stealKeys returns a device's authority keys from its local key material and KEK, as an attacker who compromised
// the device would.
func stealKeys(t *testing.T, d *account.Device) *crypto.AuthorityKeys {
	t.Helper()
	ad, err := cbor.Marshal(struct {
		Authority logs.ID `cbor:"authority"`
	}{d.Authority()})
	logsOK(t, err)
	dk, err := account.DeviceKEK(logsKEK, d.Authority())
	logsOK(t, err)
	k, err := crypto.UnwrapAuthority(dk, "authority", ad, d.LocalKeys().AuthorityWrap)
	logsOK(t, err)
	return k
}

// next builds the next account-log entry after entries.
func next(t *testing.T, account logs.ID, entries []*logs.Entry, typ string, body any) *logs.Entry {
	t.Helper()
	last := entries[len(entries)-1]
	h := last.Hash()
	e, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: account}, Seq: last.Seq + 1,
		Prev: &h, Type: typ, Body: body})
	logsOK(t, err)
	return e
}

func sealEnv(t *testing.T, from *crypto.AuthorityKeys, to *crypto.Bundle, ctx []byte, payload any) []byte {
	t.Helper()
	p, err := cbor.Marshal(payload)
	logsOK(t, err)
	env, err := crypto.SCSeal(from, to, ctx, p)
	logsOK(t, err)
	return env
}

func logsOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

func prfOut(b byte) crypto.Secret { return bytes.Repeat([]byte{b}, 32) }

// TestRule_C1_RemovedAuthority: after remove-authority + rotate the removed device's keys (held by the attacker)
// cannot sign entries, cannot receive the new AK, and AK envelopes with another AK are rejected.
func TestRule_C1_RemovedAuthority(t *testing.T) {
	s, d := newLogServer(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prfOut(1), pk, []byte("cred"), true, "key")
	logsOK(t, err)
	s.store(out)
	x := s.pair(d, "stolen phone")
	xk, dk := stealKeys(t, x), stealKeys(t, d)
	// remove-authority without rotate: state "rotation pending".
	rm := next(t, s.account, s.entries, logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: x.Authority()}).Sign(dk)
	l := s.log()
	logsOK(t, l.Append(rm))
	if !l.PendingRotation() {
		t.Fatal("remove-authority without rotate must leave a pending rotation")
	}
	out, err = d.RemoveAndRotate(logs.ReasonRemoval, s.personal(), x.Authority())
	logsOK(t, err)
	s.store(out)
	rot := s.entries[len(s.entries)-1]
	// The removed device signs a new entry: ErrUnauthorised.
	l = s.log()
	forged := next(t, s.account, s.entries, logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("x"),
		Name: bytes.Repeat([]byte{1}, 100)}).Sign(xk)
	want(t, l.Append(forged), logs.ErrUnauthorised)
	// An ak envelope for the new epoch to the removed device: ErrEnvelope.
	ctx := logs.AKContextBytes(s.account, rot.Hash(), nil)
	_, _, err = l.OpenAK(xk, rot.Hash(), nil, sealEnv(t, dk, xk.Bundle(), ctx, logs.AKPayload{AK: d.AK()}))
	want(t, err, logs.ErrEnvelope)
	// An AK whose commit differs (sealed by the genuine signer to the passkey): ErrEnvelope.
	pkKeys, err := crypto.DeriveAuthorityKeysOf(testGen(), prfOut(1), pk[:])
	logsOK(t, err)
	_, _, err = l.OpenAK(pkKeys, rot.Hash(), nil, sealEnv(t, dk, pkKeys.Bundle(), ctx, logs.AKPayload{AK: prfOut(7)}))
	want(t, err, logs.ErrEnvelope)
	// The genuine envelope opens.
	_, _, err = l.OpenAK(pkKeys, rot.Hash(), nil, s.envs[account.EnvelopeKey{Entry: rot.Hash(), Recipient: pkKeys.Kid()}])
	logsOK(t, err)
}

// TestRule_C1_RemovedCredential (03 AL-8, 05 RV-6, OI-298): remove-credential needs no rotation, the log no longer
// lists the credential, and a remove-credential naming the credential of a passkey authority is refused. A server
// that ignores RevokeCredential (the credential keeps signing in there) gains nothing against clients: the
// credential never held key material, so nothing the clients validate depends on it.
func TestRule_C1_RemovedCredential(t *testing.T) {
	s, d := newLogServer(t)
	dk := stealKeys(t, d)
	pk := logs.NewID()
	out, err := d.AddPasskey(prfOut(1), pk, []byte("prf-cred"), true, "key")
	logsOK(t, err)
	s.store(out)
	out, err = d.AddCredential([]byte("login-only"), "old key")
	logsOK(t, err)
	s.store(out)
	if c := s.log().Credentials(); len(c) != 1 || string(c[0].ID) != "login-only" {
		t.Fatalf("credentials before the removal: %v", c)
	}
	l := s.log()
	passkeyCred := next(t, s.account, s.entries, logs.TypeRemoveCredential,
		logs.RemoveCredentialBody{CredentialID: []byte("prf-cred")}).Sign(dk)
	want(t, l.Append(passkeyCred), logs.ErrMalformed)
	rm := next(t, s.account, s.entries, logs.TypeRemoveCredential, logs.RemoveCredentialBody{CredentialID: []byte("login-only")}).Sign(dk)
	l = s.log()
	logsOK(t, l.Append(rm))
	if l.PendingRotation() {
		t.Error("remove-credential left a pending rotation (AL-8: none)")
	}
	if c := l.Credentials(); len(c) != 0 {
		t.Errorf("credentials after the removal: %v", c)
	}
	if a, ok := l.Authority(pk); !ok || a.Removed {
		t.Error("removing the login-only credential touched the passkey authority")
	}
	again := next(t, s.account, append(slices.Clone(s.entries), rm), logs.TypeRemoveCredential,
		logs.RemoveCredentialBody{CredentialID: []byte("login-only")}).Sign(dk)
	want(t, l.Append(again), logs.ErrMalformed)
}

// TestRule_C2_Pairing: the server substitutes N's bundle, E's envelope or head, replays an older head, or names
// another account.
func TestRule_C2_Pairing(t *testing.T) {
	s, e := newLogServer(t)
	start := func(acct logs.ID) *account.NewDevice {
		n, err := account.StartPairing(acct, logsOpts("tablet"))
		logsOK(t, err)
		return n
	}
	// Substituted bundle: U changes, mac_u fails on E.
	n := start(s.account)
	u, mac := n.Upload()
	other := start(s.account)
	ou, _ := other.Upload()
	_, err := e.ReceivePairing(n.Code(), ou, mac)
	want(t, err, account.ErrPairing)
	_ = u
	// Wrong account id from the server in step 1: PR-1 fails on E.
	n = start(logs.ID{1})
	u, mac = n.Upload()
	_, err = e.ReceivePairing(n.Code(), u, mac)
	want(t, err, account.ErrPairing)
	// Honest request; the server tampers with the response.
	n = start(s.account)
	u, mac = n.Upload()
	req, err := e.ReceivePairing(n.Code(), u, mac)
	logsOK(t, err)
	oldHead := s.log().Head()
	resp, out, err := e.ApprovePairing(req, nil)
	logsOK(t, err)
	s.store(out)
	tampered := *resp
	tampered.Head = oldHead
	_, _, err = n.Finish(tampered, s.served())
	want(t, err, account.ErrPairing)
	tampered = *resp
	tampered.Envelope = append([]byte{}, resp.Envelope...)
	tampered.Envelope[len(tampered.Envelope)-1] ^= 1
	_, _, err = n.Finish(tampered, s.served())
	want(t, err, account.ErrPairing)
	// An older log that does not contain the authenticated head.
	_, _, err = n.Finish(*resp, s.served()[:1])
	want(t, err, account.ErrPairing)
	d, _, err := n.Finish(*resp, s.served())
	logsOK(t, err)
	if d.Status() != account.StatusConfirmed {
		t.Fatal("paired device must be confirmed")
	}
}

// TestRule_H2_SignatureSet: duplicate, unsorted or extra unauthorised signatures are rejected; the signature set
// does not change entry_hash.
func TestRule_H2_SignatureSet(t *testing.T) {
	s, d := newLogServer(t)
	x := s.pair(d, "phone")
	dk, xk := stealKeys(t, d), stealKeys(t, x)
	l := s.log()
	e := next(t, s.account, s.entries, logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("c"),
		Name: bytes.Repeat([]byte{1}, 100)})
	h := e.Hash()
	one := e.Sign(dk)
	two := e.Sign(dk, xk)
	cases := map[string]*logs.Entry{
		"duplicate": e.WithSigs(append(one.Sigs, one.Sigs...)),
		"unsorted":  e.WithSigs([]logs.SignerSig{two.Sigs[1], two.Sigs[0]}),
		"extra":     e.Sign(dk, crypto.GenerateAuthorityKeys()),
		"two":       two,
	}
	for name, bad := range cases {
		want(t, l.Append(bad), logs.ErrUnauthorised)
		if bad.Hash() != h {
			t.Fatalf("%s: signatures changed entry_hash", name)
		}
	}
	logsOK(t, l.Append(one))
}

// TestRule_F1_UnconfirmedDevice: a removed device and the server show a passkey-unlocked device a forked account
// log with an attacker AK. The device stays unconfirmed (writes fail), the confirming device sees a head that is
// not in its log (fork alarm), and an ak envelope naming an entry its sender did not sign is rejected.
func TestRule_F1_UnconfirmedDevice(t *testing.T) {
	s, d := newLogServer(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prfOut(1), pk, []byte("cred"), true, "key")
	logsOK(t, err)
	s.store(out)
	x := s.pair(d, "stolen phone")
	xk := stealKeys(t, x)
	fork := append([]*logs.Entry{}, s.entries...)
	out, err = d.RemoveAndRotate(logs.ReasonRemoval, s.personal(), x.Authority())
	logsOK(t, err)
	s.store(out)
	// Attacker branch: the removed device rotates to an attacker identity and AK and seals it to the passkey.
	attackerID, attackerAK := crypto.GenerateAuthorityKeys(), prfOut(9)
	rot := next(t, s.account, fork, logs.TypeRotate, logs.RotateBody{Epoch: 1,
		AKCommit: logs.AKCommit(s.account, 1, attackerAK), Identity: logs.KeyOf(attackerID.Bundle()),
		PersonalEpoch: 1, Reason: logs.ReasonScheduled}).Sign(xk, attackerID)
	branch := append(fork, rot)
	pkKeys, err := crypto.DeriveAuthorityKeysOf(testGen(), prfOut(1), pk[:])
	logsOK(t, err)
	envs := account.Envelopes{{Entry: rot.Hash(), Recipient: pkKeys.Kid()}: sealEnv(t, xk, pkKeys.Bundle(),
		logs.AKContextBytes(s.account, rot.Hash(), nil), logs.AKPayload{AK: attackerAK})}
	u, uout, err := account.UnlockWithPasskey(s.account, account.PasskeyUnlock{Served: wire(t, branch), Envelopes: envs,
		Authority: pk, PRF: prfOut(1)}, logsOpts("new phone"))
	logsOK(t, err) // a fresh client cannot tell (rollback limit) …
	if u.Status() != account.StatusUnconfirmed {
		t.Fatal("must start unconfirmed")
	}
	_, err = u.AddCredential([]byte("w"), "w") // … but it writes nothing
	want(t, err, logs.ErrUnconfirmed)
	_, _, err = u.AddRecoveryCodes()
	want(t, err, logs.ErrUnconfirmed)
	_ = uout
	// Head confirmation by the user's genuine device: Q is not in its log → fork alarm.
	cs, err := u.StartConfirmation()
	logsOK(t, err)
	q, mac := cs.Upload()
	_, err = d.ReceiveConfirmation(cs.Code(), q, mac)
	want(t, err, logs.ErrFork)
	// An ak envelope from the removed device naming the genuine rotate (signed by d): ErrEnvelope.
	genuineRot := s.entries[len(s.entries)-1]
	_, _, err = s.log().OpenAK(pkKeys, genuineRot.Hash(), nil, sealEnv(t, xk, pkKeys.Bundle(),
		logs.AKContextBytes(s.account, genuineRot.Hash(), nil), logs.AKPayload{AK: attackerAK}))
	want(t, err, logs.ErrEnvelope)
}

// TestRule_AB_FakeAccount: the server builds a fake account log with the genuine account id and genesis kid (a
// removed authority knows the identity-0 key, formal finding F2) that copies the genuine passkey record and
// encrypts its own AK to it. The binding tag covers the genuine genesis entry hash: ErrBinding.
func TestRule_AB_FakeAccount(t *testing.T) {
	s, d := newLogServer(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prfOut(1), pk, []byte("cred"), true, "key")
	logsOK(t, err)
	s.store(out)
	genuine, _ := s.log().Authority(pk)
	id0, attacker, fakeAK := d.Identity(), crypto.GenerateAuthorityKeys(), prfOut(9)
	pv, _ := s.log().PersonalVault()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: s.account}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: s.account, Identity: logs.KeyOf(id0.Bundle()),
			Authority: logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(attacker.Bundle()),
				Name: bytes.Repeat([]byte{1}, 100), Storage: logs.StorageHardware},
			AKCommit: logs.AKCommit(s.account, 0, fakeAK), PersonalVault: pv, MinVersion: 1}})
	logsOK(t, err)
	fake := []*logs.Entry{g.Sign(id0, attacker)}
	add := next(t, s.account, fake, logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: genuine.AuthorityRecord}).
		Sign(attacker)
	fake = append(fake, add)
	envs := account.Envelopes{{Entry: add.Hash(), Recipient: genuine.Kid()}: sealEnv(t, attacker, genuine.Bundle.B,
		logs.AKContextBytes(s.account, add.Hash(), nil), logs.AKPayload{AK: fakeAK})}
	_, _, err = account.UnlockWithPasskey(s.account, account.PasskeyUnlock{Served: fake, Envelopes: envs, Authority: pk,
		PRF: prfOut(1)}, logsOpts("phone"))
	want(t, err, logs.ErrBinding)
}

// TestRule_FR_AccountFork: two clients see conflicting entries at the same seq; a resolve-fork not signed by a
// recovery authority is rejected; a valid one lets the abandoned client switch, but only on its user's explicit
// decision (AcceptResolution).
func TestRule_FR_AccountFork(t *testing.T) {
	s, d := newLogServer(t)
	codes, out, err := d.AddRecoveryCodes()
	logsOK(t, err)
	s.store(out)
	e := s.pair(d, "phone")
	personal := s.personal()
	offline, err := e.AddCredential([]byte("e"), "e") // the server acknowledges e's entry, then withholds it
	logsOK(t, err)
	logsOK(t, e.Acknowledge(offline.Account[0].Ref())) // (an entry never acknowledged is a lost race, 05 §18)
	out, err = d.AddCredential([]byte("d"), "d")
	logsOK(t, err)
	s.store(out)
	err = e.Sync(s.served())
	want(t, err, logs.ErrFork)
	_, err = e.AddCredential([]byte("x"), "x")
	want(t, err, logs.ErrFork) // FR-4: writes stopped
	// A resolve-fork signed by a device is rejected.
	bad := next(t, s.account, s.entries, logs.TypeResolveFork, logs.ResolveForkBody{Abandoned: offline.Account[0].Ref()}).
		Sign(stealKeys(t, d))
	want(t, s.log().Append(bad), logs.ErrUnauthorised)
	// d resolves with a recovery code, keeping the server's branch.
	out, err = d.ResolveFork(account.ResolveParams{Keep: s.served(), Abandon: offline.Account[0].Ref(), Code: codes[0],
		Envelopes: s.envs, Remove: nil, Personal: personal})
	logsOK(t, err)
	s.store(out)
	// The abandoned client never switches on its own (FR-4); its user accepts the resolution explicitly (FR-5).
	want(t, e.Sync(s.served()), logs.ErrFork)
	_, err = e.AcceptResolution(s.served())
	logsOK(t, err)
	if e.Forked() {
		t.Fatal("abandoned client still stopped after accepting the resolution")
	}
}

// TestRule_FR_ResolveForkRemovedAuthority (security review of phase 1, FR-4, FR-5, AL-9, AL-10): a removed
// authority and the server fork the account log before the removal and "resolve" the fork on their branch. Two
// variants: the stolen device e (removed by d) adds a recovery authority of its own that signs the resolve-fork;
// a used recovery code r (removed by d) adds an attacker device and signs the resolve-fork itself. Both forged
// branches remove d and install an attacker identity. d never switches on Sync (logs.ErrFork, writes stopped), and
// even the explicit resolution is refused (FR-5): the removed authorities stay removed.
func TestRule_FR_ResolveForkRemovedAuthority(t *testing.T) {
	name := make([]byte, crypto.Overhead+4)
	for _, variant := range []string{"removed device", "used recovery code"} {
		s, d := newLogServer(t)
		codes, out, err := d.AddRecoveryCodes()
		logsOK(t, err)
		s.store(out)
		e := s.pair(d, "phone")
		logsOK(t, d.Sync(s.served()))
		prefix := append([]*logs.Entry{}, s.entries...)
		var removed logs.ID
		var signer *crypto.AuthorityKeys // the removed authority's keys, handed to the server
		if variant == "removed device" {
			removed, signer = e.Authority(), stealKeys(t, e)
		} else {
			code, err := crypto.ParseCode(codes[0])
			logsOK(t, err)
			for _, a := range d.Log().Authorities() {
				k, err := crypto.DeriveAuthorityKeysOf(testGen(), code, a.ID[:])
				logsOK(t, err)
				if a.Kind == logs.AuthorityRecovery && k.Kid() == a.Kid() {
					removed, signer = a.ID, k
				}
			}
		}
		out, err = d.RemoveAndRotate(logs.ReasonRemoval, s.personal(), removed)
		logsOK(t, err)
		s.store(out)
		logsOK(t, d.Sync(s.served()))
		removedKid := signer.Kid()

		// The forged branch from the fork point on.
		forged := append([]*logs.Entry{}, prefix...)
		add := func(typ string, body any, keys ...*crypto.AuthorityKeys) {
			forged = append(forged, next(t, s.account, forged, typ, body).Sign(keys...))
		}
		bind, set, idx := logs.Hash{1}, logs.NewID(), uint64(0)
		mk, rk := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
		resolver := signer
		if variant == "removed device" {
			add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: logs.AuthorityRecord{ID: logs.NewID(),
				Kind: logs.AuthorityRecovery, Bundle: logs.KeyOf(rk.Bundle()), Name: name, Bind: &bind, Set: &set,
				Index: &idx}}, signer)
			resolver = rk
		} else {
			add(logs.TypeAddAuthority, logs.AddAuthorityBody{Authority: logs.AuthorityRecord{ID: logs.NewID(),
				Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(mk.Bundle()), Name: name, Storage: logs.StorageSoftware}},
				signer)
		}
		abandoned := s.entries[len(prefix)] // the own removal: the first differing entry
		if variant == "removed device" {
			// As in the review's reproduction, the resolve-fork abandons the own rotate (one after the fork point),
			// so that the resolver added on the forged branch was active at abandoned.seq − 1 there (AL-9).
			add(logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte{1}, Name: name}, resolver)
			abandoned = s.entries[len(prefix)+1]
		}
		add(logs.TypeResolveFork, logs.ResolveForkBody{Abandoned: abandoned.Ref()}, resolver)
		remover := signer
		if variant == "used recovery code" {
			remover = mk
		}
		add(logs.TypeRemoveAuthority, logs.RemoveAuthorityBody{Authority: d.Authority()}, remover)
		idA := crypto.GenerateAuthorityKeys()
		rotator := signer
		if variant == "used recovery code" {
			rotator = mk
		}
		add(logs.TypeRotate, logs.RotateBody{Epoch: d.Log().Epoch().Epoch, AKCommit: logs.Hash{2}, AKPrev: logs.Hash{3},
			Identity: logs.KeyOf(idA.Bundle()), IdentityWrap: logs.Hash{4}, PersonalEpoch: 1, Reason: logs.ReasonFork},
			rotator, idA)
		if _, err := logs.ReplayAccount(s.account, wire(t, forged)); err != nil {
			t.Fatalf("%s: the forged branch must be valid on its own: %v", variant, err)
		}

		head := d.Log().Head()
		want(t, d.Sync(wire(t, forged)), logs.ErrFork)
		_, err = d.AddCredential([]byte("x"), "x")
		want(t, err, logs.ErrFork) // FR-4: writes stopped
		_, err = d.AcceptResolution(wire(t, forged))
		want(t, err, logs.ErrFork)
		if d.Log().Head() != head {
			t.Fatalf("%s: the device switched", variant)
		}
		if _, active := d.Log().ActiveByKid(removedKid); active {
			t.Fatalf("%s: the removed authority is active again", variant)
		}
		if d.Log().Epoch().Identity.Kid() == idA.Kid() {
			t.Fatalf("%s: attacker identity installed", variant)
		}
	}
}

// TestAttack_BW02_KeyRotation: fresh AKs or TKs encrypted to the user without a matching entry.
func TestAttack_BW02_KeyRotation(t *testing.T) {
	s, d := newLogServer(t)
	pk := logs.NewID()
	out, err := d.AddPasskey(prfOut(1), pk, []byte("cred"), true, "key")
	logsOK(t, err)
	s.store(out)
	dk := stealKeys(t, d)
	pkKeys, err := crypto.DeriveAuthorityKeysOf(testGen(), prfOut(1), pk[:])
	logsOK(t, err)
	l := s.log()
	// AK for an entry that does not exist.
	nowhere := logs.Hash{1}
	_, _, err = l.OpenAK(pkKeys, nowhere, nil, sealEnv(t, dk, pkKeys.Bundle(), logs.AKContextBytes(s.account, nowhere, nil),
		logs.AKPayload{AK: prfOut(5)}))
	want(t, err, logs.ErrEnvelope)
	// A fresh AK for the passkey's real add-authority entry: ak_commit mismatch.
	add := s.entries[len(s.entries)-1].Hash()
	_, _, err = l.OpenAK(pkKeys, add, nil, sealEnv(t, dk, pkKeys.Bundle(), logs.AKContextBytes(s.account, add, nil),
		logs.AKPayload{AK: prfOut(5)}))
	want(t, err, logs.ErrEnvelope)
	// Vault: a TK envelope for a non-existent entry, and a grant whose envelope carries a TK that does not match
	// tk_commit.
	s2, d2 := newLogServer(t)
	dir := logs.NewDirectory()
	logsOK(t, dir.AddAccount(s.log()))
	logsOK(t, dir.AddAccount(s2.log()))
	vault := logs.NewID()
	owner := s.log().Ref()
	recipient := s2.log().Ref()
	signers := []logs.Signer{{Account: s.account, Ref: s.log().Head()}}
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Type: logs.TypeGenesis,
		Body: logs.VaultGenesisBody{Vault: vault, Owner: logs.Owner{Account: &owner}, Kind: logs.VaultShared,
			TKCommit: logs.TKCommit(vault, 0, prfOut(3))}, Signers: signers})
	logsOK(t, err)
	g = g.Sign(d.Identity())
	ctx := logs.TKContextBytes(vault, 0, s2.account)
	env := sealEnv(t, d.Identity(), d2.Identity().Bundle(), ctx, logs.TKPayload{First: 0, TKs: [][]byte{prfOut(4)}})
	h := g.Hash()
	grant, err := logs.NewEntry(logs.Draft{Log: g.Log, Seq: 1, Prev: &h, Type: logs.TypeGrant,
		Body: logs.GrantBody{Principal: logs.Principal{Account: &recipient}, Bundle: logs.KeyOf(d2.Identity().Bundle()),
			Role: logs.RoleRead, Envelope: logs.HashOf(env)}, Signers: signers})
	logsOK(t, err)
	v, err := logs.ReplayVault(vault, dir, []*logs.Entry{g, grant.Sign(d.Identity())})
	logsOK(t, err)
	_, err = v.OpenTK(d2.Identity(), s2.account, logs.Hash{9}, env)
	want(t, err, logs.ErrEnvelope)
	_, err = v.OpenTK(d2.Identity(), s2.account, grant.Hash(), env)
	want(t, err, logs.ErrTKCommit)
}

// orgOf builds an org log owned by the given device's account, with the given members added by the owner.
func orgOf(t *testing.T, dir *logs.Directory, owner *logServer, od *account.Device, members ...*logServer) *logs.OrgLog {
	t.Helper()
	org := logs.NewID()
	signers := []logs.Signer{{Account: owner.account, Ref: owner.log().Head()}}
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindOrg, ID: org}, Type: logs.TypeGenesis,
		Body: logs.OrgGenesisBody{Org: org, Owner: owner.log().Ref(), Threshold: 1}, Signers: signers})
	logsOK(t, err)
	es := []*logs.Entry{g.Sign(od.Identity())}
	for _, m := range members {
		h := es[len(es)-1].Hash()
		e, err := logs.NewEntry(logs.Draft{Log: g.Log, Seq: uint64(len(es)), Prev: &h, Type: logs.TypeAddMember,
			Body: logs.AddMemberBody{Member: m.log().Ref(), Role: logs.OrgMember}, Signers: signers})
		logsOK(t, err)
		es = append(es, e.Sign(od.Identity()))
	}
	o, err := logs.ReplayOrg(org, dir, es)
	logsOK(t, err)
	return o
}

// TestAttack_BW08_OrgInjection: the server adds the user to a self-made org; its owner is not pinned (OL-4).
func TestAttack_BW08_OrgInjection(t *testing.T) {
	user, _ := newLogServer(t)
	evil, ed := newLogServer(t)
	dir := logs.NewDirectory()
	logsOK(t, dir.AddAccount(user.log()))
	logsOK(t, dir.AddAccount(evil.log()))
	o := orgOf(t, dir, evil, ed, user)
	want(t, o.Anchored(user.account, dir.Pinned), logs.ErrUnauthorised)
	logsOK(t, dir.PinAccount(evil.log().Ref()))
	logsOK(t, o.Anchored(user.account, dir.Pinned)) // only after the user pinned (verified) the owner
	engineOrgInjection(t)
}

// TestAttack_BW09_OrgOverwrite: the server replaces the org genesis or an admin's genesis kid.
func TestAttack_BW09_OrgOverwrite(t *testing.T) {
	owner, od := newLogServer(t)
	member, _ := newLogServer(t)
	dir := logs.NewDirectory()
	logsOK(t, dir.AddAccount(owner.log()))
	logsOK(t, dir.AddAccount(member.log()))
	logsOK(t, dir.PinAccount(owner.log().Ref()))
	o := orgOf(t, dir, owner, od, member)
	logsOK(t, dir.PinOrg(o.Ref()))
	logsOK(t, dir.AddOrg(o))
	// Another org log with the same id and another genesis.
	other := logs.NewOrgLog(o.Ref().Org, dir)
	want(t, dir.AddOrg(other), crypto.ErrKeyChanged)
	_, err := dir.Org(logs.OrgRef{Org: o.Ref().Org, Genesis: logs.Hash{1}})
	want(t, err, crypto.ErrKeyChanged)
	// The owner's account log replaced by one with another genesis kid.
	fake := fakeAccount(t, owner.account)
	want(t, dir.AddAccount(fake), crypto.ErrKeyChanged)
	engineOrgOverwrite(t)
}

// fakeAccount builds a valid account log with the given id and a fresh genesis.
func fakeAccount(t *testing.T, id logs.ID) *logs.AccountLog {
	t.Helper()
	idk, dev := crypto.GenerateAuthorityKeys(), crypto.GenerateAuthorityKeys()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: id}, Type: logs.TypeGenesis,
		Body: logs.GenesisBody{Account: id, Identity: logs.KeyOf(idk.Bundle()),
			Authority: logs.AuthorityRecord{ID: logs.NewID(), Kind: logs.AuthorityDevice, Bundle: logs.KeyOf(dev.Bundle()),
				Name: bytes.Repeat([]byte{1}, 100), Storage: logs.StorageHardware}, MinVersion: 1}})
	logsOK(t, err)
	l, err := logs.ReplayAccount(id, []*logs.Entry{g.Sign(idk, dev)})
	logsOK(t, err)
	return l
}

// sharingKeySubstitution: the server substitutes the recipient's genesis (account log) or names another genesis
// in a grant (PN-1…PN-3, VL-3).
func sharingKeySubstitution(t *testing.T) {
	sharer, sd := newLogServer(t)
	recipient, _ := newLogServer(t)
	dir := logs.NewDirectory()
	logsOK(t, dir.AddAccount(sharer.log()))
	logsOK(t, dir.PinAccount(recipient.log().Ref()))
	want(t, dir.AddAccount(fakeAccount(t, recipient.account)), crypto.ErrKeyChanged)
	logsOK(t, dir.AddAccount(recipient.log()))
	// A grant whose principal carries another genesis kid.
	vault := logs.NewID()
	owner := sharer.log().Ref()
	signers := []logs.Signer{{Account: sharer.account, Ref: sharer.log().Head()}}
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Type: logs.TypeGenesis,
		Body:    logs.VaultGenesisBody{Vault: vault, Owner: logs.Owner{Account: &owner}, Kind: logs.VaultShared},
		Signers: signers})
	logsOK(t, err)
	v, err := logs.ReplayVault(vault, dir, []*logs.Entry{g.Sign(sd.Identity())})
	logsOK(t, err)
	wrong := recipient.log().Ref()
	wrong.Genesis = crypto.Kid{1}
	h := g.Hash()
	grant, err := logs.NewEntry(logs.Draft{Log: g.Log, Seq: 1, Prev: &h, Type: logs.TypeGrant,
		Body: logs.GrantBody{Principal: logs.Principal{Account: &wrong}, Bundle: logs.KeyOf(sd.Identity().Bundle()),
			Role: logs.RoleRead}, Signers: signers})
	logsOK(t, err)
	want(t, v.Append(grant.Sign(sd.Identity())), crypto.ErrKeyChanged)
	engineSharingKey(t)
}

// TestAttack_LP07_SharingKey: recipient identity substitution at the pinning level.
func TestAttack_LP07_SharingKey(t *testing.T) { sharingKeySubstitution(t) }

// TestAttack_DL02_SharingKey: as LP07.
func TestAttack_DL02_SharingKey(t *testing.T) { sharingKeySubstitution(t) }

// TestAttack_BW12_Downgrade: an entry announcing an older (or unknown) format version.
func TestAttack_BW12_Downgrade(t *testing.T) {
	s, _ := newLogServer(t)
	var m map[string]any
	logsOK(t, cbor.Unmarshal(s.entries[0].Encode(), &m))
	for _, v := range []uint64{0, logs.Version + 1} {
		m["v"] = v
		b, err := cbor.Marshal(m)
		logsOK(t, err)
		_, err = logs.Decode(b)
		want(t, err, logs.ErrUnsupportedVersion)
	}
}

// TestRule_EV_FormatVersions (03 EV-1…EV-3, OI-154): an entry of a format version above the client's stops the log
// with "update needed" before its unknown keys are decoded, whoever serves it; a temporary grant (format version
// 2, 15 TG-3) that a malicious vault admin labels with the base version, as if it had no until, is an integrity
// failure on every client that implements the key, so no client takes it for a permanent grant.
func TestRule_EV_FormatVersions(t *testing.T) {
	admin, ad := newLogServer(t)
	m, md := newLogServer(t)
	dir := logs.NewDirectory()
	for _, s := range []*logServer{admin, m} {
		logsOK(t, dir.AddAccount(s.log()))
	}
	vault := logs.NewID()
	owner := admin.log().Ref()
	signers := []logs.Signer{{Account: admin.account, Ref: admin.log().Head()}}
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Type: logs.TypeGenesis,
		Body: logs.VaultGenesisBody{Vault: vault, Owner: logs.Owner{Account: &owner}, Kind: logs.VaultShared,
			TKCommit: logs.TKCommit(vault, 0, prfOut(1))}, Signers: signers})
	logsOK(t, err)
	g = g.Sign(ad.Identity())
	h := g.Hash()
	ref := m.log().Ref()
	body := logs.GrantBody{Principal: logs.Principal{Account: &ref}, Bundle: logs.KeyOf(md.Identity().Bundle()),
		Role: logs.RoleRead, Envelope: logs.Hash{1}, Until: 1000 + 3600}
	grant, err := logs.NewEntry(logs.Draft{Log: g.Log, Seq: 1, Prev: &h, Time: 1000, Type: logs.TypeGrant, Body: body,
		Signers: signers})
	logsOK(t, err)
	if grant.V != 2 {
		t.Fatalf("a temporary grant is written with version %d", grant.V)
	}
	_, err = logs.ReplayVault(vault, dir, []*logs.Entry{g, grant.Sign(ad.Identity())})
	logsOK(t, err)
	// The admin claims the base version for the temporary grant.
	mislabelled := grant.WithSigs(nil)
	mislabelled.V = logs.BaseVersion
	_, err = logs.ReplayVault(vault, dir, []*logs.Entry{g, mislabelled.Sign(ad.Identity())})
	want(t, err, logs.ErrMalformed)
	// A later version with a key this client does not know: "update needed", also when the server made it up.
	var raw map[string]any
	logsOK(t, cbor.Unmarshal(grant.Sign(ad.Identity()).Encode(), &raw))
	raw["v"], raw["later"] = logs.Version+1, true
	b, err := cbor.Marshal(raw)
	logsOK(t, err)
	_, err = logs.Decode(b)
	want(t, err, logs.ErrUnsupportedVersion)
}

// TestRule_H4_TKCommit: a malicious admin gives two members different TKs for one epoch; the member whose TK does
// not match tk_commit stops with ErrTKCommit. (A server that swaps envelopes between epochs is caught earlier: the
// entry references H(envelope) and the ctx names the epoch, so the swap fails with ErrEnvelope.)
func TestRule_H4_TKCommit(t *testing.T) {
	admin, ad := newLogServer(t)
	m1, d1 := newLogServer(t)
	m2, d2 := newLogServer(t)
	dir := logs.NewDirectory()
	for _, s := range []*logServer{admin, m1, m2} {
		logsOK(t, dir.AddAccount(s.log()))
	}
	vault := logs.NewID()
	owner := admin.log().Ref()
	signers := []logs.Signer{{Account: admin.account, Ref: admin.log().Head()}}
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Type: logs.TypeGenesis,
		Body: logs.VaultGenesisBody{Vault: vault, Owner: logs.Owner{Account: &owner}, Kind: logs.VaultShared,
			TKCommit: logs.TKCommit(vault, 0, prfOut(1))}, Signers: signers})
	logsOK(t, err)
	entries := []*logs.Entry{g.Sign(ad.Identity())}
	grant := func(m *logServer, d *account.Device, tk crypto.Secret) ([]byte, *logs.Entry) {
		env := sealEnv(t, ad.Identity(), d.Identity().Bundle(), logs.TKContextBytes(vault, 0, m.account),
			logs.TKPayload{First: 0, TKs: [][]byte{tk}})
		h := entries[len(entries)-1].Hash()
		ref := m.log().Ref()
		e, err := logs.NewEntry(logs.Draft{Log: g.Log, Seq: uint64(len(entries)), Prev: &h, Type: logs.TypeGrant,
			Body: logs.GrantBody{Principal: logs.Principal{Account: &ref}, Bundle: logs.KeyOf(d.Identity().Bundle()),
				Role: logs.RoleRead, Envelope: logs.HashOf(env)}, Signers: signers})
		logsOK(t, err)
		e = e.Sign(ad.Identity())
		entries = append(entries, e)
		return env, e
	}
	env1, e1 := grant(m1, d1, prfOut(1))
	env2, e2 := grant(m2, d2, prfOut(2))
	v, err := logs.ReplayVault(vault, dir, entries)
	logsOK(t, err)
	_, err = v.OpenTK(d1.Identity(), m1.account, e1.Hash(), env1)
	logsOK(t, err)
	_, err = v.OpenTK(d2.Identity(), m2.account, e2.Hash(), env2)
	want(t, err, logs.ErrTKCommit)
	_, err = v.OpenTK(d2.Identity(), m2.account, e2.Hash(), env1) // swapped envelope
	want(t, err, logs.ErrEnvelope)
	engineTKCommit(t)
}

// TestRule_M2_OrgAnchoring: a member added by an admin the client has not pinned receives no key material (OL-4).
func TestRule_M2_OrgAnchoring(t *testing.T) {
	owner, od := newLogServer(t)
	admin, aad := newLogServer(t)
	member, _ := newLogServer(t)
	dir := logs.NewDirectory()
	for _, s := range []*logServer{owner, admin, member} {
		logsOK(t, dir.AddAccount(s.log()))
	}
	o := orgOf(t, dir, owner, od, admin)
	es := o.Entries()
	// owner makes admin an admin (quorum format, threshold 1), admin adds the member.
	h := es[len(es)-1].Hash()
	oSigner := logs.Signer{Account: owner.account, Ref: owner.log().Head()}
	sr, err := logs.NewEntry(logs.Draft{Log: es[0].Log, Seq: uint64(len(es)), Prev: &h, Type: logs.TypeSetRole,
		Body: logs.OrgSetRoleBody{Member: admin.account, Role: logs.OrgAdmin}, Signers: []logs.Signer{oSigner},
		Proposal: &logs.ProposalRef{ID: logs.NewID(), Expiry: 1}})
	logsOK(t, err)
	es = append(es, logs.SignQuorum(sr, od.Identity(), oSigner))
	h2 := es[len(es)-1].Hash()
	am, err := logs.NewEntry(logs.Draft{Log: es[0].Log, Seq: uint64(len(es)), Prev: &h2, Type: logs.TypeAddMember,
		Body:    logs.AddMemberBody{Member: member.log().Ref(), Role: logs.OrgMember},
		Signers: []logs.Signer{{Account: admin.account, Ref: admin.log().Head()}}})
	logsOK(t, err)
	es = append(es, am.Sign(aad.Identity()))
	o, err = logs.ReplayOrg(o.Ref().Org, dir, es)
	logsOK(t, err)
	logsOK(t, dir.PinAccount(owner.log().Ref()))
	want(t, o.Anchored(member.account, dir.Pinned), logs.ErrUnauthorised)
	logsOK(t, dir.PinAccount(admin.log().Ref()))
	logsOK(t, o.Anchored(member.account, dir.Pinned))
	engineOrgAnchoring(t)
}

// TestAttack_BW01_AutoEnrolment: the server injects an org policy "auto-enrol recovery": unknown entry type,
// ErrMalformed; nothing is sent.
func TestAttack_BW01_AutoEnrolment(t *testing.T) {
	owner, od := newLogServer(t)
	dir := logs.NewDirectory()
	logsOK(t, dir.AddAccount(owner.log()))
	o := orgOf(t, dir, owner, od)
	es := o.Entries()
	h := es[len(es)-1].Hash()
	e, err := logs.NewEntry(logs.Draft{Log: es[0].Log, Seq: uint64(len(es)), Prev: &h, Type: "auto-enrol-recovery",
		Body: logs.AnchorBody{}, Signers: []logs.Signer{{Account: owner.account, Ref: owner.log().Head()}}})
	logsOK(t, err)
	want(t, o.Append(e.Sign(od.Identity())), logs.ErrMalformed)
}

// TestRule_FR_ResolutionCarriesRemovals (formal finding F3, 03 FR-5 v/vi, 05 §5 step 4): the laptop removes the
// stolen phone and rotates after a harmless entry; the server withholds both from the tablet, which appends its own
// harmless entry at the same seq. The user resolves on the tablet, keeping its branch. A resolution that does not
// remove the stolen phone is refused by the laptop; one whose tail after the resolve-fork is signed by the stolen
// phone is refused as well; the resolution that carries the removal over (the tablet fetched the laptop's branch)
// is accepted, the stolen phone stays removed, and later entries it signs are refused (distrust).
func TestRule_FR_ResolutionCarriesRemovals(t *testing.T) {
	s, laptop := newLogServer(t)
	codes, out, err := laptop.AddRecoveryCodes()
	logsOK(t, err)
	s.store(out)
	tablet := s.pair(laptop, "tablet")
	stolen := s.pair(laptop, "stolen")
	logsOK(t, laptop.Sync(s.served()))
	logsOK(t, tablet.Sync(s.served()))
	stolenKeys := stealKeys(t, stolen)
	prefix, prefixVault := append([]*logs.Entry{}, s.entries...), append([]*logs.Entry{}, s.vault...)
	personal0 := s.personal()

	// Branch A (laptop): a harmless entry, then the removal of the stolen phone and the rotation.
	out, err = laptop.AddCredential([]byte("a1"), "a1")
	logsOK(t, err)
	s.store(out)
	logsOK(t, laptop.Acknowledge(laptop.Log().Head()))
	out, err = laptop.RemoveAndRotate(logs.ReasonRemoval, s.personal(), stolen.Authority())
	logsOK(t, err)
	s.store(out)
	logsOK(t, laptop.Acknowledge(laptop.Log().Head()))
	branchA := append([]*logs.Entry{}, s.entries...)
	f := uint64(len(prefix))

	// Branch B (tablet): its own harmless entry at seq f.
	out, err = tablet.AddCredential([]byte("b1"), "b1")
	logsOK(t, err)
	logsOK(t, tablet.Acknowledge(tablet.Log().Head()))
	branchB := append(append([]*logs.Entry{}, prefix...), out.Account...)
	s.entries, s.vault = branchB, prefixVault
	want(t, laptop.Sync(wire(t, branchB)), logs.ErrFork)

	resolve := func(abandoned []*logs.Entry) []*logs.Entry {
		t.Helper()
		r, err := tablet.ResolveFork(account.ResolveParams{Keep: wire(t, branchB), Abandon: branchA[f].Ref(),
			Code: codes[0], Envelopes: s.envs, Personal: personal0, Abandoned: abandoned})
		logsOK(t, err)
		r.AddTo(s.envs) // the envelopes of the resolution
		logsOK(t, tablet.Discard())
		return append(append([]*logs.Entry{}, branchB...), r.Account...)
	}
	// 1. Keeping the tablet's branch without the laptop's removal: refused (FR-5 vi).
	_, err = laptop.AcceptResolution(wire(t, resolve(nil)))
	want(t, err, logs.ErrFork)
	// 2. A tail after the resolve-fork signed by the stolen phone: refused (FR-5 v).
	carried := resolve(wire(t, branchA))
	var rf int
	for i, e := range carried {
		if e.Type == logs.TypeResolveFork {
			rf = i
		}
	}
	tail := append(append([]*logs.Entry{}, carried[:rf+1]...),
		next(t, s.account, carried[:rf+1], logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("x"),
			Name: make([]byte, crypto.Overhead+4)}).Sign(stolenKeys))
	_, err = laptop.AcceptResolution(wire(t, tail))
	want(t, err, logs.ErrFork)
	// 3. The resolution that carries the removal over is accepted; the stolen phone stays removed.
	r, err := tablet.ResolveFork(account.ResolveParams{Keep: wire(t, branchB), Abandon: branchA[f].Ref(),
		Code: codes[0], Envelopes: s.envs, Personal: personal0, Abandoned: wire(t, branchA)})
	logsOK(t, err)
	r.AddTo(s.envs)
	s.entries = append(append([]*logs.Entry{}, branchB...), r.Account...)
	logsOK(t, tablet.Acknowledge(tablet.Log().Head()))
	_, err = laptop.AcceptResolution(s.served())
	logsOK(t, err)
	if _, active := laptop.Log().ActiveByKid(stolenKeys.Kid()); active {
		t.Fatal("the stolen phone is active on the accepted branch")
	}
	_, err = laptop.AdoptRotation(s.envs)
	logsOK(t, err)
	for _, env := range r.Envelopes {
		if env.Recipient == stolenKeys.Kid() {
			t.Fatal("the resolution sealed its AK to the stolen phone")
		}
	}
	late := next(t, s.account, s.entries, logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("y"),
		Name: make([]byte, crypto.Overhead+4)}).Sign(stolenKeys)
	want(t, laptop.Sync(wire(t, append(append([]*logs.Entry{}, s.entries...), late))), logs.ErrUnauthorised)
}

// testGen returns the generation of the tests' accounts: testGeneration, or generation 1 for 0.
func testGen() uint64 {
	if testGeneration == 0 {
		return crypto.Generation
	}
	return testGeneration
}
