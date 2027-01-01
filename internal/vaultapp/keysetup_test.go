package vaultapp

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// keyDesk is a fresh installation with a confirmed key (attestation chained to the test list) and a second key
// without attestation, which the test plugs in by swapping the opener.
type keyDesk struct {
	*desk
	confirmed, plain *ctaptest.Authenticator
	// attested makes a further confirmed key.
	attested func(tamper func(cmd byte, resp []byte) []byte) *ctaptest.Authenticator
}

func newKeyDesk(t *testing.T, w *world) *keyDesk {
	t.Helper()
	x := w.desk()
	leaf, chain, list := ctaptest.Attestation(x.app.cfg.Clock.Now())
	x.app.cfg.Attestation = list
	attested := func(tamper func(cmd byte, resp []byte) []byte) *ctaptest.Authenticator {
		return ctaptest.New(ctaptest.Config{BuiltInUV: true, AttestationKey: leaf, AttestationChain: chain, Tamper: tamper})
	}
	k := &keyDesk{desk: x, confirmed: attested(nil), plain: ctaptest.New(ctaptest.Config{BuiltInUV: true}),
		attested: attested}
	k.plug(k.confirmed)
	return k
}

func (k *keyDesk) plug(a *ctaptest.Authenticator) { k.app.cfg.SecurityKeys = a.Opener() }

// TestKeySetup (05 §1.1 steps 1–6, 07 KS-14, KS-14c, KS-14f): the keys are anchored before the account exists, the
// storage follows their checks, nothing is written or sent before a code is typed back, then the record (key store
// "security-key", no Secret Service item) and the account; the key opens the device afterwards.
func TestKeySetup(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	st, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	if len(st.Keys) != 0 || st.Storage != logs.StorageSoftware || st.Max != maxKeys {
		t.Fatalf("begin %+v", st)
	}
	_, err = x.b.FinishKeySetup()
	wantCode(t, err, CodeInvalid) // no key yet
	st, err = x.b.EnrollSetupKey("")
	must(t, err)
	if len(st.Keys) != 1 || !st.Keys[0].Confirmed || st.Keys[0].Model != "Test Key" || st.Storage != logs.StorageHardware {
		t.Fatalf("first key %+v", st)
	}
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeKeyEnrolled) // the same key again
	x.plug(x.plain)
	st, err = x.b.EnrollSetupKey("")
	must(t, err)
	if len(st.Keys) != 2 || st.Keys[1].Confirmed || st.Keys[1].Model != "" || st.Storage != logs.StorageSoftware {
		t.Fatalf("second key %+v", st)
	}
	st, err = x.b.RemoveSetupKey(st.Keys[1].ID)
	must(t, err)
	if len(st.Keys) != 1 || st.Storage != logs.StorageHardware {
		t.Fatalf("after the removal %+v", st)
	}
	for _, id := range []string{"", "nope"} { // before and after every id
		_, err = x.b.RemoveSetupKey(id)
		wantCode(t, err, CodeNotFound)
	}
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound) // the account exists locally: no more keys in this setup
	_, err = x.b.RemoveSetupKey(st.Keys[0].ID)
	wantCode(t, err, CodeNotFound)
	_, err = x.b.FinishKeySetup()
	wantCode(t, err, CodeNotFound)
	r, err := x.b.ConfirmAccount("wrong")
	must(t, err)
	if r.Stored || r.AttemptsLeft != 2 || fileExists(x.dir+"/"+fileDevice) || w.net.handles["carol"] != (logs.ID{}) {
		t.Fatalf("wrong code %+v", r)
	}
	r, err = x.b.ConfirmAccount(sheet.Codes[3])
	must(t, err)
	if !r.Stored || x.app.LockState() != Unlocked || x.app.onboard != nil || x.app.pendingSetup() {
		t.Fatalf("created %+v", r)
	}
	if len(x.store.secrets) != 0 {
		t.Fatal("a Secret Service item for a key device")
	}
	rec, err := x.app.loadRecord()
	must(t, err)
	if rec.KeyStore != keyStoreKeys || rec.StoreID != "" || len(rec.SecurityKeys) != 1 || !rec.SecurityKeys[0].Check.Passed {
		t.Fatalf("record %+v", rec)
	}
	if a, ok := x.app.s.d.Log().Authority(rec.Authority); !ok || a.Storage != logs.StorageHardware {
		t.Fatalf("authority %+v", a)
	}
	ks, err := x.b.GetSecurityKey()
	must(t, err)
	if ks.KeyStoreCopy || ks.SetupPending || ks.SetupRefused || len(ks.Keys) != 1 || ks.Keys[0].Model != "Test Key" {
		t.Fatalf("keys %+v", ks)
	}
	id, err := x.b.CreateItem(x.app.s.personal().String(), ItemDraft{Type: "note", Title: "mit Schlüssel"})
	must(t, err)
	must(t, x.b.Lock())
	x.plug(x.confirmed)
	must(t, x.b.UnlockWithSecurityKey(""))
	if _, err := x.b.GetItem(id); err != nil {
		t.Fatal(err)
	}
	// The sheet recovers the account elsewhere (05 §4).
	y := w.desk()
	must(t, func() error {
		_, err := y.b.StartRecovery(RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "tablet"})
		return err
	}())
	must(t, y.b.FinishRecovery(sheet.Codes[0], nil))
}

// TestKeySetupSoftware: a key whose origin is not confirmed makes the device "software" (07 KS-14c, after the
// warning of SK-4a in the UI).
func TestKeySetupSoftware(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	x.plug(x.plain)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	w.net.signInErr = sync.ErrForbidden // CreateAccount answers: the device does not sign in as well
	r, err := x.app.ConfirmAccount(t.Context(), sheet.Codes[0])
	must(t, err)
	if !r.Stored {
		t.Fatalf("confirm %+v", r)
	}
	rec, err := x.app.loadRecord()
	must(t, err)
	if a, _ := x.app.s.d.Log().Authority(rec.Authority); a.Storage != logs.StorageSoftware {
		t.Fatalf("storage %s", a.Storage)
	}
}

// TestKeySetupResume (05 §1.1 step 6): the setup is stored before the server is asked; an unreachable server keeps
// it for the next unlock with the key, a failure at any later call is resumed by the next unlock (the uploads repeat),
// and the device ends up as if created at once.
func TestKeySetupResume(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	w.net.createErr, w.net.signInErr = client.ErrUnavailable, client.ErrUnavailable
	_, err = x.b.ConfirmAccount(sheet.Codes[1])
	wantCode(t, err, CodeUnavailable)
	if x.app.LockState() != Locked || !fileExists(x.dir+"/"+fileDevice) {
		t.Fatal("not stored")
	}
	ks, err := x.b.GetSecurityKey()
	must(t, err)
	if !ks.SetupPending || ks.SetupRefused || ks.KeyStoreCopy {
		t.Fatalf("pending %+v", ks)
	}
	must(t, x.b.CancelSetup()) // not refused: nothing is discarded
	if !x.app.pendingSetup() {
		t.Fatal("an unreachable server discarded the setup")
	}
	if st, _ := x.b.GetSetup(); st.Kind != "ready" {
		t.Fatalf("setup %+v", st)
	}
	// Either call unreachable keeps the setup without a refusal.
	for _, c := range []struct{ create, signIn error }{
		{client.ErrUnavailable, sync.ErrForbidden}, {sync.ErrForbidden, client.ErrUnavailable}} {
		w.net.createErr, w.net.signInErr = c.create, c.signIn
		wantCode(t, x.app.UnlockWithSecurityKey(t.Context(), ""), CodeUnavailable)
		if x.app.setupRefused || x.app.LockState() != Locked || !x.app.pendingSetup() {
			t.Fatalf("%v, %v: refused", c.create, c.signIn)
		}
	}
	// The server refused the invite of an earlier attempt that did create the account: the sign-in completes it.
	w.net.createErr, w.net.signInErr = sync.ErrForbidden, nil
	for at := 1; ; at++ {
		w.net.calls, w.net.failAt = 0, at
		err := x.app.UnlockWithSecurityKey(t.Context(), "")
		w.net.failAt = 0
		if err == nil {
			break
		}
		if at > 60 {
			t.Fatalf("never resumed: %v", err)
		}
		if x.app.LockState() != Locked || !x.app.pendingSetup() {
			t.Fatalf("failure at call %d lost the setup", at)
		}
	}
	if x.app.pendingSetup() || x.app.LockState() != Unlocked {
		t.Fatal("not resumed")
	}
	// The last attempt may have failed only in the sync after the unlock (which does not fail the unlock).
	if sst, err := x.b.SyncNow(); err != nil || sst.Problem != nil {
		t.Fatalf("sync %+v %v", sst, err)
	}
	rep, err := x.b.GetSecurityReport()
	must(t, err)
	if len(rep.Devices) != 1 || rep.RecoveryCodes.Remaining != 8 {
		t.Fatalf("report %+v", rep)
	}
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithSecurityKey(""))
}

// TestKeySetupRefused (05 §1.1 step 6): the server refuses the invite and the sign-in: the setup never reached it, and
// CancelSetup discards it (only then); the installation is new again.
func TestKeySetupRefused(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	w.net.createErr, w.net.signInErr = sync.ErrForbidden, client.ErrUnauthenticated
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	wantCode(t, err, CodeSetupRefused)
	ks, err := x.b.GetSecurityKey()
	must(t, err)
	if !ks.SetupPending || !ks.SetupRefused {
		t.Fatalf("refused %+v", ks)
	}
	must(t, x.b.CancelSetup())
	if st, _ := x.b.GetSetup(); st.Kind != "new" || x.app.pendingSetup() || x.app.setupRefused {
		t.Fatalf("not discarded %+v", st)
	}
	must(t, x.b.CancelSetup()) // nothing left
	// A new setup works afterwards.
	w.net.createErr, w.net.signInErr = nil, nil
	_, err = x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
}

// TestKeySetupInputs: a setup with keys needs access to keys and valid inputs; without a running setup the key
// calls find nothing; a cancel drops the anchored keys with the platform secret.
func TestKeySetupInputs(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	_, err := x.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.RemoveSetupKey("x")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.FinishKeySetup()
	wantCode(t, err, CodeNotFound)
	req := newAccount()
	req.Invite = " "
	_, err = x.b.BeginKeySetup(req, false)
	wantCode(t, err, CodeInvalid)
	req = newAccount()
	req.Handle = ""
	_, err = x.b.BeginKeySetup(req, false)
	wantCode(t, err, CodeInvalid)
	// A key setup does not need a key store; a keystore setup does.
	noStore := New(Config{Dir: t.TempDir(), Net: w.net, Clock: w.clock, SecurityKeys: x.confirmed.Opener()})
	_, err = NewBindings(noStore).BeginKeySetup(newAccount(), false)
	must(t, err)
	// A recovery may join with keys (RecoverWithKeys): keys without a key store pass, neither of both does not.
	_, err = NewBindings(noStore).StartRecovery(RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "t"})
	wantCode(t, err, CodeNotFound)
	_, err = NewBindings(New(Config{Dir: t.TempDir(), Net: w.net, Clock: w.clock})).StartRecovery(
		RecoveryRequest{Server: origin, Handle: "carol", DeviceName: "t"})
	wantCode(t, err, CodeUnavailable)
	x.app.cfg.SecurityKeys = nil
	_, err = x.b.BeginKeySetup(newAccount(), false)
	wantCode(t, err, CodeUnavailable)
	x.plug(x.confirmed)
	_, err = x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	if bytes.Equal(x.app.onboard.ps, make([]byte, keystore.SecretSize)) {
		t.Fatal("no platform secret drawn")
	}
	// A setup with keys is not a keystore setup: StartAccount replaces it, and its platform secret is not in the store.
	if x.app.onboard.stored.id != "" || len(x.store.secrets) != 0 {
		t.Fatal("a key setup used the key store")
	}
	var st KeySetup
	for range maxKeys {
		x.plug(ctaptest.New(ctaptest.Config{BuiltInUV: true}))
		st, err = x.b.EnrollSetupKey("")
		must(t, err)
	}
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeInvalid) // four keys
	first := st.Keys[0].ID
	st, err = x.b.RemoveSetupKey(first)
	must(t, err)
	if len(st.Keys) != maxKeys-1 || slices.ContainsFunc(st.Keys, func(k SetupKey) bool { return k.ID == first }) {
		t.Fatalf("first key not removed %+v", st)
	}
	o := x.app.onboard
	deletes := x.store.deletes
	must(t, x.b.CancelSetup())
	if x.app.onboard != nil || o.ps[0]|o.ps[1]|o.ps[31] != 0 {
		t.Fatal("cancel kept the setup")
	}
	if x.store.deletes != deletes {
		t.Fatal("a key setup deleted a key store item")
	}
	if fileExists(x.dir + "/" + fileDevice) {
		t.Fatal("a record without confirmation")
	}
	// A recovery is no setup with keys.
	_, err = x.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.RemoveSetupKey(first)
	wantCode(t, err, CodeNotFound)
	_, err = x.b.FinishKeySetup()
	wantCode(t, err, CodeNotFound)
}

// TestKeySetupDuringCeremony (07 KS-14f): a setup cancelled, replaced or finished while a key is touched keeps nothing
// of that key.
func TestKeySetupDuringCeremony(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	var during func() // runs once, when the key answers makeCredential
	after := -1       // >= 0: the commands the key received since during ran
	k := ctaptest.New(ctaptest.Config{BuiltInUV: true, Tamper: func(cmd byte, resp []byte) []byte {
		if after >= 0 {
			after++
		}
		if cmd == 0x01 && during != nil {
			f := during
			during = nil
			f()
			after = 0
		}
		return resp
	}})
	x.plug(k)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	during = func() { must(t, x.app.CancelSetup(t.Context())) }
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound)
	if x.app.onboard != nil || after != 0 {
		t.Fatalf("cancelled setup kept, or the ceremony went on (%d commands)", after)
	}
	after = -1
	// Finished and replaced during the touch.
	_, err = x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	x.plug(x.confirmed)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	x.plug(k)
	during = func() {
		_, err := x.app.FinishKeySetup()
		must(t, err)
		_, err = x.app.BeginKeySetup(t.Context(), newAccount(), false)
		must(t, err)
	}
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound)
	after = -1
	_, err = x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	during = func() {
		_, err := x.app.BeginKeySetup(t.Context(), newAccount(), false)
		must(t, err)
	}
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound)
	if len(x.app.onboard.keys) != 0 {
		t.Fatal("the key went to the new setup")
	}
	x.plug(x.confirmed)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	x.plug(k)
	var sheet RecoverySheet
	during = func() {
		var err error
		sheet, err = x.app.FinishKeySetup()
		must(t, err)
	}
	_, err = x.b.EnrollSetupKey("")
	wantCode(t, err, CodeNotFound)
	if len(x.app.onboard.keys) != 1 {
		t.Fatalf("%d keys", len(x.app.onboard.keys))
	}
	r, err := x.b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	rec, err := x.app.loadRecord()
	must(t, err)
	if !r.Stored || len(rec.SecurityKeys) != 1 {
		t.Fatalf("%+v, %d keys", r, len(rec.SecurityKeys))
	}
	// CancelSetup in an unlocked session leaves the session's ceremony alone.
	x.plug(x.attested(func(cmd byte, resp []byte) []byte {
		if cmd == 0x01 {
			must(t, x.app.CancelSetup(t.Context()))
		}
		return resp
	}))
	must(t, x.b.EnrollSecurityKey(""))
}

// storedSetup is a setup with a key that is stored but not at the server (unreachable at ConfirmAccount), with the
// platform secret and the state key with which the test seals journals of its own.
type storedSetup struct {
	*keyDesk
	w   *world
	ps  crypto.Secret
	rec *record
	sk  crypto.Secret
	ct  []byte // the journal as stored
}

func newStoredSetup(t *testing.T) *storedSetup {
	t.Helper()
	w := newWorld(t)
	x := newKeyDesk(t, w)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	sheet, err := x.b.FinishKeySetup()
	must(t, err)
	ps := bytes.Clone(x.app.onboard.ps)
	w.net.createErr, w.net.signInErr = client.ErrUnavailable, client.ErrUnavailable
	_, err = x.b.ConfirmAccount(sheet.Codes[0])
	wantCode(t, err, CodeUnavailable)
	w.net.createErr, w.net.signInErr = nil, nil
	s := &storedSetup{keyDesk: x, w: w, ps: ps}
	s.rec, err = x.app.loadRecord()
	must(t, err)
	s.sk = stateKeyOf(t, ps, s.rec)
	s.ct, err = x.app.files().Load(fileSetup)
	must(t, err)
	return s
}

func stateKeyOf(t *testing.T, ps crypto.Secret, rec *record) crypto.Secret {
	t.Helper()
	k, err := account.DeviceKEK(ps, rec.Authority)
	must(t, err)
	sk, err := sync.OpenStateKey(k, rec.Authority, rec.StateKey)
	must(t, err)
	return sk
}

// damagedKeys returns rec with device keys that do not open under the device KEK.
func damagedKeys(t *testing.T, ps crypto.Secret, rec *record) *record {
	t.Helper()
	k, err := account.DeviceKEK(ps, rec.Authority)
	must(t, err)
	saved, err := devicelayer.OpenSaved(k, rec.Authority, rec.Saved)
	must(t, err)
	saved.Local.AuthorityWrap[len(saved.Local.AuthorityWrap)-1] ^= 1
	bad := *rec
	bad.Saved = devicelayer.SealSaved(k, rec.Authority, saved.Encode())
	return &bad
}

func (s *storedSetup) journal(t *testing.T) *setupJournal {
	t.Helper()
	j, err := s.app.loadSetup(s.rec, s.sk)
	must(t, err)
	if j == nil {
		t.Fatal("no journal")
	}
	return j
}

// sealed seals v as a journal under key with the associated data ad.
func sealed(t *testing.T, key crypto.Secret, ad []byte, v any) []byte {
	t.Helper()
	raw, err := cbor.Marshal(v)
	must(t, err)
	ct, err := crypto.CAEADSeal(key, "client-state", ad, raw)
	must(t, err)
	return ct
}

func (s *storedSetup) put(t *testing.T, ct []byte) {
	t.Helper()
	must(t, s.app.files().Save(fileSetup, ct))
}

func (s *storedSetup) unlock(t *testing.T) error { return s.app.UnlockWithSecurityKey(t.Context(), "") }

// replaceDir turns path into a non-empty directory (a save over it fails); the returned func puts the file back.
func replaceDir(t *testing.T, path string) func() {
	t.Helper()
	must(t, os.Rename(path, path+".bak"))
	must(t, os.MkdirAll(filepath.Join(path, "x"), 0o700))
	return func() {
		must(t, os.RemoveAll(path))
		must(t, os.Rename(path+".bak", path))
	}
}

// blockReset makes a file of the local state (one that the resume does not read) a directory that cannot be removed
// (resetDirs fails); the returned func removes it.
func blockReset(t *testing.T, dir string) func() {
	t.Helper()
	ro := filepath.Join(dir, fileReleases, "ro")
	must(t, os.MkdirAll(filepath.Join(ro, "x"), 0o700))
	must(t, os.Chmod(ro, 0o500))
	undo := func() {
		_ = os.Chmod(ro, 0o700)
		_ = os.RemoveAll(filepath.Join(dir, fileReleases))
	}
	t.Cleanup(undo)
	return undo
}

// TestKeySetupJournal (05 §1.1 step 5, 07 §2.2): the journal holds the setup, sealed under the state key for this
// holder and file; anything else is a damaged journal, none at all is no journal.
func TestKeySetupJournal(t *testing.T) {
	s := newStoredSetup(t)
	j := s.journal(t)
	if j.V != 1 || j.Invite != "invite-1" || j.RPID != rpid.Default || j.Storage != logs.StorageHardware ||
		len(j.Output.Account) == 0 || len(j.Output.Vault) == 0 || len(j.Codes.Account) == 0 || len(j.Checks) != 1 ||
		!j.Checks[0].Check.Passed {
		t.Fatalf("journal %+v", j)
	}
	ad := setupAD(s.rec.Authority)
	bad := func(what string, ct []byte) {
		t.Helper()
		s.put(t, ct)
		if got, err := s.app.loadSetup(s.rec, s.sk); got != nil || !errors.Is(err, sync.ErrState) {
			t.Fatalf("%s: %+v, %v", what, got, err)
		}
	}
	bad("garbage", []byte{1, 2, 3})
	bad("another key", sealed(t, crypto.Secret(bytes.Repeat([]byte{7}, 32)), ad, j))
	bad("no associated data", sealed(t, s.sk, nil, j))
	bad("another file", sealed(t, s.sk, bytes.Replace(ad, []byte("setup"), []byte("state"), 1), j))
	bad("another holder", sealed(t, s.sk, setupAD(logs.NewID()), j))
	ct, err := crypto.CAEADSeal(s.sk, "client-state", ad, []byte{0xff})
	must(t, err)
	bad("not CBOR", ct)
	for _, v := range []uint64{0, 2} {
		c := *j
		c.V = v
		bad(fmt.Sprintf("version %d", v), sealed(t, s.sk, ad, &c))
	}
	c := *j
	c.Output.Account = nil
	bad("no output", sealed(t, s.sk, ad, &c))
	for _, v := range []uint64{1, 2} { // decodes in part: the other fields are there
		bad(fmt.Sprintf("a field of the wrong type, version %d", v), sealed(t, s.sk, ad,
			map[string]any{"v": v, "invite": 5, "rp_id": j.RPID, "storage": j.Storage, "output": j.Output,
				"codes": j.Codes, "checks": j.Checks}))
	}
	// Empty or absent: no journal. Unreadable: that error, not a damaged journal, and nothing pending.
	path := filepath.Join(s.dir, fileSetup)
	s.put(t, []byte{})
	if got, err := s.app.loadSetup(s.rec, s.sk); got != nil || err != nil {
		t.Fatalf("empty: %+v, %v", got, err)
	}
	must(t, os.Remove(path))
	if got, err := s.app.loadSetup(s.rec, s.sk); got != nil || err != nil {
		t.Fatalf("absent: %+v, %v", got, err)
	}
	must(t, os.MkdirAll(filepath.Join(path, "x"), 0o700))
	if got, err := s.app.loadSetup(s.rec, s.sk); got != nil || err == nil || errors.Is(err, sync.ErrState) {
		t.Fatalf("unreadable: %+v, %v", got, err)
	}
	if s.app.pendingSetup() {
		t.Fatal("an unreadable journal is pending")
	}
	must(t, os.RemoveAll(path))
	s.put(t, s.ct)
	must(t, s.unlock(t))
}

// TestKeySetupJournalChecks: the journal lists the keys' checks sorted by credential hash.
func TestKeySetupJournalChecks(t *testing.T) {
	w := newWorld(t)
	x := newKeyDesk(t, w)
	_, err := x.b.BeginKeySetup(newAccount(), false)
	must(t, err)
	_, err = x.b.EnrollSetupKey("")
	must(t, err)
	_, err = x.b.FinishKeySetup()
	must(t, err)
	o := x.app.onboard
	for range 6 {
		o.checks[logs.HashOf([]byte(rand.Text()))] = keyCheck{}
	}
	x.app.mu.Lock()
	rec, err := x.app.storeSetup(o)
	x.app.mu.Unlock()
	must(t, err)
	j, err := x.app.loadSetup(rec, stateKeyOf(t, o.ps, rec))
	must(t, err)
	if len(j.Checks) != len(o.checks) || !slices.IsSortedFunc(j.Checks, func(a, b keyCheckEntry) int {
		return bytes.Compare(a.Credential[:], b.Credential[:])
	}) {
		t.Fatalf("checks %+v", j.Checks)
	}
}

// TestKeySetupStoreFailures (05 §1.1 step 5): a setup that cannot be stored reaches neither the disk nor the server,
// and a record that cannot be written leaves no journal behind.
func TestKeySetupStoreFailures(t *testing.T) {
	for _, c := range []struct {
		name    string
		prep    func(t *testing.T, x *keyDesk)
		journal bool // an empty journal file is left
	}{
		{"reset", func(t *testing.T, x *keyDesk) { blockReset(t, x.dir) }, false},
		{"journal", func(t *testing.T, x *keyDesk) {
			must(t, os.MkdirAll(filepath.Join(x.dir, fileSetup, "x"), 0o700))
		}, false},
		{"record", func(t *testing.T, x *keyDesk) {
			must(t, os.MkdirAll(filepath.Join(x.dir, fileDevice, "x"), 0o700))
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			x := newKeyDesk(t, w)
			_, err := x.b.BeginKeySetup(newAccount(), false)
			must(t, err)
			_, err = x.b.EnrollSetupKey("")
			must(t, err)
			sheet, err := x.b.FinishKeySetup()
			must(t, err)
			c.prep(t, x)
			_, err = x.app.ConfirmAccount(t.Context(), sheet.Codes[0])
			if err == nil || errors.Is(err, CodeUnavailable) || x.app.onboard != nil || x.app.pendingSetup() {
				t.Fatalf("stored: %v", err)
			}
			if fi, err := os.Stat(filepath.Join(x.dir, fileDevice)); err == nil && !fi.IsDir() {
				t.Fatal("a record")
			}
			raw, err := os.ReadFile(filepath.Join(x.dir, fileSetup))
			if c.journal != (err == nil) || len(raw) != 0 {
				t.Fatalf("journal %x, %v", raw, err)
			}
			if w.net.handles["carol"] != (logs.ID{}) {
				t.Fatal("the account reached the server")
			}
		})
	}
}

// TestKeySetupResumeJournal (05 §1.1 step 6): a journal or a state key that does not open, or a journal whose content
// does not restore, stops the unlock and keeps the setup.
func TestKeySetupResumeJournal(t *testing.T) {
	s := newStoredSetup(t)
	locked := func(what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) || s.app.LockState() != Locked || !s.app.pendingSetup() {
			t.Fatalf("%s: %v", what, err)
		}
	}
	s.put(t, []byte{1, 2, 3})
	locked("garbage", s.unlock(t), sync.ErrState)
	s.put(t, s.ct)
	rec := *s.rec
	rec.StateKey = bytes.Clone(rec.StateKey)
	rec.StateKey[len(rec.StateKey)-1] ^= 1
	must(t, s.app.saveRecord(&rec))
	locked("state key", s.unlock(t), account.ErrSaved)
	must(t, s.app.saveRecord(damagedKeys(t, s.ps, s.rec)))
	locked("device keys", s.unlock(t), account.ErrSaved)
	must(t, s.app.saveRecord(s.rec))
	j := s.journal(t)
	ad := setupAD(s.rec.Authority)
	for _, c := range []struct {
		what string
		edit func(*setupJournal)
		want error
	}{
		{"output", func(j *setupJournal) { j.Output.Account = [][]byte{{1}} }, sync.ErrState},
		{"codes", func(j *setupJournal) { j.Codes.Account = [][]byte{{1}} }, sync.ErrState},
		{"storage", func(j *setupJournal) { j.Storage = "bogus" }, account.ErrOptions},
		{"rp id", func(j *setupJournal) { j.RPID = "not an rp id" }, sync.ErrInvalid},
	} {
		e := *j
		c.edit(&e)
		s.put(t, sealed(t, s.sk, ad, &e))
		locked(c.what, s.unlock(t), c.want)
	}
	s.put(t, s.ct)
	must(t, s.unlock(t))
	if s.app.pendingSetup() {
		t.Fatal("not resumed")
	}
}

// TestKeySetupResumeSteps (05 §1.1 step 6): a failure at any call of the resume fails it and keeps the setup; the
// next attempt repeats the uploads (the personal vault that exists gets its genesis again) until all is there. A
// resume whose uploads all repeat fails at each of its calls too.
func TestKeySetupResumeSteps(t *testing.T) {
	s := newStoredSetup(t)
	w, x := s.w, s.keyDesk
	resume := func() *session {
		t.Helper()
		for at := 1; ; at++ {
			rec, err := x.app.loadRecord()
			must(t, err)
			w.net.calls, w.net.failAt = 0, at
			x.app.mu.Lock()
			sess, err := x.app.open(t.Context(), rec, bytes.Clone(s.ps), false)
			x.app.mu.Unlock()
			calls := w.net.calls
			w.net.failAt = 0
			if err == nil {
				if calls >= at {
					t.Fatalf("the failure of call %d was ignored", at)
				}
				return sess
			}
			if !errors.Is(err, errInjected) || !x.app.pendingSetup() {
				t.Fatalf("failure at call %d: %v", at, err)
			}
			if at > 80 {
				t.Fatal("never resumed")
			}
		}
	}
	resume()
	if x.app.pendingSetup() {
		t.Fatal("journal kept")
	}
	s.put(t, s.ct) // as if the clearing had been lost
	sess := resume()
	pv, _ := sess.d.Log().PersonalVault()
	served, err := w.srv.Session(sess.d.Log().Account()).GetLog(t.Context(), logs.LogID{Kind: logs.KindVault, ID: pv}, 0)
	must(t, err)
	if len(served) != 1 || sess.eng.VaultLog(pv) == nil {
		t.Fatalf("personal vault: %d entries served", len(served))
	}
	if _, err := sess.eng.Keys().TK(items.ID(pv), 0); err != nil {
		t.Fatalf("keyring not loaded: %v", err)
	}
	x.app.mu.Lock()
	sess.ps = bytes.Clone(s.ps)
	x.app.s = sess
	x.app.mu.Unlock()
	must(t, x.b.Lock())
	must(t, s.unlock(t))
}

// TestKeySetupResumeFiles (05 §1.1 step 6): local state, record or journal that cannot be written fail the resume;
// the next unlock completes it.
func TestKeySetupResumeFiles(t *testing.T) {
	s := newStoredSetup(t)
	failed := func(what string, pending bool) {
		t.Helper()
		if err := s.unlock(t); err == nil || s.app.LockState() != Locked || s.app.pendingSetup() != pending {
			t.Fatalf("%s: %v", what, err)
		}
	}
	once := func(f func()) func([][]byte) [][]byte {
		return func(raw [][]byte) [][]byte {
			if f != nil {
				f()
				f = nil
			}
			return raw
		}
	}
	undo := blockReset(t, s.dir)
	failed("reset", true)
	undo()
	var put func()
	s.w.net.logTamper = once(func() { put = replaceDir(t, filepath.Join(s.dir, fileDevice)) }) // while the server is asked
	failed("record", true)
	s.w.net.logTamper = nil
	put()
	journal := filepath.Join(s.dir, fileSetup)
	s.w.net.logTamper = once(func() {
		must(t, os.Remove(journal))
		must(t, os.MkdirAll(filepath.Join(journal, "x"), 0o700))
	})
	failed("journal", false)
	s.w.net.logTamper = nil
	must(t, os.RemoveAll(journal))
	must(t, s.unlock(t))
}

// TestKeySetupDiscard (05 §1.1 step 6): CancelSetup discards a stored setup only while locked, after a refusal of
// the last attempt and while the journal is there; a failure to delete is reported.
func TestKeySetupDiscard(t *testing.T) {
	s := newStoredSetup(t)
	w, x := s.w, s.keyDesk
	dev := filepath.Join(s.dir, fileDevice)
	refuse := func() {
		t.Helper()
		w.net.createErr, w.net.signInErr = sync.ErrForbidden, client.ErrUnauthenticated
		wantCode(t, s.unlock(t), CodeSetupRefused)
		if !x.app.setupRefused {
			t.Fatal("not refused")
		}
	}
	kept := func(what string) {
		t.Helper()
		if !fileExists(dev) {
			t.Fatalf("%s: record deleted", what)
		}
	}
	// A refusal, then an unreachable server: the last attempt was not refused.
	refuse()
	w.net.createErr, w.net.signInErr = client.ErrUnavailable, client.ErrUnavailable
	wantCode(t, s.unlock(t), CodeUnavailable)
	must(t, x.b.CancelSetup())
	ks, err := x.b.GetSecurityKey()
	must(t, err)
	if !x.app.pendingSetup() || ks.SetupRefused {
		t.Fatalf("discarded after an unreachable attempt %+v", ks)
	}
	// The local state or the record cannot be deleted.
	refuse()
	undo := blockReset(t, s.dir)
	if err := x.app.CancelSetup(t.Context()); err == nil || !x.app.pendingSetup() || !x.app.setupRefused {
		t.Fatalf("reset: %v", err)
	}
	kept("reset")
	undo()
	put := replaceDir(t, dev)
	if err := x.app.CancelSetup(t.Context()); err == nil {
		t.Fatal("record removal did not fail")
	}
	put()
	s.put(t, s.ct)
	// Unlocked, a refusal and a journal do not discard anything.
	w.net.createErr, w.net.signInErr = nil, nil
	must(t, s.unlock(t))
	s.put(t, s.ct)
	for _, refused := range []bool{false, true} {
		x.app.setupRefused = refused
		must(t, x.b.CancelSetup())
		kept("unlocked")
	}
	if !x.app.pendingSetup() {
		t.Fatal("journal discarded while unlocked")
	}
	s.put(t, []byte{})
	// Locked, a refusal without a journal does not either, and is not reported.
	must(t, x.b.Lock())
	ks, err = x.b.GetSecurityKey()
	must(t, err)
	if ks.SetupPending || ks.SetupRefused {
		t.Fatalf("refused without a journal %+v", ks)
	}
	must(t, x.b.CancelSetup())
	kept("no journal")
	x.app.setupRefused = false
	must(t, s.unlock(t))
}

// TestKeySetupRefusedRestart (05 §1.1 step 6, OI-282): the refusal survives a restart of the app (the flag in
// memory is gone), so the lock screen still offers CancelSetup, which then discards the setup and the mark.
func TestKeySetupRefusedRestart(t *testing.T) {
	s := newStoredSetup(t)
	w, x := s.w, s.keyDesk
	w.net.createErr, w.net.signInErr = sync.ErrForbidden, client.ErrUnauthenticated
	wantCode(t, s.unlock(t), CodeSetupRefused)
	x.app.setupRefused = false // a new process
	ks, err := x.b.GetSecurityKey()
	must(t, err)
	if !ks.SetupPending || !ks.SetupRefused {
		t.Fatalf("refusal forgotten %+v", ks)
	}
	must(t, x.b.CancelSetup())
	if fileExists(filepath.Join(s.dir, fileDevice)) || fileExists(filepath.Join(s.dir, fileSetupRefused)) {
		t.Fatal("not discarded")
	}
}

// TestRestoreOptions (02 DV-4, OI-282): a restored device registers the storage its authority registered, also
// when the app is configured otherwise; without its authority in the log, the configured one.
func TestRestoreOptions(t *testing.T) {
	x := keyAccount(t, newWorld(t), false)
	s := x.app.s
	if o := x.app.restoreOptions(s.ps, s.rec, s.d.Log()); o.Storage != logs.StorageHardware {
		t.Fatalf("storage %q", o.Storage)
	}
	rec := *s.rec
	rec.Authority = logs.NewID()
	if o := x.app.restoreOptions(s.ps, &rec, s.d.Log()); o.Storage != x.app.cfg.Storage {
		t.Fatalf("storage without the authority %q", o.Storage)
	}
	// An authority that registered no storage (a passkey, AU-1): the configured one as well.
	must(t, x.b.RegisterKeyAuthority("", "k"))
	rec.Authority = *s.rec.SecurityKeys[1].Authority
	if o := x.app.restoreOptions(s.ps, &rec, s.d.Log()); o.Storage != x.app.cfg.Storage {
		t.Fatalf("storage of a passkey %q", o.Storage)
	}
}

// TestKeySetupRefusedMark (05 §1.1 step 6, OI-282): an empty mark is no refusal; a mark that cannot be removed stops
// the next attempt before it reaches the server, and CancelSetup reports it; a mark that cannot be written is
// reported with the refusal.
func TestKeySetupRefusedMark(t *testing.T) {
	s := newStoredSetup(t)
	w, x := s.w, s.keyDesk
	mark := filepath.Join(s.dir, fileSetupRefused)
	must(t, os.WriteFile(mark, nil, 0o600))
	ks, err := x.b.GetSecurityKey()
	must(t, err)
	if !ks.SetupPending || ks.SetupRefused {
		t.Fatalf("empty mark %+v", ks)
	}
	must(t, os.Remove(mark))
	must(t, os.MkdirAll(filepath.Join(mark, "x"), 0o700))
	calls := w.net.calls
	if err := s.unlock(t); err == nil || w.net.calls != calls || x.app.LockState() == Unlocked {
		t.Fatalf("resumed with a mark that cannot be removed: %v", err)
	}
	must(t, os.RemoveAll(mark))
	// A refusal whose mark cannot be written is reported with the cause.
	w.net.createErr, w.net.signInErr = sync.ErrForbidden, client.ErrUnauthenticated
	must(t, os.Chmod(s.dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(s.dir, 0o700) })
	err = s.unlock(t)
	must(t, os.Chmod(s.dir, 0o700))
	if !errors.Is(err, CodeSetupRefused) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("mark not written: %v", err)
	}
	wantCode(t, s.unlock(t), CodeSetupRefused)
	put := replaceDir(t, mark)
	// The record goes first: the device is new, and the mark left behind is only reported.
	if err := x.app.CancelSetup(t.Context()); err == nil || fileExists(filepath.Join(s.dir, fileDevice)) {
		t.Fatalf("a mark that cannot be removed kept the record: %v", err)
	}
	put()
}

// TestHardwareRefusesUnconfirmedKey (07 KS-14c, KS-14d, 02 DV-4): a device registered with storage "hardware",
// through its keys or its key store, takes no further key whose origin is not confirmed.
func TestHardwareRefusesUnconfirmedKey(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, x *keyDesk){
		"keys": func(t *testing.T, x *keyDesk) {
			_, err := x.b.BeginKeySetup(newAccount(), false)
			must(t, err)
			_, err = x.b.EnrollSetupKey("")
			must(t, err)
			sheet, err := x.b.FinishKeySetup()
			must(t, err)
			_, err = x.b.ConfirmAccount(sheet.Codes[0])
			must(t, err)
		},
		"key store": func(t *testing.T, x *keyDesk) {
			cfg := x.app.cfg
			cfg.Storage = logs.StorageHardware
			x.app = New(cfg)
			x.b = NewBindings(x.app)
			x.pair()
			must(t, x.b.EnrollSecurityKey(""))
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newKeyDesk(t, newWorld(t))
			setup(t, x)
			x.plug(x.plain)
			wantCode(t, x.b.EnrollSecurityKey(""), CodeKeyUnconfirmed)
			if n := len(x.app.s.rec.SecurityKeys); n != 1 {
				t.Fatalf("%d keys in the record", n)
			}
		})
	}
}
