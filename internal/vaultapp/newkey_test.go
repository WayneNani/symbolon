package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/ctaptest"
	"github.com/WayneNani/symbolon/internal/keystore"
)

const tpmPIN = "Käse-4711"

// fakeTPM is a TPM's key store in memory: each secret opens with its PIN, in its directory only.
type fakeTPM struct {
	*memStore
	pins      map[string]string // by directory and id
	status    keystore.PINStatus
	statusErr error
	hardware  bool
}

func newFakeTPM() *fakeTPM {
	return &fakeTPM{memStore: newMemStore(), pins: map[string]string{},
		status: keystore.PINStatus{MinPIN: 6, Limited: true, Left: 31}}
}

func (f *fakeTPM) With(dir string, pin []byte) keystore.Store { return pinStore{f, dir, string(pin)} }
func (f *fakeTPM) Status() (keystore.PINStatus, error)        { return f.status, f.statusErr }
func (f *fakeTPM) Hardware(dir, id string) bool {
	_, ok := f.pins[dir+id]
	return ok && f.hardware
}

type pinStore struct {
	f        *fakeTPM
	dir, pin string
}

func (s pinStore) Kind() string { return keystore.KindTPM2 }

func (s pinStore) Create(ctx context.Context, id string) (crypto.Secret, error) {
	if len(s.pin) < s.f.status.MinPIN {
		return nil, keystore.ErrPIN
	}
	s.f.pins[s.dir+id] = s.pin
	return s.f.Create(ctx, s.dir+id)
}

func (s pinStore) Load(ctx context.Context, id string) (crypto.Secret, error) {
	pin, ok := s.f.pins[s.dir+id]
	if !ok {
		return nil, keystore.ErrNotFound
	}
	if len(s.pin) < 6 {
		return nil, keystore.ErrPIN
	}
	if pin != s.pin {
		return nil, keystore.ErrWrongPIN
	}
	return s.f.Load(ctx, s.dir+id)
}

func (s pinStore) Delete(ctx context.Context, id string) error {
	return s.f.Delete(ctx, s.dir+id)
}

// tpmDesk is an installation with a TPM beside its system key store.
func (w *world) tpmDesk() (*desk, *fakeTPM) {
	x, f := w.desk(), newFakeTPM()
	x.app.cfg.TPM = f
	return x, f
}

// storage is what this device registered (DV-2).
func (x *desk) storage() string {
	au, ok := x.app.s.d.Log().Authority(x.app.s.rec.Authority)
	if !ok {
		x.w.t.Fatal("no authority")
	}
	return au.Storage
}

// TestTPMAccount (07 KS-25): a new account on the TPM opens with the PIN only, registers what the chip gives, and never
// touches the system's key store.
func TestTPMAccount(t *testing.T) {
	w := newWorld(t)
	x, f := w.tpmDesk()
	f.hardware = true
	req := newAccount()
	req.TPMPIN = ptr("short")
	_, err := x.b.StartAccount(req)
	wantCode(t, err, CodeTPMPINShort)
	req.TPMPIN = ptr("")
	_, err = x.b.StartAccount(req)
	wantCode(t, err, CodeTPMPINShort) // never the system's key store instead
	req.TPMPIN = ptr(tpmPIN)
	_, err = x.b.StartAccount(req)
	must(t, err)
	must(t, x.b.CancelSetup()) // given up: the secret goes
	if len(f.secrets) != 0 || f.deletes != 1 {
		t.Fatalf("left %d secrets", len(f.secrets))
	}
	sheet, err := x.b.StartAccount(req)
	must(t, err)
	r, err := x.b.ConfirmAccount(sheet.Codes[0])
	must(t, err)
	if !r.Stored || len(x.store.secrets) != 0 || len(f.secrets) != 1 || x.storage() != logs.StorageHardware {
		t.Fatalf("%+v, %d secrets in the key store, storage %s", r, len(x.store.secrets), x.storage())
	}
	st, err := x.b.GetSetup()
	must(t, err)
	if *st.KeyStore != keystore.KindTPM2 {
		t.Fatal(*st.KeyStore)
	}
	must(t, x.b.Lock())
	wantCode(t, x.b.Unlock(), CodeTPMPINRequired)
	wantCode(t, x.b.UnlockWithPIN("wrong one"), CodeTPMPIN)
	wantCode(t, x.b.UnlockWithPIN("typo"), CodeTPMPIN) // too short to be the PIN
	must(t, x.b.UnlockWithPIN("Ka\u0308se-4711"))      // the same PIN from another keyboard (NFC)
	if x.storage() != logs.StorageHardware {
		t.Fatal(x.storage())
	}

	// The export asks for the PIN again (07 KS-11).
	x.dt.savePath = filepath.Join(t.TempDir(), "export")
	_, err = x.b.ExportData("csv", nil, "")
	wantCode(t, err, CodeTPMPINRequired)
	_, err = x.b.ExportData("csv", nil, tpmPIN)
	must(t, err)

	must(t, x.b.Lock())
	x.app.cfg.TPM = nil
	wantCode(t, x.b.UnlockWithPIN(tpmPIN), CodeUnavailable)
	x.app.cfg.TPM = f
	for id := range f.secrets {
		f.secrets[id] = []byte{1}
	}
	if err := x.app.UnlockWithPIN(t.Context(), tpmPIN); !errors.Is(err, keystore.ErrCorrupt) {
		t.Fatal(err)
	}
}

// TestTPMPairing: a paired device on a computer without a Secret Service; a chip that limits nothing registers "software".
func TestTPMPairing(t *testing.T) {
	w := newWorld(t)
	x, f := w.tpmDesk()
	x.app.cfg.Store = nil
	req := PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"}
	_, err := x.b.StartPairing(req)
	wantCode(t, err, CodeUnavailable)
	req.TPMPIN = ptr("short")
	_, err = x.b.StartPairing(req)
	wantCode(t, err, CodeTPMPINShort)
	req.TPMPIN = ptr(tpmPIN)
	_, err = x.b.StartPairing(req)
	must(t, err)
	must(t, x.b.CancelPairing())
	if len(f.secrets) != 0 || f.deletes != 1 {
		t.Fatalf("left %d secrets, %d deletes", len(f.secrets), f.deletes)
	}
	code, err := x.b.StartPairing(req)
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		must(t, w.phone.approve(code.Code))
	}
	must(t, x.b.AwaitPairing())
	if x.storage() != logs.StorageSoftware {
		t.Fatal(x.storage())
	}
	must(t, x.b.Lock())
	must(t, x.b.UnlockWithPIN(tpmPIN))
	_, err = x.b.DeleteAccount(handle)
	must(t, err)
	if len(f.secrets) != 0 {
		t.Fatal("the deleted account left its secret")
	}
}

// TestTPMRecovery: a recovered device on the TPM; security keys take over and the TPM's copy goes (KS-11).
func TestTPMRecovery(t *testing.T) {
	w := newWorld(t)
	x, f := w.tpmDesk()
	_, err := x.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(t, err)
	must(t, x.b.FinishRecovery(w.phone.codes[0], ptr(tpmPIN)))
	if len(f.secrets) != 1 || len(x.store.secrets) != 0 {
		t.Fatal("not in the TPM")
	}
	key := ctaptest.New(ctaptest.Config{PIN: "1234"})
	x.app.cfg.SecurityKeys = key.Opener()
	must(t, x.b.EnrollSecurityKey("1234"))
	must(t, x.b.RemoveKeyStoreCopy("1234"))
	if len(f.secrets) != 0 {
		t.Fatal("the TPM kept its copy")
	}

	// Without any way to keep the key nothing is asked of the server.
	y := w.desk()
	y.app.cfg.Store = nil
	_, err = y.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	wantCode(t, err, CodeUnavailable)
	_, err = y.b.StartAccount(newAccount())
	wantCode(t, err, CodeUnavailable)
	y.app.cfg.TPM = newFakeTPM()
	req := newAccount()
	req.TPMPIN = ptr(tpmPIN)
	_, err = y.b.StartAccount(req)
	must(t, err)
	must(t, y.b.CancelSetup())
	_, err = y.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "tablet"})
	must(t, err)
	wantCode(t, y.b.FinishRecovery(w.phone.codes[1], nil), CodeUnavailable)
}

// TestRemoveTPMAccount: the secret of another account goes from that account's directory, without its PIN.
func TestRemoveTPMAccount(t *testing.T) {
	w, x := paired(t)
	f := newFakeTPM()
	x.app.cfg.TPM = f
	x.app.Lock()
	id := x.second("k")
	dir := x.app.accountDir(id)
	r, err := loadRecord(dir)
	must(t, err)
	r.KeyStore = keystore.KindTPM2
	x.app.dir = dir
	must(t, x.app.saveRecord(r))
	x.app.dir = x.dir
	f.secrets[dir+"k"] = bytes.Repeat([]byte{1}, 32)
	x.store.deletes = 0
	must(t, x.app.removeAccount(w.ctx, id))
	if len(f.secrets) != 0 || x.store.deletes != 0 || fileExists(dir) {
		t.Fatalf("%d secrets left, %d deletes in the key store", len(f.secrets), x.store.deletes)
	}
}

// TestGetTPM: what the setup and the lock screen show. Without a chip the app has nothing to offer; any other problem is
// named.
func TestGetTPM(t *testing.T) {
	x, f := newWorld(t).tpmDesk()
	for err, want := range map[error]TPMStatus{
		nil:                          {Available: true, MinPIN: 6, Limited: true, AttemptsLeft: 31},
		keystore.ErrNoTPM:            {Problem: ptr("tpm-missing")},
		ctap.ErrBrokerUnavailable:    {Problem: ptr(string(CodeBrokerUnavailable))},
		keystore.ErrTPMAccess:        {Available: true, Problem: ptr("tpm-access")},
		keystore.ErrLockout:          {Available: true, Problem: ptr("tpm-locked")},
		keystore.ErrNoDA:             {Available: true, Problem: ptr("tpm-unfit")},
		keystore.ErrOwnerPassword:    {Available: true, Problem: ptr("tpm-unfit")},
		errors.New("not in the map"): {Available: true, Problem: ptr("unknown")},
	} {
		f.statusErr = err
		f.status = keystore.PINStatus{}
		if err == nil {
			f.status = keystore.PINStatus{MinPIN: 6, Limited: true, Left: 31}
		}
		got, gerr := x.b.GetTPM()
		must(t, gerr)
		if (got.Problem == nil) != (want.Problem == nil) || got.Problem != nil && *got.Problem != *want.Problem {
			t.Errorf("%v: problem %v", err, got.Problem)
		}
		got.Problem, want.Problem = nil, nil
		if got != want {
			t.Errorf("%v: %+v", err, got)
		}
	}
	x.app.cfg.TPM = nil
	if got, err := x.b.GetTPM(); err != nil || got != (TPMStatus{}) {
		t.Fatalf("%+v %v", got, err)
	}
}
