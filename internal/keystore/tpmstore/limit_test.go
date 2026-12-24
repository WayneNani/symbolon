package tpmstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

// TestLimitOf (07 KS-21): only a set lockout authorization with parameters that allow few guesses is a limit.
func TestLimitOf(t *testing.T) {
	for _, c := range []struct {
		p    tpm2.Properties
		want Limit
	}{
		{tpm2.Properties{LockoutAuthSet: true, MaxAuthFail: 32, LockoutInterval: 600}, LimitOK},
		{tpm2.Properties{MaxAuthFail: 32, LockoutInterval: 600}, LimitResettable},
		{tpm2.Properties{LockoutAuthSet: true, MaxAuthFail: 32}, LimitLoose},
		{tpm2.Properties{LockoutAuthSet: true, MaxAuthFail: 32, LockoutInterval: 1}, LimitLoose},
		{tpm2.Properties{LockoutAuthSet: true, MaxAuthFail: 1<<32 - 1, LockoutInterval: 1<<32 - 1}, LimitLoose},
		{tpm2.Properties{LockoutAuthSet: true, MaxAuthFail: MaxGuesses, LockoutInterval: 1<<32 - 1}, LimitOK},
		{tpm2.Properties{LockoutAuthSet: true, MaxAuthFail: MaxGuesses + 1, LockoutInterval: 1<<32 - 1}, LimitLoose},
	} {
		if got := limitOf(&c.p); got != c.want {
			t.Fatalf("%+v: %d", c.p, got)
		}
	}
}

// TestEmptyLockoutAuth (07 KS-21, KS-22): while the lockout authorization is empty the count of wrong PINs can be reset
// for ever; the store says so before each PIN prompt and does not claim a hardware key store.
func TestEmptyLockoutAuth(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t)
	p := &pins{pin: longPIN}
	st := tpmStore(t, s, p)
	type call struct {
		l      Limit
		create bool
		asked  int
	}
	var calls []call
	st.Weak = func(l Limit, create bool) { calls = append(calls, call{l, create, p.asked}) }
	if _, err := st.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	// The TPM never locks out: the reset needs no secret.
	p.pin = "000000"
	for range 6 {
		if _, err := st.Load(ctx, testID); err == nil || err == ErrLockout {
			t.Fatal(err)
		}
		s.ResetDA(t)
	}
	if len(calls) != 7 || calls[0] != (call{LimitResettable, true, 0}) || calls[1] != (call{LimitResettable, false, 1}) {
		t.Fatalf("%+v", calls)
	}
	if f, err := st.load(testID); err != nil || f.Limited {
		t.Fatalf("%+v %v", f, err)
	}
	// Parameters that are no limit, then a TPM that limits the guesses.
	s.SetDA(t, 1<<31, 1000)
	s.SetLockoutAuth(t, []byte("lockout"))
	calls, p.pin = nil, longPIN
	if _, err := st.Load(ctx, testID); err != nil || len(calls) != 1 || calls[0].l != LimitLoose {
		t.Fatalf("%v %+v", err, calls)
	}
	s = swtpm.Start(t)
	s.SetLockoutAuth(t, []byte("lockout"))
	st = tpmStore(t, s, p)
	st.Weak = func(l Limit, _ bool) { t.Fatalf("warned: %d", l) }
	if _, err := st.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	if f, err := st.load(testID); err != nil || !f.Limited {
		t.Fatalf("%+v %v", f, err)
	}
	if info, err := st.Info(testID); err != nil || info.Hardware {
		t.Fatalf("a software TPM counts as hardware: %+v %v", info, err)
	}
	if _, err := st.Load(ctx, testID); err != nil {
		t.Fatal(err)
	}
}

// TestNewPINLength (07 KS-19, OI-321): a new PIN needs 10 characters on a TPM that does not limit the guesses, 6 on one
// that does; the prompt knows the minimum before the user types, and a PIN that is too short leaves nothing behind.
func TestNewPINLength(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		setup  func(s *swtpm.TPM)
		minLen int
	}{
		{"no lockout authorization", func(*swtpm.TPM) {}, 10},
		{"loose parameters", func(s *swtpm.TPM) { s.SetDA(t, 1<<31, 1000); s.SetLockoutAuth(t, []byte("lockout")) }, 10},
		{"limited", func(s *swtpm.TPM) { s.SetLockoutAuth(t, []byte("lockout")) }, 6},
	} {
		s := swtpm.Start(t)
		c.setup(s)
		p := &pins{pin: longPIN[:c.minLen-1]}
		st := tpmStore(t, s, p)
		if _, err := st.Create(ctx, testID); !errors.Is(err, ErrPIN) || p.minLen != c.minLen {
			t.Fatalf("%s: %v, the prompt named %d", c.name, err, p.minLen)
		}
		if _, err := st.Info(testID); err != keystore.ErrNotFound {
			t.Fatalf("%s: %v", c.name, err)
		}
		p.pin = longPIN[:c.minLen]
		if _, err := st.Create(ctx, testID); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

// TestShortPINStays (07 KS-18, KS-19, OI-321): a PIN of 6 characters from before the longer minimum keeps opening its
// file, of version 2 as well as of version 1, which is still replaced; no unlock asks for the longer minimum.
func TestShortPINStays(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t) // no lockout authorization
	const short = "123456"
	p := &pins{pin: short}
	st := tpmStore(t, s, p)
	open := func(want crypto.Secret) {
		t.Helper()
		got, err := st.Load(ctx, testID)
		if err != nil || !bytes.Equal(got, want) || p.minLen != MinPIN {
			t.Fatalf("%v, the prompt named %d", err, p.minLen)
		}
		if f, err := st.load(testID); err != nil || f.V != tpmFileV || f.Limited {
			t.Fatalf("%+v %v", f, err)
		}
	}
	sec, _ := writeV1(t, s, st.Dir, short)
	open(sec) // replaces version 1
	open(sec)
	// Version 2 as the client before this rule sealed it.
	props, err := tpm2.ReadProperties(s)
	if err != nil {
		t.Fatal(err)
	}
	sec = keystore.NewSecret()
	if err := st.seal(s, props, testID, []byte(short), sec); err != nil {
		t.Fatal(err)
	}
	open(sec)
}

// TestLoadPINRules (07 KS-19): what cannot be the PIN costs no attempt.
func TestLoadPINRules(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t)
	p := &pins{pin: longPIN}
	st := tpmStore(t, s, p)
	if _, err := st.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	p.pin = "12345"
	if _, err := st.Load(ctx, testID); !errors.Is(err, ErrPIN) {
		t.Fatal(err)
	}
	if props, err := tpm2.ReadProperties(s); err != nil || props.LockoutCounter != 0 {
		t.Fatalf("%+v %v", props, err)
	}
}

// writeV1 stores a platform secret in a version 1 file, as clients before the stretched PIN did.
func writeV1(t *testing.T, s *swtpm.TPM, dir, pin string) (sec crypto.Secret, file []byte) {
	t.Helper()
	sec = keystore.NewSecret()
	o, err := tpm2.Seal(s, crypto.TPMAuthValue(testID, []byte(pin)), sec)
	if err != nil {
		t.Fatal(err)
	}
	file, err = cbor.Marshal(tpmFile{V: tpmFileV1, Public: o.Public, Private: o.Private, SRK: o.SRKName,
		Manufacturer: "IBM"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tpm-"+testID), file, 0o600); err != nil {
		t.Fatal(err)
	}
	return sec, file
}

// TestMigrateV1 (07 KS-18, KS-19): a version 1 file opens and is replaced at the first successful unlock, not at a
// wrong PIN; what the TPM holds afterwards is not the platform secret.
func TestMigrateV1(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t)
	p := &pins{pin: "000000"}
	st := tpmStore(t, s, p)
	sec, old := writeV1(t, s, st.Dir, "123456")
	path := filepath.Join(st.Dir, "tpm-"+testID)
	if _, err := st.Load(ctx, testID); err == nil {
		t.Fatal("wrong PIN accepted")
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, old) {
		t.Fatalf("replaced at a wrong PIN: %v", err)
	}
	p.pin = "123456"
	for range 2 {
		if got, err := st.Load(ctx, testID); err != nil || !bytes.Equal(got, sec) {
			t.Fatal(err)
		}
	}
	f, err := st.load(testID)
	if err != nil || f.V != tpmFileV {
		t.Fatalf("%+v %v", f, err)
	}
	k, err := crypto.DeriveTPMPIN(testID, []byte("123456"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tpm2.Unseal(s, &tpm2.Sealed{Public: f.Public, Private: f.Private, SRKName: f.SRK}, k.Auth)
	if err != nil || bytes.Equal(raw, sec) {
		t.Fatalf("the TPM holds the platform secret itself: %v", err)
	}
	// The version is not a way back: a version 2 object under a version 1 header does not open.
	f.V, f.Limited = tpmFileV1, false
	b, _ := cbor.Marshal(*f)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(ctx, testID); err == nil {
		t.Fatal("version 2 object opened as version 1")
	}
}

// TestMigrateV1Faults (07 KS-19): the TPM fails at any command of the unlock with its migration, or the directory
// takes no new file: the file on disk opens with the PIN afterwards, and a failed migration does not fail the unlock.
func TestMigrateV1Faults(t *testing.T) {
	ctx := context.Background()
	p := &pins{pin: "123456"}
	s := swtpm.Start(t)
	st := tpmStore(t, s, p)
	writeV1(t, s, st.Dir, "123456")
	before := s.Sent
	if _, err := st.Load(ctx, testID); err != nil {
		t.Fatal(err)
	}
	cmds := s.Sent - before
	migrating := 0
	for n := 1; n <= cmds; n++ {
		s := swtpm.Start(t)
		st := tpmStore(t, s, p)
		sec, old := writeV1(t, s, st.Dir, "123456")
		s.FailAt = s.Sent + n
		unsealed := false
		s.Tamper = func(cmd, resp []byte) []byte {
			if binary.BigEndian.Uint32(cmd[6:10]) == 0x15E && binary.BigEndian.Uint32(resp[6:10]) == 0 {
				unsealed = true // TPM2_Unseal succeeded (it may answer TPM_RC_RETRY first)
			}
			return resp
		}
		got, err0 := st.Load(ctx, testID)
		s.Tamper = nil
		if unsealed && err0 != nil {
			t.Fatalf("command %d: a failure after the unseal failed the unlock: %v", n, err0)
		}
		if err0 == nil && !bytes.Equal(got, sec) {
			t.Fatalf("command %d: another secret", n)
		}
		b, err := os.ReadFile(filepath.Join(st.Dir, "tpm-"+testID))
		if err != nil {
			t.Fatal(err)
		}
		f, err := decodeTPMFile(b)
		if err != nil || (f.V == tpmFileV1 && !bytes.Equal(b, old)) {
			t.Fatalf("command %d: file %v", n, err)
		}
		if err0 != nil && f.V != tpmFileV1 {
			t.Fatalf("command %d: migrated by a failed unlock", n)
		}
		if err0 == nil && f.V == tpmFileV1 {
			migrating++
		}
		if again, err := st.Load(ctx, testID); err != nil || !bytes.Equal(again, sec) {
			t.Fatalf("command %d: locked out: %v", n, err)
		}
	}
	if migrating == 0 {
		t.Fatal("no failure hit the migration")
	}
	if os.Geteuid() == 0 {
		return // root writes into a read-only directory
	}
	sec, old := writeV1(t, s, st.Dir, "123456")
	if err := os.Chmod(st.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load(ctx, testID)
	if cerr := os.Chmod(st.Dir, 0o700); cerr != nil {
		t.Fatal(cerr)
	}
	if err != nil || !bytes.Equal(got, sec) {
		t.Fatalf("read-only directory: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(st.Dir, "tpm-"+testID)); err != nil || !bytes.Equal(b, old) {
		t.Fatalf("read-only directory: %v", err)
	}
}
