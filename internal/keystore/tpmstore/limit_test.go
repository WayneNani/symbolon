package tpmstore

import (
	"bytes"
	"context"
	"errors"
	"testing"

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
		if _, err := st.Load(ctx, testID); err == nil || err == keystore.ErrLockout {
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
		if _, err := st.Create(ctx, testID); !errors.Is(err, keystore.ErrPIN) || p.minLen != c.minLen {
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

// TestShortPINStays (07 KS-18, KS-19): a PIN of 6 characters chosen while the TPM limited the guesses keeps opening its
// file without the limit; the TPM holds only the masked platform secret.
func TestShortPINStays(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t) // no lockout authorization
	const short = "123456"
	p := &pins{pin: short}
	st := tpmStore(t, s, p)
	props, err := tpm2.ReadProperties(s)
	if err != nil {
		t.Fatal(err)
	}
	sec := keystore.NewSecret()
	if err := st.seal(s, props, testID, []byte(short), sec); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load(ctx, testID)
	if err != nil || !bytes.Equal(got, sec) || p.minLen != MinPIN {
		t.Fatalf("%v, the prompt named %d", err, p.minLen)
	}
	f, err := st.load(testID)
	if err != nil {
		t.Fatal(err)
	}
	k, err := crypto.DeriveTPMPIN(testID, []byte(short))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tpm2.Unseal(s, &tpm2.Sealed{Public: f.Public, Private: f.Private, SRKName: f.SRK}, k.Auth)
	if err != nil || bytes.Equal(raw, sec) {
		t.Fatalf("the TPM holds the platform secret itself: %v", err)
	}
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
	if _, err := st.Load(ctx, testID); !errors.Is(err, keystore.ErrPIN) {
		t.Fatal(err)
	}
	if props, err := tpm2.ReadProperties(s); err != nil || props.LockoutCounter != 0 {
		t.Fatalf("%+v %v", props, err)
	}
}
