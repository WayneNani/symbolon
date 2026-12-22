package tpm2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

// The tests against swtpm (libtpms) check go-tpm's encoding and session cryptography with this package's templates,
// sessions and policy end to end: the TPM
// verifies the client's HMACs, decrypts the sensitive part of Create and encrypts the result of Unseal. They run only
// with SYMBOLON_TEST_SWTPM set (swtpm.Env); the coverage gates set it.

func TestSwtpmRoundTrip(t *testing.T) {
	s := swtpm.Start(t)
	p, err := ReadProperties(s)
	if err != nil {
		t.Fatal(err)
	}
	if p.Manufacturer != "IBM" || p.OwnerAuthSet || p.LockoutAuthSet || p.InLockout || p.LockoutInterval == 0 || p.MaxAuthFail == 0 {
		t.Fatalf("properties %+v", p)
	}
	data := bytes.Repeat([]byte{7}, 32)
	// Neither the secret nor the authValue crosses the bus in the clear (KS-20): parameter encryption in both
	// directions, the authValue only as HMAC key.
	var wire [][]byte
	s.Tamper = func(cmd, resp []byte) []byte {
		wire = append(wire, append([]byte{}, cmd...), append([]byte{}, resp...))
		return resp
	}
	sealed, err := Seal(s, testAuth, data)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		out, err := Unseal(s, sealed, testAuth)
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("unseal: %x %v", out, err)
		}
	}
	s.Tamper = nil
	for _, b := range wire {
		if bytes.Contains(b, data[:16]) || bytes.Contains(b, testAuth[:16]) {
			t.Fatalf("in the clear on the bus: %x", b)
		}
	}
	// Trailing zero bytes of an authValue do not count (Part 1 §19.6.4), on both sides.
	z, err := Seal(s, []byte("pin\x00\x00"), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := Unseal(s, z, []byte("pin")); err != nil || string(out) != "x" {
		t.Fatalf("%q %v", out, err)
	}
	// An empty authValue works as well (the key store never uses one).
	e, err := Seal(s, nil, []byte("y"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := Unseal(s, e, nil); err != nil || string(out) != "y" {
		t.Fatalf("%q %v", out, err)
	}
}

// TestSwtpmDictionaryAttack: a wrong authValue counts against the TPM's limit; at the limit the TPM locks out, also
// for the right one, until the lockout is reset.
func TestSwtpmDictionaryAttack(t *testing.T) {
	s := swtpm.Start(t)
	s.SetDA(t, 2, 1000)
	sealed, err := Seal(s, testAuth, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	for i := uint32(1); i <= 2; i++ {
		if _, err := Unseal(s, sealed, []byte("wrong")); !errors.Is(err, ErrAuthFail) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if p, err := ReadProperties(s); err != nil || p.LockoutCounter != i {
			t.Fatalf("counter %+v %v", p, err)
		}
	}
	if p, err := ReadProperties(s); err != nil || !p.InLockout || p.MaxAuthFail != 2 {
		t.Fatalf("lockout %+v %v", p, err)
	}
	if _, err := Unseal(s, sealed, testAuth); !errors.Is(err, ErrLockout) {
		t.Fatal(err)
	}
	s.ResetDA(t)
	if out, err := Unseal(s, sealed, testAuth); err != nil || string(out) != "secret" {
		t.Fatalf("%q %v", out, err)
	}
}

// TestSwtpmClear: after TPM2_Clear the storage key differs, the sealed object is lost.
func TestSwtpmClear(t *testing.T) {
	s := swtpm.Start(t)
	sealed, err := Seal(s, testAuth, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	s.Clear(t)
	if _, err := Unseal(s, sealed, testAuth); err != ErrSRKChanged {
		t.Fatal(err)
	}
	// With the old storage key's name the TPM itself refuses the object (another TPM, or a forged name).
	again, err := Seal(s, testAuth, []byte("other"))
	if err != nil {
		t.Fatal(err)
	}
	sealed.SRKName = again.SRKName
	if _, err := Unseal(s, sealed, testAuth); err != ErrBadObject {
		t.Fatal(err)
	}
}

func TestSwtpmOwnerAuth(t *testing.T) {
	s := swtpm.Start(t)
	sealed, err := Seal(s, testAuth, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	s.SetOwnerAuth(t, []byte("owner"))
	if _, err := Seal(s, testAuth, nil); err != ErrOwnerAuth {
		t.Fatal(err)
	}
	if _, err := Unseal(s, sealed, testAuth); err != ErrOwnerAuth {
		t.Fatal(err)
	}
}

// TestSwtpmDamagedObject: a changed private part fails the TPM's integrity check.
func TestSwtpmDamagedObject(t *testing.T) {
	s := swtpm.Start(t)
	sealed, err := Seal(s, testAuth, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 5, len(sealed.Private) - 1} {
		d := *sealed
		d.Private = append([]byte{}, sealed.Private...)
		d.Private[i] ^= 1
		if _, err := Unseal(s, &d, testAuth); err != ErrBadObject {
			t.Fatalf("byte %d: %v", i, err)
		}
	}
}

// TestSwtpmTamper: a response changed on the bus fails go-tpm's HMAC check (Create, Unseal); a command changed on the bus
// fails the TPM's check of the client's HMAC.
func TestSwtpmTamper(t *testing.T) {
	s := swtpm.Start(t)
	sealed, err := Seal(s, testAuth, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	flipParam := func(code gotpm.TPMCC) func(cmd, resp []byte) []byte {
		return func(cmd, resp []byte) []byte {
			if gotpm.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) == code && binary.BigEndian.Uint32(resp[6:10]) == 0 {
				resp[10+4+7] ^= 1 // header, parameter size; in the first parameter (no response handle)
			}
			return resp
		}
	}
	s.Tamper = flipParam(gotpm.TPMCCUnseal)
	if _, err := Unseal(s, sealed, testAuth); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	s.Tamper = flipParam(gotpm.TPMCCCreate)
	if _, err := Seal(s, testAuth, []byte("x")); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	s.Tamper = nil
	// The client's own HMAC: an Unseal under a policy session whose HMAC was computed for another authValue is
	// refused and counted.
	if _, err := Unseal(s, sealed, append([]byte{1}, testAuth[1:]...)); !errors.Is(err, ErrAuthFail) {
		t.Fatal(err)
	}
}

// TestSwtpmFaults: a transport failure at every command of Seal and Unseal reaches the caller, except at a flush
// (ignored: the resource manager cleans up).
func TestSwtpmFaults(t *testing.T) {
	base := swtpm.Start(t)
	sealed, err := Seal(base, testAuth, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	sealCmds := base.Sent
	before := base.Sent
	if _, err := Unseal(base, sealed, testAuth); err != nil {
		t.Fatal(err)
	}
	unsealCmds := base.Sent - before
	for n := 1; n <= sealCmds; n++ {
		s := swtpm.Start(t)
		s.FailAt = n
		_, err := Seal(s, testAuth, []byte("secret"))
		if n == sealCmds {
			if err != nil { // the last command is the flush of the storage key
				t.Fatalf("seal, flush: %v", err)
			}
			continue
		}
		if err != swtpm.ErrFault {
			t.Fatalf("seal, command %d: %v", n, err)
		}
	}
	for n := 1; n <= unsealCmds; n++ {
		s := swtpm.Start(t)
		s.FailAt = 0
		again, err := Seal(s, testAuth, []byte("secret"))
		if err != nil {
			t.Fatal(err)
		}
		s.FailAt = s.Sent + n
		out, err := Unseal(s, again, testAuth)
		if err == nil && string(out) == "secret" {
			continue // a flush failed
		}
		if err != swtpm.ErrFault {
			t.Fatalf("unseal, command %d: %v", n, err)
		}
	}
}
