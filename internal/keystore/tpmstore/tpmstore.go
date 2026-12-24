// Package tpmstore is the TPM2 key store of the CLI (spec/07 KS-17…KS-24, OI-72): the platform secret sealed by the
// TPM under the user's PIN. It is a package of its own so that only the CLI links the TPM client (internal/tpm2 and
// go-tpm); the desktop app and Android do not offer the store (KS-25) and do not carry it (depguard).
package tpmstore

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/tpm2"
)

// PIN limits of the TPM2 key store (KS-19): a new PIN has at least Limit.MinPIN characters (MinPIN, or MinPINWeak on a
// TPM that does not limit the guesses), at most MaxPIN bytes of UTF-8.
const (
	MinPIN     = 6
	MinPINWeak = 10
	MaxPIN     = 128
)

const (
	// ErrNoTPM: the machine has no TPM device (/dev/tpmrm0).
	ErrNoTPM keystore.Error = "keystore: no TPM 2.0 device (/dev/tpmrm0)"
	// ErrTPMAccess: the TPM device exists but the user may not open it (group tss).
	ErrTPMAccess keystore.Error = "keystore: no access to the TPM (/dev/tpmrm0 belongs to group tss)"
	// ErrWrongPIN: the PIN is wrong; the TPM counted the attempt (see WrongPINError).
	ErrWrongPIN keystore.Error = "keystore: wrong PIN"
	// ErrLockout: the TPM refuses PIN attempts for now (dictionary-attack lockout).
	ErrLockout keystore.Error = "keystore: the TPM refuses PIN attempts for now (too many wrong PINs)"
	// ErrTPMChanged: the TPM was cleared or is another one; the sealed secret is lost.
	ErrTPMChanged keystore.Error = "keystore: the TPM was cleared or is not the one the device key was sealed with"
	// ErrNoDA: the TPM's dictionary-attack protection is off, so it would not limit PIN guesses (KS-21).
	ErrNoDA keystore.Error = "keystore: the TPM's dictionary-attack protection is off"
	// ErrOwnerPassword: the TPM's owner hierarchy has a password, which the key store does not ask for (KS-18).
	ErrOwnerPassword keystore.Error = "keystore: the TPM's owner hierarchy has a password" //nolint:gosec // G101: an error message, no credential
	// ErrPIN: a PIN breaks the rules of KS-19 (see PINError).
	ErrPIN keystore.Error = "keystore: the PIN breaks the length rules"
)

// PINError is ErrPIN with the minimum length that applied.
type PINError struct{ Min int }

func (e *PINError) Error() string {
	why := ""
	if e.Min > MinPIN {
		why = " on a TPM that does not limit guesses"
	}
	return fmt.Sprintf("keystore: the PIN needs at least %d characters%s and at most %d bytes", e.Min, why, MaxPIN)
}

// Is matches ErrPIN.
func (e *PINError) Is(target error) bool { return target == ErrPIN }

// WrongPINError is ErrWrongPIN with the number of attempts left before the TPM locks out (Left < 0: unknown).
type WrongPINError struct{ Left int }

func (e *WrongPINError) Error() string {
	if e.Left < 0 {
		return string(ErrWrongPIN)
	}
	return fmt.Sprintf("%s (%d attempts left before the TPM locks out)", ErrWrongPIN, e.Left)
}

// Is matches ErrWrongPIN.
func (e *WrongPINError) Is(target error) bool { return target == ErrWrongPIN }

// Store keeps the platform secret as an object sealed by the TPM (07 KS-17…KS-24): the file "tpm-<id>" in Dir holds
// the sealed object, which only this TPM opens and only with the user's PIN. The TPM's dictionary-attack protection
// limits the guesses, against a thief of the machine only if its lockout authorization is set (Limit). Nothing is
// stored in the TPM itself.
type Store struct {
	Dir string
	// Open opens the TPM and returns a function that closes it; nil opens /dev/tpmrm0.
	Open func() (tpm2.Transport, func() error, error)
	// PIN asks the user for the PIN. With create true it is a new PIN of at least minLen characters (Limit.MinPIN): the
	// callback names the minimum, asks twice and compares.
	PIN func(ctx context.Context, create bool, minLen int) ([]byte, error)
	// Weak is told, before the PIN is asked for, that the TPM does not limit PIN guesses (KS-21); nil: nobody is.
	Weak func(l Limit, create bool)
}

// Limit says whether the TPM limits the PIN guesses of someone who has the machine (KS-21).
type Limit int

const (
	// LimitOK: a thief gets only the guesses that the dictionary-attack parameters allow.
	LimitOK Limit = iota
	// LimitResettable: the lockout authorization is empty, so everyone who can send commands to the TPM may reset the
	// count of wrong PINs.
	LimitResettable
	// LimitLoose: the parameters themselves allow more than MaxGuesses guesses in a year.
	LimitLoose
)

// MinPIN returns the minimum length of a new PIN (KS-19): where the TPM does not limit the guesses, only the PIN's
// length does. PINs chosen before keep opening whatever their length.
func (l Limit) MinPIN() int {
	if l == LimitOK {
		return MinPIN
	}
	return MinPINWeak
}

// MaxGuesses is the number of guesses per year up to which the dictionary-attack parameters count as a limit
// (KS-21): a tenth of all 6-digit PINs. Common settings allow some thousand to some ten thousand.
const MaxGuesses = 100_000

const secondsPerYear = 365 * 24 * 3600

// limitOf judges the TPM's dictionary-attack protection; the lockout interval is not 0 (usable) or the TPM counts as
// loose.
func limitOf(p *tpm2.Properties) Limit {
	if !p.LockoutAuthSet {
		return LimitResettable
	}
	if p.LockoutInterval == 0 {
		return LimitLoose
	}
	if uint64(p.MaxAuthFail)+secondsPerYear/uint64(p.LockoutInterval) > MaxGuesses {
		return LimitLoose
	}
	return LimitOK
}

// warn reports a TPM that does not limit PIN guesses.
func (t Store) warn(p *tpm2.Properties, create bool) {
	l := limitOf(p)
	if l == LimitOK {
		return
	}
	if t.Weak != nil {
		t.Weak(l, create)
	}
}

var _ keystore.Store = Store{}

// Kind returns keystore.KindTPM2.
func (Store) Kind() string { return keystore.KindTPM2 }

// tpmFile is the stored form of a sealed platform secret (KS-18), strict canonical CBOR.
type tpmFile struct {
	V       uint64 `cbor:"v"`
	Public  []byte `cbor:"public"`
	Private []byte `cbor:"private"`
	SRK     []byte `cbor:"srk"`
	// Manufacturer is the TPM's TPM_PT_MANUFACTURER at sealing (KS-22).
	Manufacturer string `cbor:"manufacturer"`
	// Limited: the TPM limited PIN guesses at sealing (LimitOK, KS-21, KS-22). Not in version 1.
	Limited bool `cbor:"limited,omitempty"`
}

const (
	// Version 1 seals the platform secret under an authValue derived from the PIN alone; it is only read, and
	// replaced at the next unlock. Version 2 seals the masked secret under the stretched PIN (KS-19). The parameters
	// belong to the version: the file names none that someone who can write it could change.
	tpmFileV1 = 1
	tpmFileV  = 2
	// maxTPMFile bounds the stored file before it is decoded.
	maxTPMFile = 4096
)

func (t Store) name(id string) string { return "tpm-" + id }

// CheckPIN checks a PIN against KS-19 (the caller normalises it to NFC): a new one with the minimum of its TPM
// (Limit.MinPIN), one that unlocks with MinPIN, the shortest that was ever allowed.
func CheckPIN(pin []byte, minLen int) error {
	if !utf8.Valid(pin) || utf8.RuneCount(pin) < minLen || len(pin) > MaxPIN {
		return &PINError{Min: minLen}
	}
	return nil
}

// tpmDevice is the TPM device the store opens by default (tests point it elsewhere).
var tpmDevice = tpm2.DevicePath

// open opens the TPM.
func (t Store) open() (tpm2.Transport, func() error, error) {
	if t.Open != nil {
		return t.Open()
	}
	d, err := tpm2.OpenDevice(tpmDevice)
	if err != nil {
		return nil, nil, mapTPM(err)
	}
	return d, d.Close, nil
}

// Create asks for a new PIN (at least as long as this TPM requires, KS-19), seals a new platform secret under it, checks
// that it unseals, and stores the sealed object. It refuses a TPM in lockout and one without dictionary-attack
// protection, and warns of one that does not limit the guesses of a thief (KS-21).
func (t Store) Create(ctx context.Context, id string) (crypto.Secret, error) {
	if err := keystore.CheckID(id); err != nil {
		return nil, err
	}
	tr, closeTPM, err := t.open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeTPM() }()
	p, err := tpm2.ReadProperties(tr)
	if err != nil {
		return nil, mapTPM(err)
	}
	if err := usable(p); err != nil {
		return nil, err
	}
	t.warn(p, true)
	minLen := limitOf(p).MinPIN()
	pin, err := t.PIN(ctx, true, minLen)
	defer clear(pin)
	if err != nil {
		return nil, err
	}
	if err := CheckPIN(pin, minLen); err != nil {
		return nil, err
	}
	sec := keystore.NewSecret()
	if err := t.seal(tr, p, id, pin, sec); err != nil {
		sec.Wipe()
		return nil, mapTPM(err)
	}
	return sec, nil
}

// stretch derives the authValue and the mask from a PIN (KS-19) and returns what wipes them. A seam: the tests keep the
// result per PIN, since one derivation takes seconds under the race detector.
var stretch = func(id string, pin []byte) (*crypto.TPMPIN, func(), error) {
	k, err := crypto.DeriveTPMPIN(id, pin)
	if err != nil {
		return nil, nil, err
	}
	return k, k.Wipe, nil
}

// seal seals the platform secret sec under the PIN, checks that it unseals and only then replaces the file of id in
// one step (KS-18, KS-19): whatever happens before leaves the old file, and both open with the same PIN.
func (t Store) seal(tr tpm2.Transport, p *tpm2.Properties, id string, pin, sec []byte) error {
	k, wipe, err := stretch(id, pin)
	if err != nil {
		return err
	}
	defer wipe()
	masked, err := k.Mask(sec)
	if err != nil {
		return err
	}
	defer masked.Wipe()
	s, err := tpm2.Seal(tr, k.Auth, masked)
	if err != nil {
		return err
	}
	if err := probe(tr, s, k.Auth, masked); err != nil {
		return err
	}
	b, _ := cbor.Marshal(tpmFile{V: tpmFileV, Public: s.Public, Private: s.Private, SRK: s.SRKName,
		Manufacturer: p.Manufacturer, Limited: limitOf(p) == LimitOK}) // fixed types always encode
	return t.save(id, b)
}

// usable refuses a TPM that would not protect the PIN (KS-21).
func usable(p *tpm2.Properties) error {
	if p.OwnerAuthSet {
		return ErrOwnerPassword
	}
	if p.InLockout {
		return ErrLockout
	}
	if p.LockoutInterval == 0 {
		return ErrNoDA
	}
	return nil
}

// probe unseals the new object once and compares (KS-18): a TPM or a bus that breaks parameter encryption is found
// before the secret is used.
func probe(tr tpm2.Transport, s *tpm2.Sealed, auth, sec []byte) error {
	got, err := tpm2.Unseal(tr, s, auth)
	if err != nil {
		return err
	}
	defer got.Wipe()
	if subtle.ConstantTimeCompare(got, sec) != 1 {
		return keystore.ErrCorrupt
	}
	return nil
}

// save writes the sealed object atomically (mode 0600).
func (t Store) save(id string, b []byte) error {
	if err := os.MkdirAll(t.Dir, 0o700); err != nil {
		return err
	}
	return (sync.FileStore{Dir: t.Dir}).Save(t.name(id), b)
}

// load reads and decodes the sealed object of id.
func (t Store) load(id string) (*tpmFile, error) {
	if err := keystore.CheckID(id); err != nil {
		return nil, err
	}
	b, err := (sync.FileStore{Dir: t.Dir}).Load(t.name(id))
	if errors.Is(err, sync.ErrNotFound) {
		return nil, keystore.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return decodeTPMFile(b)
}

// decodeTPMFile decodes a stored sealed object (KS-18).
func decodeTPMFile(b []byte) (*tpmFile, error) {
	if len(b) > maxTPMFile {
		return nil, keystore.ErrCorrupt
	}
	var f tpmFile
	if cbor.Unmarshal(b, &f) != nil {
		return nil, keystore.ErrCorrupt
	}
	switch f.V {
	case tpmFileV:
		return &f, nil
	case tpmFileV1:
		if !f.Limited {
			return &f, nil
		}
	}
	return nil, keystore.ErrCorrupt
}

// Load opens the TPM, asks for the PIN and unseals the platform secret of id (KS-23). A wrong PIN is a
// *WrongPINError with the attempts left; a TPM in lockout is ErrLockout before the PIN is asked for. A file of version 1
// is replaced by one of version 2 once the PIN opened it, whatever a new PIN would need; if that fails, the old one
// stays and the next Load tries again.
func (t Store) Load(ctx context.Context, id string) (crypto.Secret, error) {
	f, err := t.load(id)
	if err != nil {
		return nil, err
	}
	tr, closeTPM, err := t.open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeTPM() }()
	p, err := tpm2.ReadProperties(tr)
	if err != nil {
		return nil, mapTPM(err)
	}
	if p.InLockout {
		return nil, ErrLockout
	}
	t.warn(p, false)
	pin, err := t.PIN(ctx, false, MinPIN)
	defer clear(pin)
	if err != nil {
		return nil, err
	}
	if err := CheckPIN(pin, MinPIN); err != nil {
		return nil, err // cannot be the PIN: no attempt is spent on it
	}
	sec, err := unseal(tr, f, id, pin)
	if errors.Is(err, tpm2.ErrAuthFail) {
		return nil, &WrongPINError{Left: attemptsLeft(tr)}
	}
	if err != nil {
		return nil, mapTPM(err)
	}
	if f.V == tpmFileV1 {
		_ = t.seal(tr, p, id, pin, sec)
	}
	return sec, nil
}

// unseal opens a stored object with the PIN by the rules of the file's version (KS-19).
func unseal(tr tpm2.Transport, f *tpmFile, id string, pin []byte) (crypto.Secret, error) {
	o := &tpm2.Sealed{Public: f.Public, Private: f.Private, SRKName: f.SRK}
	if f.V == tpmFileV1 {
		auth := crypto.TPMAuthValue(id, pin)
		defer auth.Wipe()
		sec, err := tpm2.Unseal(tr, o, auth)
		if err != nil {
			return nil, err
		}
		if len(sec) != keystore.SecretSize {
			sec.Wipe()
			return nil, keystore.ErrCorrupt
		}
		return sec, nil
	}
	k, wipe, err := stretch(id, pin)
	if err != nil {
		return nil, err
	}
	defer wipe()
	masked, err := tpm2.Unseal(tr, o, k.Auth)
	if err != nil {
		return nil, err
	}
	defer masked.Wipe()
	sec, err := k.Mask(masked)
	if err != nil {
		return nil, keystore.ErrCorrupt
	}
	return sec, nil
}

// attemptsLeft reads how many wrong PINs the TPM still accepts before it locks out (-1 if it does not say).
func attemptsLeft(tr tpm2.Transport) int {
	p, err := tpm2.ReadProperties(tr)
	if err != nil {
		return -1
	}
	return max(int(p.MaxAuthFail)-int(p.LockoutCounter), 0)
}

// Delete removes the sealed object of id; a missing one is no error. The TPM keeps nothing.
func (t Store) Delete(_ context.Context, id string) error {
	if err := keystore.CheckID(id); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(t.Dir, t.name(id)))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Info describes the TPM a platform secret is sealed with.
type Info struct {
	// Manufacturer is the TPM's vendor id (TPM_PT_MANUFACTURER, tpm2.Properties).
	Manufacturer string
	// Hardware is false for a TPM known to be software and for one that did not limit PIN guesses at sealing (KS-22):
	// such a device registers storage "software".
	Hardware bool
}

// Info returns what the sealed object of id records about its TPM, without opening the TPM.
func (t Store) Info(id string) (Info, error) {
	f, err := t.load(id)
	if err != nil {
		return Info{}, err
	}
	return Info{Manufacturer: f.Manufacturer, Hardware: f.Limited && !softwareTPM[f.Manufacturer]}, nil
}

// softwareTPM are the manufacturer ids of software TPMs (KS-22): "IBM" is the reference implementation that swtpm
// and libtpms run (also behind the vTPM of QEMU and libvirt).
var softwareTPM = map[string]bool{"IBM": true}

// mapTPM maps the errors of internal/tpm2 to those of this package and of keystore.
func mapTPM(err error) error {
	switch {
	case errors.Is(err, tpm2.ErrNoDevice):
		return ErrNoTPM
	case errors.Is(err, tpm2.ErrPermission):
		return ErrTPMAccess
	case errors.Is(err, tpm2.ErrLockout):
		return ErrLockout
	case errors.Is(err, tpm2.ErrSRKChanged):
		return ErrTPMChanged
	case errors.Is(err, tpm2.ErrBadObject):
		return keystore.ErrCorrupt
	case errors.Is(err, tpm2.ErrOwnerAuth):
		return ErrOwnerPassword
	}
	return err
}
