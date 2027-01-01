package tpmstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

const testID = "0123456789abcdef0123456789abcdef"

// longPIN is a PIN that every TPM accepts as a new one (KS-19), also swtpm with its empty lockout authorization.
const longPIN = "1234567890"

// pins answers the PIN prompts of a TPM store with fixed PINs, counts them and keeps the minimum length named last.
type pins struct {
	pin    string
	err    error
	asked  int
	minLen int
}

func (p *pins) ask(_ context.Context, _ bool, minLen int) ([]byte, error) {
	p.asked++
	p.minLen = minLen
	return []byte(p.pin), p.err
}

// tpmStore returns a TPM store in a temporary directory over tr.
func tpmStore(t *testing.T, tr tpm2.Transport, p *pins) Store {
	return Store{Dir: t.TempDir(), PIN: p.ask, Open: func() (tpm2.Transport, func() error, error) {
		return tr, func() error { return nil }, nil
	}}
}

// TestTPMStore (07 KS-17…KS-23): create, load, wrong PIN with the attempts left, info, delete.
func TestTPMStore(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t)
	p := &pins{pin: longPIN}
	st := tpmStore(t, s, p)
	if st.Kind() != keystore.KindTPM2 {
		t.Fatal(st.Kind())
	}
	sec, err := st.Create(ctx, testID)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(st.Dir, "tpm-"+testID))
	if err != nil || fi.Mode().Perm() != 0o600 || len(sec) != keystore.SecretSize {
		t.Fatalf("%v %v", fi, err)
	}
	got, err := st.Load(ctx, testID)
	if err != nil || !bytes.Equal(got, sec) {
		t.Fatalf("load: %v", err)
	}
	info, err := st.Info(testID)
	if err != nil || info != (Info{Manufacturer: "IBM", Hardware: false}) {
		t.Fatalf("info %+v %v", info, err)
	}
	p.pin = "654321"
	_, err = st.Load(ctx, testID)
	var wrong *WrongPINError
	if !errors.As(err, &wrong) || wrong.Left != 2 || !errors.Is(err, keystore.ErrWrongPIN) || errors.Is(err, keystore.ErrCorrupt) ||
		err.Error() != "keystore: wrong PIN (2 attempts left before the TPM locks out)" {
		t.Fatalf("wrong PIN: %v", err)
	}
	if err := st.Delete(ctx, testID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(ctx, testID); err != keystore.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := st.Info(testID); err != keystore.ErrNotFound {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, testID); err != nil {
		t.Fatal(err)
	}
}

// TestTPMStoreLockout (KS-21): at the TPM's limit the store refuses before it asks for the PIN.
func TestTPMStoreLockout(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t)
	s.SetDA(t, 2, 1000)
	p := &pins{pin: longPIN}
	st := tpmStore(t, s, p)
	if _, err := st.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	p.pin = "000000"
	for _, left := range []int{1, 0} {
		var wrong *WrongPINError
		if _, err := st.Load(ctx, testID); !errors.As(err, &wrong) || wrong.Left != left {
			t.Fatalf("left %d: %v", left, err)
		}
	}
	asked := p.asked
	if _, err := st.Load(ctx, testID); err != keystore.ErrLockout || p.asked != asked {
		t.Fatalf("%v, asked %d", err, p.asked-asked)
	}
	if _, err := st.Create(ctx, keystore.NewID()); err != keystore.ErrLockout || p.asked != asked {
		t.Fatalf("create: %v", err)
	}
	// In lockout the TPM answers TPM_RC_LOCKOUT even if the flag was not seen before (a race with another process,
	// here a GetCapability answer without the flag).
	s.Tamper = func(cmd, resp []byte) []byte {
		if binary.BigEndian.Uint32(cmd[6:10]) == 0x17A {
			for i := 19; i+8 <= len(resp); i += 8 {
				if binary.BigEndian.Uint32(resp[i:]) == 0x200 {
					resp[i+6] &^= 2 // TPMA_PERMANENT.inLockout, bit 9
				}
			}
		}
		return resp
	}
	if _, err := st.Load(ctx, testID); err != keystore.ErrLockout || p.asked != asked+1 {
		t.Fatalf("%v, asked %d", err, p.asked-asked)
	}
	s.Tamper = nil
	s.ResetDA(t)
	p.pin = longPIN
	if _, err := st.Load(ctx, testID); err != nil {
		t.Fatal(err)
	}
}

// TestTPMStoreRefusals (KS-21, KS-24): a TPM without DA protection, with an owner password, a cleared TPM, a
// damaged object, a PIN that breaks the rules, a dismissed prompt.
func TestTPMStoreRefusals(t *testing.T) {
	ctx := context.Background()
	s := swtpm.Start(t)
	p := &pins{pin: longPIN}
	st := tpmStore(t, s, p)
	if _, err := st.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(st.Dir, "tpm-"+testID)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A damaged private part.
	var f tpmFile
	if err := cbor.Unmarshal(good, &f); err != nil {
		t.Fatal(err)
	}
	f.Private[len(f.Private)-1] ^= 1
	bad, _ := cbor.Marshal(f)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(ctx, testID); err != keystore.ErrCorrupt {
		t.Fatal(err)
	}
	// A sealed object of another size than a platform secret.
	k, err := crypto.DeriveTPMPIN(testID, []byte(longPIN))
	if err != nil {
		t.Fatal(err)
	}
	o, err := tpm2.Seal(s, k.Auth, []byte("short"))
	if err != nil {
		t.Fatal(err)
	}
	short, _ := cbor.Marshal(tpmFile{V: tpmFileV, Public: o.Public, Private: o.Private, SRK: o.SRKName})
	if err := os.WriteFile(path, short, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(ctx, testID); err != keystore.ErrCorrupt {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	// Dismissed prompts and a PIN that breaks KS-19.
	p.err = keystore.ErrCancelled
	if _, err := st.Load(ctx, testID); err != keystore.ErrCancelled {
		t.Fatal(err)
	}
	if _, err := st.Create(ctx, keystore.NewID()); err != keystore.ErrCancelled {
		t.Fatal(err)
	}
	p.err = nil
	p.pin = "12345"
	if _, err := st.Create(ctx, keystore.NewID()); !errors.Is(err, keystore.ErrPIN) {
		t.Fatal(err)
	}
	p.pin = longPIN
	// No dictionary-attack protection.
	s.SetDA(t, 5, 0)
	if _, err := st.Create(ctx, keystore.NewID()); err != keystore.ErrNoDA {
		t.Fatal(err)
	}
	s.SetDA(t, 5, 1000)
	// A cleared TPM.
	s.Clear(t)
	if _, err := st.Load(ctx, testID); err != keystore.ErrTPMChanged {
		t.Fatal(err)
	}
	// An owner password.
	s.SetOwnerAuth(t, []byte("owner"))
	if _, err := st.Load(ctx, testID); err != keystore.ErrOwnerPassword {
		t.Fatal(err)
	}
	if _, err := st.Create(ctx, keystore.NewID()); err != keystore.ErrOwnerPassword {
		t.Fatal(err)
	}
}

// TestTPMStoreFaults: a transport failure at every command of Create and Load reaches the caller; a failure while
// counting the attempts left after a wrong PIN leaves them unknown.
func TestTPMStoreFaults(t *testing.T) {
	ctx := context.Background()
	base := swtpm.Start(t)
	p := &pins{pin: longPIN}
	st := tpmStore(t, base, p)
	if _, err := st.Create(ctx, testID); err != nil {
		t.Fatal(err)
	}
	createCmds := base.Sent
	for n := 1; n <= createCmds; n++ {
		s := swtpm.Start(t)
		s.FailAt = n
		_, err := tpmStore(t, s, p).Create(ctx, testID)
		if err != nil && err != swtpm.ErrFault {
			t.Fatalf("create, command %d: %v", n, err)
		}
	}
	before := base.Sent
	if _, err := st.Load(ctx, testID); err != nil {
		t.Fatal(err)
	}
	// Every Load in a TPM of its own: a failed transport leaves transient objects behind (no resource manager).
	fresh := func() (*swtpm.TPM, Store) {
		s := swtpm.Start(t)
		fs := tpmStore(t, s, p)
		if _, err := fs.Create(ctx, testID); err != nil {
			t.Fatal(err)
		}
		return s, fs
	}
	for n := 1; n <= base.Sent-before; n++ {
		s, fs := fresh()
		s.FailAt = s.Sent + n
		if _, err := fs.Load(ctx, testID); err != nil && err != swtpm.ErrFault {
			t.Fatalf("load, command %d: %v", n, err)
		}
	}
	// The wrong PIN's GetCapability fails: the attempts left are unknown.
	s, fs := fresh()
	p.pin = "000000"
	before = s.Sent
	_, err := fs.Load(ctx, testID)
	var wrong *WrongPINError
	if !errors.As(err, &wrong) || wrong.Left < 0 {
		t.Fatal(err)
	}
	s.FailAt = s.Sent + (s.Sent - before) // the last command of the next Load: attemptsLeft
	_, err = fs.Load(ctx, testID)
	if !errors.As(err, &wrong) || wrong.Left != -1 || err.Error() != string(keystore.ErrWrongPIN) {
		t.Fatalf("%v", err)
	}
	// A data directory that cannot be created.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p.pin = longPIN
	st.Dir = file
	if _, err := st.Create(ctx, testID); err == nil {
		t.Fatal("created below a file")
	}
}

// TestTPMStoreOffline: what needs no TPM (KS-18, KS-19, KS-24).
func TestTPMStoreOffline(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		pin    string
		minLen int
		ok     bool
	}{
		{"123456", MinPIN, true}, {"12345", MinPIN, false}, {"äöüäöü", MinPIN, true}, {"äöüäö", MinPIN, false},
		{"\xff23456", MinPIN, false}, {strings.Repeat("1", MaxPIN), MinPIN, true},
		{strings.Repeat("1", MaxPIN+1), MinPIN, false}, {longPIN, MinPINWeak, true}, {longPIN[1:], MinPINWeak, false},
		{"äöüäöüäöüä", MinPINWeak, true}, {"äöüäöüäöü", MinPINWeak, false},
	} {
		err := CheckPIN([]byte(c.pin), c.minLen)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, keystore.ErrPIN)) {
			t.Fatalf("%q, at least %d: %v", c.pin, c.minLen, err)
		}
	}
	for minLen, want := range map[int]string{
		MinPIN:     "keystore: the PIN needs at least 6 characters and at most 128 bytes",
		MinPINWeak: "keystore: the PIN needs at least 10 characters on a TPM that does not limit guesses and at most 128 bytes",
	} {
		if err := error(&PINError{Min: minLen}); !errors.Is(err, keystore.ErrPIN) || errors.Is(err, keystore.ErrWrongPIN) {
			t.Error("matches the wrong errors")
		}
		if got := (&PINError{Min: minLen}).Error(); got != want {
			t.Fatal(got)
		}
	}
	st := Store{Dir: t.TempDir(), PIN: (&pins{pin: "123456"}).ask}
	for _, err := range []error{
		func() error { _, err := st.Create(ctx, "x"); return err }(),
		func() error { _, err := st.Load(ctx, "x"); return err }(),
		func() error { _, err := st.Info("x"); return err }(),
		st.Delete(ctx, "x"),
	} {
		if err != keystore.ErrInvalidID {
			t.Fatal(err)
		}
	}
	// The default device: missing, or not accessible.
	old := tpmDevice
	defer func() { tpmDevice = old }()
	tpmDevice = filepath.Join(t.TempDir(), "missing")
	if _, err := st.Create(ctx, testID); err != keystore.ErrNoTPM {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		tpmDevice = filepath.Join(t.TempDir(), "locked")
		if err := os.WriteFile(tpmDevice, nil, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Create(ctx, testID); err != keystore.ErrTPMAccess {
			t.Fatal(err)
		}
	}
	// A device that does not answer like a TPM (a FIFO echoes the command).
	tpmDevice = filepath.Join(t.TempDir(), "fifo")
	if err := mkfifo(tpmDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Create(ctx, testID); !errors.Is(err, tpm2.ErrMalformed) {
		t.Fatal(err)
	}
	// Stored files that are not sealed objects of this store.
	path := filepath.Join(st.Dir, "tpm-"+testID)
	v3, _ := cbor.Marshal(tpmFile{V: 3})
	v1, _ := cbor.Marshal(tpmFile{V: 1})
	for _, b := range [][]byte{[]byte("junk"), make([]byte, maxTPMFile+1), v3, v1} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Load(ctx, testID); err != keystore.ErrCorrupt {
			t.Fatal(err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(ctx, testID); err == nil || err == keystore.ErrNotFound || err == keystore.ErrCorrupt {
		t.Fatalf("a directory: %v", err)
	}
	if err := st.Delete(ctx, testID); err == nil {
		t.Fatal("deleted a non-empty directory")
	}
	// Info of an object sealed by a hardware TPM.
	hw, _ := cbor.Marshal(tpmFile{V: tpmFileV, Manufacturer: "IFX", Limited: true})
	st.Dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(st.Dir, "tpm-"+testID), hw, 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := st.Info(testID); err != nil || info != (Info{Manufacturer: "IFX", Hardware: true}) {
		t.Fatalf("%+v %v", info, err)
	}
	// A transport that fails at once.
	down := Store{Dir: st.Dir, PIN: st.PIN, Open: func() (tpm2.Transport, func() error, error) {
		return failing{}, func() error { return nil }, nil
	}}
	if _, err := down.Load(ctx, testID); err != errDown {
		t.Fatal(err)
	}
	if _, err := down.Create(ctx, testID); err != errDown {
		t.Fatal(err)
	}
	refused := Store{Dir: st.Dir, PIN: st.PIN, Open: func() (tpm2.Transport, func() error, error) {
		return nil, nil, keystore.ErrTPMAccess
	}}
	if _, err := refused.Load(ctx, testID); err != keystore.ErrTPMAccess {
		t.Fatal(err)
	}
}

var errDown = errors.New("down")

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }

type failing struct{}

func (failing) Send([]byte) ([]byte, error) { return nil, errDown }

// FuzzDecodeTPMFile: a stored sealed object (KS-18) decodes strictly or not at all.
func FuzzDecodeTPMFile(f *testing.F) {
	good, _ := cbor.Marshal(tpmFile{V: tpmFileV, Public: []byte{1}, Private: []byte{2}, SRK: []byte{3},
		Manufacturer: "IFX"})
	f.Add(good)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := decodeTPMFile(b)
		if err != nil {
			return
		}
		re, _ := cbor.Marshal(*got)
		if !bytes.Equal(re, b) || got.V != tpmFileV {
			t.Fatalf("accepted %x", b)
		}
	})
}

// TestApp (07 KS-25): the desktop app knows the PIN before the store asks, reads the chip's state first and learns what the
// device registers.
func TestApp(t *testing.T) {
	ctx := context.Background()
	s, dir := swtpm.Start(t), t.TempDir()
	closed := 0
	a := App{Open: func() (tpm2.Transport, func() error, error) { return s, func() error { closed++; return nil }, nil }}
	st, err := a.Status()
	if closed != 1 {
		t.Fatalf("closed the TPM %d times", closed)
	}
	if err != nil || st != (keystore.PINStatus{MinPIN: MinPINWeak, Left: 3}) {
		t.Fatalf("%+v %v", st, err)
	}
	pin := []byte(longPIN)
	sec, err := a.With(dir, pin).Create(ctx, testID)
	if err != nil || string(pin) != longPIN {
		t.Fatalf("%v, PIN %q", err, pin)
	}
	if got, err := a.With(dir, pin).Load(ctx, testID); err != nil || !bytes.Equal(got, sec) {
		t.Fatal(err)
	}
	if _, err := a.With(dir, []byte("654321")).Load(ctx, testID); !errors.Is(err, keystore.ErrWrongPIN) {
		t.Fatal(err)
	}
	if st, err := a.Status(); err != nil || st.Left != 2 {
		t.Fatalf("%+v %v", st, err)
	}
	if a.Hardware(dir, testID) || a.Hardware(t.TempDir(), testID) { // a software TPM; no file
		t.Fatal("hardware")
	}
	st0 := Store{Dir: dir}
	f, err := st0.load(testID)
	if err != nil {
		t.Fatal(err)
	}
	f.Limited, f.Manufacturer = true, "IFX"
	b, _ := cbor.Marshal(*f)
	if err := st0.save(testID, b); err != nil || !a.Hardware(dir, testID) {
		t.Fatalf("%v: not hardware", err)
	}
	s.SetLockoutAuth(t, []byte("lockout"))
	if st, err := a.Status(); err != nil || !st.Limited || st.MinPIN != MinPIN {
		t.Fatalf("%+v %v", st, err)
	}
	s.SetOwnerAuth(t, []byte("owner"))
	if _, err := a.Status(); err != keystore.ErrOwnerPassword {
		t.Fatal(err)
	}
	s.FailAt = s.Sent + 1
	if _, err := a.Status(); !errors.Is(err, swtpm.ErrFault) {
		t.Fatal(err)
	}
	a.Open = func() (tpm2.Transport, func() error, error) { return nil, nil, tpm2.ErrPermission }
	if _, err := a.Status(); err != keystore.ErrTPMAccess {
		t.Fatal(err)
	}
}
