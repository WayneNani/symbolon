package tpm2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	gotpm "github.com/google/go-tpm/tpm2"
)

var testAuth = bytes.Repeat([]byte{0x42}, 32)

// sealedFake is a stored object for the fake TPM.
func sealedFake(f *fakeTPM) *Sealed {
	return &Sealed{Public: sealedPublic(), Private: []byte("private"), SRKName: name(f.pub)}
}

// on returns an answer hook that replaces the response to the command code cc.
func on(cc gotpm.TPMCC, r []byte) func(int, gotpm.TPMCC, []byte) []byte {
	return func(_ int, c gotpm.TPMCC, _ []byte) []byte {
		if c == cc {
			return r
		}
		return nil
	}
}

func TestLimits(t *testing.T) {
	f := newFakeTPM()
	big := make([]byte, MaxData+1)
	if _, err := Seal(f, testAuth, big); err != ErrTooLarge {
		t.Fatal(err)
	}
	if _, err := Seal(f, append(testAuth, 1), nil); err != ErrTooLarge {
		t.Fatal(err)
	}
	if _, err := Seal(f, []byte("pi\x00n"), nil); err != ErrAuthValue {
		t.Fatal(err)
	}
	s := sealedFake(f)
	for name, c := range map[string]struct {
		s    Sealed
		auth []byte
	}{
		"public":  {Sealed{Public: s.Public[1:], Private: s.Private}, testAuth},
		"private": {Sealed{Public: s.Public, Private: make([]byte, maxPrivate+1)}, testAuth},
	} {
		if _, err := Unseal(f, &c.s, c.auth); err != ErrBadObject {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := Unseal(f, s, append(testAuth, 1)); err != ErrTooLarge {
		t.Fatal(err)
	}
	if _, err := Unseal(f, s, []byte("\x00pin")); err != ErrAuthValue {
		t.Fatal(err)
	}
	if len(f.sent) != 0 {
		t.Fatalf("sent %v", f.sent)
	}
}

func TestCheckSealedPublic(t *testing.T) {
	good := sealedPublic()
	if !checkSealedPublic(good) {
		t.Fatal("good")
	}
	short := append([]byte{}, good[:len(good)-1]...)
	field := append([]byte{}, good...)
	field[len(good)-33] = 31 // the unique field's size: 31 of 32 bytes, one byte too many
	other := append([]byte{}, good...)
	other[5] ^= 1 // object attributes
	for _, p := range [][]byte{nil, short, field, other, append(good, 0)} {
		if checkSealedPublic(p) {
			t.Fatalf("accepted %x", p)
		}
	}
}

// TestFakeAnswers: the commands of Seal and Unseal up to the one that needs the session's HMAC, and the response
// codes of those commands.
func TestFakeAnswers(t *testing.T) {
	f := newFakeTPM()
	_, err := Seal(f, testAuth, []byte("secret"))
	var rc *RCError
	if !errors.As(err, &rc) || rc.Command != uint32(gotpm.TPMCCCreate) || rc.Code != uint32(gotpm.TPMRCCommandCode) {
		t.Fatal(err)
	}
	want := []gotpm.TPMCC{gotpm.TPMCCGetCapability, gotpm.TPMCCCreatePrimary, gotpm.TPMCCStartAuthSession,
		gotpm.TPMCCCreate}
	if len(f.sent) < len(want) || f.sent[len(f.sent)-1] != gotpm.TPMCCFlushContext {
		t.Fatalf("sent %v", f.sent)
	}
	for i, c := range want {
		if f.sent[i] != c {
			t.Fatalf("sent %v", f.sent)
		}
	}
	for name, c := range map[string]struct {
		rc   uint32
		want error
	}{
		"auth fail": {0x98E, ErrAuthFail}, // TPM_RC_AUTH_FAIL for session 1
		"bad auth":  {0x9A2, ErrAuthFail},
		"lockout":   {0x921, ErrLockout},
	} {
		f := newFakeTPM()
		f.answer = on(gotpm.TPMCCUnseal, errorResponse(c.rc))
		if _, err := Unseal(f, sealedFake(f), testAuth); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
		if f.sent[len(f.sent)-1] != gotpm.TPMCCFlushContext {
			t.Fatalf("%s: sent %v", name, f.sent)
		}
	}
	// Failures before Unseal: of the session, of the policy.
	for _, cc := range []gotpm.TPMCC{gotpm.TPMCCStartAuthSession, gotpm.TPMCCPolicyAuthValue,
		gotpm.TPMCCPolicyCommandCode} {
		f := newFakeTPM()
		f.answer = on(cc, errorResponse(0x101))
		if _, err := Unseal(f, sealedFake(f), testAuth); !errors.As(err, &rc) || rc.Code != 0x101 {
			t.Fatalf("%v: %v", cc, err)
		}
	}
}

// TestStorageKeyAnswers: what Seal and Unseal check of the storage key and the loaded object.
func TestStorageKeyAnswers(t *testing.T) {
	f := newFakeTPM()
	f.perm = permOwnerAuthSet
	if _, err := Seal(f, testAuth, nil); err != ErrOwnerAuth {
		t.Fatal(err)
	}
	if _, err := Unseal(f, sealedFake(f), testAuth); err != ErrOwnerAuth {
		t.Fatal(err)
	}
	f = newFakeTPM()
	f.answer = on(gotpm.TPMCCGetCapability, errorResponse(0x101))
	if _, err := Seal(f, testAuth, nil); !errors.As(err, new(*RCError)) {
		t.Fatal(err)
	}
	f = newFakeTPM()
	f.answer = on(gotpm.TPMCCCreatePrimary, errorResponse(0x101))
	if _, err := Seal(f, testAuth, nil); !errors.As(err, new(*RCError)) {
		t.Fatal(err)
	}
	edit := func(at int, v byte) func([]byte) []byte {
		return func(p []byte) []byte {
			p = append([]byte{}, p...)
			p[at] = v
			return p
		}
	}
	n := len(srkTemplate())
	for name, change := range map[string]func([]byte) []byte{
		"length":    func(p []byte) []byte { return append(p, 0) },
		"template":  edit(5, 0),             // object attributes
		"x size":    edit(n-eccPoint+1, 31), // the size of x
		"y size":    edit(n-eccPoint/2+1, 31),
		"truncated": func(p []byte) []byte { return p[:10] },
	} {
		f := newFakeTPM()
		f.pub = change(f.pub)
		if _, err := Seal(f, testAuth, nil); err != ErrMalformed {
			t.Fatalf("%s: %v", name, err)
		}
		if f.sent[len(f.sent)-1] != gotpm.TPMCCFlushContext {
			t.Fatalf("%s: sent %v", name, f.sent)
		}
	}
	// The name of the storage key is not the one of its public area.
	f = newFakeTPM()
	other := newFakeTPM()
	f.answer = func(_ int, cc gotpm.TPMCC, cmd []byte) []byte {
		if cc != gotpm.TPMCCCreatePrimary {
			return nil
		}
		r := f.respond(cc, cmd)
		copy(r[len(r)-5-32:], name(other.pub)[2:])
		return r
	}
	if _, err := Seal(f, testAuth, nil); err != ErrMalformed {
		t.Fatal(err)
	}
	// Another storage key than at sealing.
	f = newFakeTPM()
	s := sealedFake(f)
	s.SRKName = name(other.pub)
	if _, err := Unseal(f, s, testAuth); err != ErrSRKChanged {
		t.Fatal(err)
	}
	// Load: another name, a refused parameter, another failure.
	f = newFakeTPM()
	f.objName = name(f.pub)
	if _, err := Unseal(f, sealedFake(f), testAuth); err != ErrMalformed {
		t.Fatal(err)
	}
	f = newFakeTPM()
	f.answer = on(gotpm.TPMCCLoad, errorResponse(0x1DF)) // TPM_RC_INTEGRITY, parameter 1
	if _, err := Unseal(f, sealedFake(f), testAuth); err != ErrBadObject {
		t.Fatal(err)
	}
	f = newFakeTPM()
	f.answer = on(gotpm.TPMCCLoad, errorResponse(0x18B)) // TPM_RC_HANDLE, handle 1
	if _, err := Unseal(f, sealedFake(f), testAuth); !errors.As(err, new(*RCError)) {
		t.Fatal(err)
	}
}

func TestRCError(t *testing.T) {
	for code, want := range map[uint32][2]bool{
		0x08E: {true, false}, 0x98E: {true, false}, 0x9A2: {true, false}, 0x921: {false, true},
		0x101: {false, false}, 0x1DF: {false, false},
	} {
		e := &RCError{Command: 0x15E, Code: code}
		if errors.Is(e, ErrAuthFail) != want[0] || errors.Is(e, ErrLockout) != want[1] || errors.Is(e, ErrMalformed) {
			t.Fatalf("0x%x", code)
		}
		if e.Error() == "" {
			t.Fatal("message")
		}
	}
	for err, want := range map[error]bool{
		nil: false, ErrMalformed: false, &RCError{Code: 0x101}: false, &RCError{Code: 0x18B}: false,
		&RCError{Code: 0x98E}: false, &RCError{Code: 0x1DF}: true,
	} {
		if parameterError(err) != want {
			t.Fatalf("%v", err)
		}
	}
}

// failing is a transport that fails.
type failing struct{ err error }

func (f failing) Send([]byte) ([]byte, error) { return nil, f.err }

// TestRetry: warnings that ask to send the command again, transport failures, responses that do not parse.
func TestRetry(t *testing.T) {
	f := newFakeTPM()
	f.answer = func(n int, _ gotpm.TPMCC, _ []byte) []byte {
		if n <= 3 {
			return errorResponse([]uint32{0x922, 0x908, 0x90A}[n-1])
		}
		return nil
	}
	if _, err := ReadProperties(f); err != nil {
		t.Fatal(err)
	}
	f = newFakeTPM()
	f.answer = on(gotpm.TPMCCGetCapability, errorResponse(0x922))
	var rc *RCError
	if _, err := ReadProperties(f); !errors.As(err, &rc) || rc.Code != 0x922 || len(f.sent) != maxTries {
		t.Fatalf("%v %v", err, f.sent)
	}
	boom := errors.New("boom")
	if _, err := ReadProperties(failing{boom}); err != boom {
		t.Fatal(err)
	}
	size := func(r []byte, n uint32) []byte {
		binary.BigEndian.PutUint32(r[2:6], n)
		return r
	}
	echo := append([]byte{}, response(0, nil, capability(1, 0), false)...)
	binary.BigEndian.PutUint32(echo[6:10], uint32(gotpm.TPMCCGetCapability))
	sessions := errorResponse(0x101)
	sessions[1] = 0x02
	for name, r := range map[string][]byte{
		"short":     {0x80, 0x01},
		"oversized": size(append(errorResponse(0), make([]byte, MaxResponse)...), MaxResponse+10),
		"size":      size(errorResponse(0x101), 11),
		"echo":      echo, // a response code with a body: what a FIFO in place of the TPM answers
		"sessions":  sessions,
		"parse":     response(0, nil, []byte{0}, false),
	} {
		f := newFakeTPM()
		f.answer = on(gotpm.TPMCCGetCapability, r)
		if _, err := ReadProperties(f); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestProperties: answers of GetCapability that ReadProperties refuses.
func TestProperties(t *testing.T) {
	f := newFakeTPM()
	f.perm = permOwnerAuthSet | permInLockout
	p, err := ReadProperties(f)
	if err != nil || *p != (Properties{Manufacturer: "IBM", OwnerAuthSet: true, InLockout: true, MaxAuthFail: 3,
		LockoutInterval: 1000, LockoutRecovery: 1000}) {
		t.Fatalf("%+v %v", p, err)
	}
	many := make([]uint32, 2*(maxProperties+1))
	for name, c := range map[string]struct {
		n      int
		params []byte
	}{
		"capability":   {1, capability(1, 0)},
		"count":        {1, capability(uint32(gotpm.TPMCapTPMProperties), maxProperties+1, many...)},
		"truncated":    {1, capability(uint32(gotpm.TPMCapTPMProperties), 1, ptManufacturer)},
		"manufacturer": {1, capability(uint32(gotpm.TPMCapTPMProperties), 1, ptPermanent, 0)},
		"variables":    {2, capability(uint32(gotpm.TPMCapTPMProperties), 1, ptPermanent, 0)},
	} {
		f := newFakeTPM()
		f.answer = func(n int, _ gotpm.TPMCC, _ []byte) []byte {
			if n == c.n {
				return response(0, nil, c.params, false)
			}
			return nil
		}
		if _, err := ReadProperties(f); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The second GetCapability fails.
	f = newFakeTPM()
	f.answer = func(n int, _ gotpm.TPMCC, _ []byte) []byte {
		if n == 2 {
			return errorResponse(0x101)
		}
		return nil
	}
	if _, err := ReadProperties(f); !errors.As(err, new(*RCError)) {
		t.Fatal(err)
	}
	for v, want := range map[uint32]string{0x49424d00: "IBM", 0x4946580a: "IFX", 0x41ff4d44: "A MD", 0x494e5443: "INTC"} {
		if got := vendor(v); got != want {
			t.Fatalf("vendor %x: %q", v, got)
		}
	}
}

func TestDevice(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenDevice(filepath.Join(dir, "missing")); err != ErrNoDevice {
		t.Fatal(err)
	}
	if _, err := OpenDevice(dir); err == nil || err == ErrNoDevice || err == ErrPermission {
		t.Fatalf("directory: %v", err)
	}
	locked := filepath.Join(dir, "locked")
	if err := os.WriteFile(locked, nil, 0); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if _, err := OpenDevice(locked); err != ErrPermission {
			t.Fatal(err)
		}
	}
	// A FIFO opened for reading and writing gives back what was written: the shape of the TPM's device node.
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDevice(fifo)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.Send([]byte("cmd")); err != nil || string(got) != "cmd" {
		t.Fatalf("%q %v", got, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Send([]byte("cmd")); err == nil {
		t.Fatal("send after close")
	}
	// Reading fails: the descriptor is the write end of a pipe.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	wd := &Device{f: w}
	if _, err := wd.Send([]byte("cmd")); err == nil {
		t.Fatal("read from a write end")
	}
	_ = wd.Close()
}
