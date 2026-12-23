// Package swtpm runs a software TPM (swtpm, libtpms) for the tests of internal/tpm2 and the TPM2 key store. It is
// for tests only (depguard). The tests run only when SYMBOLON_TEST_SWTPM is set ("1": the swtpm in PATH, else the
// path of the binary); without it they are skipped, so that a machine without swtpm still runs the other tests. The
// coverage gates set it (Makefile, CI job gates).
package swtpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// Env enables the tests against swtpm.
const Env = "SYMBOLON_TEST_SWTPM"

// ErrFault is the error of an injected transport failure.
var ErrFault = errors.New("swtpm: injected transport failure")

// TPM is a running swtpm with a fresh state. It implements tpm2.Transport.
type TPM struct {
	conn *os.File
	cmd  *exec.Cmd
	// FailAt makes the Send with this number (counted from 1, see Sent) return ErrFault instead of talking to the
	// TPM (fault injection).
	FailAt int
	// Tamper, if set, may change every response before Send returns it.
	Tamper func(cmd, resp []byte) []byte
	// Sent counts the commands sent.
	Sent int
}

// Binary returns the swtpm binary the environment names, or "" when the tests are not enabled.
func Binary() string {
	v := os.Getenv(Env)
	if v == "" {
		return ""
	}
	if v == "1" {
		return "swtpm"
	}
	return v
}

// DirEnv names the directory below which swtpm keeps its state (default: the test's temporary directory). Ubuntu
// confines swtpm with an AppArmor profile that may not allow every temporary directory (for example /dev/shm).
const DirEnv = "SYMBOLON_SWTPM_DIR"

// stateDir returns a fresh state directory that is removed when the test ends.
func stateDir(t testing.TB) string {
	base := os.Getenv(DirEnv)
	if base == "" {
		return t.TempDir()
	}
	d, err := os.MkdirTemp(base, "swtpm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) }) //nolint:gosec // G703: a directory this function created
	return d
}

// Start starts swtpm in a temporary state directory and stops it when the test ends. It skips the test when Env is
// not set and fails it when swtpm does not start.
func Start(t testing.TB) *TPM {
	t.Helper()
	return StartFrom(t, nil)
}

// StateFile is the file in the state directory that holds the permanent state of a TPM.
const StateFile = "tpm2-00.permall"

// StartFrom is Start with the permanent state of an earlier TPM (the content of its StateFile); nil: a new TPM.
func StartFrom(t testing.TB, state []byte) *TPM {
	t.Helper()
	bin := Binary()
	if bin == "" {
		t.Skipf("set %s=1 to run the tests against swtpm", Env)
	}
	dir := stateDir(t)
	if state != nil {
		if err := os.WriteFile(filepath.Join(dir, StateFile), state, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours := os.NewFile(uintptr(fds[0]), "swtpm-client")
	theirs := os.NewFile(uintptr(fds[1]), "swtpm-server")
	args := []string{"chardev", "--tpm2", "--fd", "3", "--tpmstate", "dir=" + dir,
		"--flags", "not-need-init,startup-clear", "--log", "file=/dev/null"}
	cmd := exec.Command(bin, args...) //nolint:gosec // G204: the swtpm binary the test environment names
	cmd.ExtraFiles = []*os.File{theirs}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("swtpm: %v", err)
	}
	_ = theirs.Close()
	s := &TPM{conn: ours, cmd: cmd}
	t.Cleanup(func() {
		_ = ours.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return s
}

// Send sends one command and reads its response.
func (s *TPM) Send(cmd []byte) ([]byte, error) {
	s.Sent++
	if s.Sent == s.FailAt {
		return nil, ErrFault
	}
	if _, err := s.conn.Write(cmd); err != nil {
		return nil, err
	}
	hdr := make([]byte, 10)
	if _, err := io.ReadFull(s.conn, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[2:6])
	if n < 10 || n > 4096 {
		return nil, fmt.Errorf("swtpm: response size %d", n)
	}
	resp := make([]byte, n)
	copy(resp, hdr)
	if _, err := io.ReadFull(s.conn, resp[10:]); err != nil {
		return nil, err
	}
	if s.Tamper != nil {
		resp = s.Tamper(cmd, resp)
	}
	return resp, nil
}

// Administrative commands of the tests, authorized with the empty password of the lockout or owner hierarchy.
const (
	ccClear                  = 0x126
	ccHierarchyChangeAuth    = 0x129
	ccDictionaryAttackReset  = 0x139
	ccDictionaryAttackParams = 0x13A
	rhOwner                  = 0x40000001
	rhLockout                = 0x4000000A
)

// pwCommand builds a command with one handle authorized by the empty password.
func pwCommand(code, handle uint32, params []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, 0x8002)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, code)
	b = binary.BigEndian.AppendUint32(b, handle)
	b = binary.BigEndian.AppendUint32(b, 9)                    // authorization size
	b = append(b, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0, 0, 0) // TPM_RS_PW, empty nonce, attrs 0, empty password
	b = append(b, params...)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b))) //nolint:gosec // G115: a few dozen bytes
	return b
}

// admin sends an administrative command and fails the test unless the TPM answers success.
func (s *TPM) admin(t testing.TB, code, handle uint32, params []byte) {
	t.Helper()
	resp, err := s.Send(pwCommand(code, handle, params))
	if err != nil {
		t.Fatal(err)
	}
	if rc := binary.BigEndian.Uint32(resp[6:10]); rc != 0 {
		t.Fatalf("swtpm: command 0x%x: response code 0x%x", code, rc)
	}
}

// Clear runs TPM2_Clear: the owner seed changes, so every object sealed before is lost.
func (s *TPM) Clear(t testing.TB) {
	s.admin(t, ccClear, rhLockout, nil)
}

// SetDA sets the dictionary-attack parameters: maxTries failures lock the TPM, one failure is forgotten after
// recovery seconds (0: no DA protection).
func (s *TPM) SetDA(t testing.TB, maxTries, recovery uint32) {
	p := binary.BigEndian.AppendUint32(nil, maxTries)
	p = binary.BigEndian.AppendUint32(p, recovery)
	p = binary.BigEndian.AppendUint32(p, 1) // lockoutRecovery
	s.admin(t, ccDictionaryAttackParams, rhLockout, p)
}

// ResetDA runs TPM2_DictionaryAttackLockReset.
func (s *TPM) ResetDA(t testing.TB) {
	s.admin(t, ccDictionaryAttackReset, rhLockout, nil)
}

// SetOwnerAuth gives the owner hierarchy a password.
func (s *TPM) SetOwnerAuth(t testing.TB, auth []byte) {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(auth))) //nolint:gosec // G115: test values
	s.admin(t, ccHierarchyChangeAuth, rhOwner, append(p, auth...))
}

// SetLockoutAuth gives the lockout hierarchy a password; the other administrative commands of the tests, which send the
// empty one, fail afterwards.
func (s *TPM) SetLockoutAuth(t testing.TB, auth []byte) {
	p := binary.BigEndian.AppendUint16(nil, uint16(len(auth))) //nolint:gosec // G115: test values
	s.admin(t, ccHierarchyChangeAuth, rhLockout, append(p, auth...))
}
