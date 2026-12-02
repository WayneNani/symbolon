//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// ioctl runs an ioctl with a pointer argument (the package syscall, as golang.org/x/sys/unix is reserved for the
// system-call packages, .golangci.yml).
func ioctl(fd, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// openPTY opens a pseudo terminal pair; the test is skipped where the system has none.
func openPTY(t *testing.T) (master, tty *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo terminal: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	var unlock, n int32
	ctl := func(fd uintptr) {
		if err = ioctl(fd, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err == nil {
			err = ioctl(fd, syscall.TIOCGPTN, unsafe.Pointer(&n))
		}
	}
	rc, cerr := m.SyscallConn()
	noErr(t, cerr)
	noErr(t, rc.Control(ctl))
	noErr(t, err)
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	noErr(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return m, s
}

// echoOn reports whether the terminal echoes input.
func echoOn(t *testing.T, tty *os.File) bool {
	t.Helper()
	var tio syscall.Termios
	var err error
	rc, cerr := tty.SyscallConn()
	noErr(t, cerr)
	noErr(t, rc.Control(func(fd uintptr) { err = ioctl(fd, syscall.TCGETS, unsafe.Pointer(&tio)) }))
	noErr(t, err)
	return tio.Lflag&syscall.ECHO != 0
}

// TestHiddenTerminal: on a terminal the hidden prompt switches echo off while it reads (the typed secret never
// appears on the terminal), ends the prompt line itself and restores echo afterwards.
func TestHiddenTerminal(t *testing.T) {
	t.Parallel()
	master, tty := openPTY(t)
	if !echoOn(t, tty) {
		t.Fatal("a new terminal does not echo")
	}
	var stderr bytes.Buffer
	e := &env{stdin: tty, stderr: &stderr}
	type result struct {
		s   string
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := hiddenTerminal(e, "Password: ")
		done <- result{s, err}
	}()
	// Type only once echo is off, as a user would after the prompt.
	for deadline := time.Now().Add(10 * time.Second); echoOn(t, tty); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("echo stays on while the hidden prompt reads")
		}
	}
	_, err := master.WriteString("s3cret\n")
	noErr(t, err)
	r := <-done
	if r.err != nil || r.s != "s3cret" {
		t.Fatalf("hidden read from a terminal: %q %v", r.s, r.err)
	}
	if stderr.String() != "Password: \n" {
		t.Fatalf("prompt %q", stderr.String())
	}
	if !echoOn(t, tty) {
		t.Fatal("echo not restored")
	}
	// Whatever the terminal wrote back: an echo of the line feed at most, never the secret.
	noErr(t, master.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	buf := make([]byte, 256)
	k, _ := master.Read(buf)
	if strings.Contains(string(buf[:k]), "s3cret") {
		t.Fatalf("the terminal echoed the secret: %q", buf[:k])
	}
}
