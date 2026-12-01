//go:build linux && (amd64 || arm64)

package sandbox

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// runFilter interprets the instructions seccompFilter uses (load word, jeq, jge, ret) on a struct seccomp_data.
func runFilter(t *testing.T, p []unix.SockFilter, arch, nr uint32, arg0 uint64) uint32 {
	t.Helper()
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[offNr:], nr)
	binary.LittleEndian.PutUint32(data[offArch:], arch)
	binary.LittleEndian.PutUint64(data[offArg0Low:], arg0)
	var acc uint32
	for pc := 0; pc < len(p); pc++ {
		in := p[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = binary.LittleEndian.Uint32(data[in.K:])
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			taken := acc == in.K
			if in.Code&0xf0 == unix.BPF_JGE {
				taken = acc >= in.K
			}
			if taken {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %d: unknown code %#x", pc, in.Code)
		}
	}
	t.Fatal("the program ran past its end")
	return 0
}

// TestSeccompFilter: sockets, io_uring, ptrace, exec and signals to other processes are denied with EPERM; the
// own process may be signalled; every call of a foreign architecture (and the x32 ABI) is denied.
func TestSeccompFilter(t *testing.T) {
	const pid = 4242
	p := seccompFilter(pid)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	for _, nr := range deniedCalls {
		if got := runFilter(t, p, auditArch, nr, 0); got != deny {
			t.Errorf("call %d: %#x", nr, got)
		}
	}
	for _, nr := range []uint32{unix.SYS_SOCKET, unix.SYS_CONNECT, unix.SYS_PTRACE, unix.SYS_EXECVE, unix.SYS_IO_URING_SETUP} {
		if got := runFilter(t, p, auditArch, nr, unix.AF_UNIX); got != deny {
			t.Errorf("call %d not in the list", nr)
		}
	}
	for _, nr := range selfOnlyCalls {
		for arg, want := range map[uint64]uint32{pid: allow, 1<<32 | pid: allow, pid + 1: deny, 0: deny,
			0xffffffff: deny} {
			if got := runFilter(t, p, auditArch, nr, arg); got != want {
				t.Errorf("call %d, pid %#x: %#x, want %#x", nr, arg, got, want)
			}
		}
	}
	for _, nr := range []uint32{unix.SYS_READ, unix.SYS_WRITE, unix.SYS_MMAP, unix.SYS_FUTEX, unix.SYS_GETPID} {
		if got := runFilter(t, p, auditArch, nr, 0); got != allow {
			t.Errorf("call %d denied", nr)
		}
	}
	if got := runFilter(t, p, auditArch^1, unix.SYS_READ, 0); got != deny {
		t.Errorf("foreign architecture: %#x", got)
	}
	if foreignCalls != 0 {
		if got := runFilter(t, p, auditArch, foreignCalls|unix.SYS_READ, 0); got != deny {
			t.Errorf("x32 call: %#x", got)
		}
	}
	if len(p) > 255 {
		t.Errorf("%d instructions: jumps are 8 bits", len(p))
	}
}

// TestInstallSeccompResults: with thread synchronisation the filter covers every thread; where the kernel returns
// the ID of a thread it could not synchronise or refuses the flag, the filter goes on the calling thread only and
// the result says so; a refused fallback is an error. The real filter is installed by the worker probe
// (TestWorkerIsolation); here the system call is replaced, so that the test process stays unconfined.
func TestInstallSeccompResults(t *testing.T) {
	const pid = 4242
	want := seccompFilter(pid)
	type call struct {
		flags uintptr
		ok    bool // the program passed is the filter for pid
	}
	cases := []struct {
		name      string
		tsyncR    uintptr
		tsyncE    unix.Errno
		fallbackE unix.Errno
		all       bool
		err       error
		calls     int
	}{
		{"synchronised", 0, 0, 0, true, nil, 1},
		{"thread not synchronised", 7, 0, 0, false, nil, 2},
		{"flag refused", 0, unix.EINVAL, 0, false, nil, 2},
		{"fallback refused", 0, unix.EINVAL, unix.EPERM, false, unix.EPERM, 2},
	}
	old := seccompCall
	t.Cleanup(func() { seccompCall = old })
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls []call
			seccompCall = func(flags uintptr, prog *unix.SockFprog) (uintptr, unix.Errno) {
				got := unsafe.Slice(prog.Filter, prog.Len)
				calls = append(calls, call{flags, slices.Equal(got, want)})
				if len(calls) == 1 {
					return c.tsyncR, c.tsyncE
				}
				return 0, c.fallbackE
			}
			all, err := installSeccomp(pid)
			if all != c.all || !errors.Is(err, c.err) || (err == nil) != (c.err == nil) {
				t.Fatalf("installSeccomp: %v %v, want %v %v", all, err, c.all, c.err)
			}
			if len(calls) != c.calls {
				t.Fatalf("%d calls, want %d", len(calls), c.calls)
			}
			if calls[0] != (call{unix.SECCOMP_FILTER_FLAG_TSYNC, true}) {
				t.Fatalf("first call %+v", calls[0])
			}
			if c.calls == 2 && calls[1] != (call{0, true}) {
				t.Fatalf("fallback call %+v", calls[1])
			}
		})
	}
}
