//go:build linux && (amd64 || arm64)

package sandbox

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The seccomp filter of the worker (spec/11 IE-2). It is a deny list, not an allow list: the Go runtime needs a
// broad and version-dependent set of system calls, but none of the calls below, which are what a compromised parser
// would use to leave the sandbox where namespaces and Landlock do not cover everything (Landlock before UDP and
// pathname Unix sockets were added, a kernel without unprivileged user namespaces):
//
//   - sockets of every family (TCP, UDP, Unix with and without a path, netlink, …) and io_uring, which can open and
//     connect sockets without these calls;
//   - signals to other processes (kill and tgkill only to the worker's own process ID, which the runtime uses for
//     preemption and crashes; no tkill, no queued signals, no pidfds) and ptrace or process_vm_readv/writev;
//   - execve, so that no other program runs under the filter's protection gaps.
//
// Every denied call fails with EPERM. Calls of another architecture (x86 32-bit, and x32 on amd64) are denied as a
// whole, so that their different numbering cannot bypass the list.

// deniedCalls fail with EPERM.
var deniedCalls = []uint32{
	unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN, unix.SYS_ACCEPT4,
	unix.SYS_SENDTO, unix.SYS_SENDMSG, unix.SYS_SENDMMSG,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
	unix.SYS_TKILL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
	unix.SYS_PIDFD_OPEN, unix.SYS_PIDFD_SEND_SIGNAL, unix.SYS_PIDFD_GETFD,
	unix.SYS_EXECVE, unix.SYS_EXECVEAT,
}

// selfOnlyCalls are allowed only with the worker's own process ID as the first argument.
var selfOnlyCalls = []uint32{unix.SYS_KILL, unix.SYS_TGKILL}

// Offsets in struct seccomp_data: nr (int), arch (u32), instruction_pointer (u64), args[6] (u64). The low word of
// args[0] is at offset 16 on the little-endian architectures this file is built for; the kernel reads a pid_t
// argument from the low 32 bits only.
const (
	offNr      = 0
	offArch    = 4
	offArg0Low = 16
)

// useSeccomp is false in tests that stand for a kernel without seccomp.
var useSeccomp = true

// seccompFilter builds the BPF program for the process ID pid.
func seccompFilter(pid uint32) []unix.SockFilter {
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jump := func(op uint16, k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | op | unix.BPF_K, Jt: jt, Jf: jf, K: k}
	}
	load := func(off uint32) unix.SockFilter { return stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, off) }
	allow := stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW)
	deny := stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))

	p := []unix.SockFilter{load(offArch), jump(unix.BPF_JEQ, auditArch, 1, 0), deny, load(offNr)}
	if foreignCalls != 0 {
		p = append(p, jump(unix.BPF_JGE, foreignCalls, 0, 1), deny)
	}
	for _, nr := range deniedCalls {
		p = append(p, jump(unix.BPF_JEQ, nr, 0, 1), deny)
	}
	for _, nr := range selfOnlyCalls {
		// not this call: skip the four instructions (the accumulator still holds the number); else allow it for the
		// own process ID only
		p = append(p, jump(unix.BPF_JEQ, nr, 0, 4), load(offArg0Low), jump(unix.BPF_JEQ, pid, 0, 1), allow, deny)
	}
	return append(p, allow)
}

// installSeccomp installs the filter on every thread (SECCOMP_FILTER_FLAG_TSYNC; without it, where the kernel
// refuses the synchronisation, on the calling thread, which the parsing goroutine is locked to). It needs
// no-new-privs and reports whether every thread is covered. A failed synchronisation returns the ID of the thread
// that could not be synchronised instead of an error, so only a zero result counts.
func installSeccomp(pid uint32) (bool, error) {
	filter := seccompFilter(pid)
	defer runtime.KeepAlive(filter)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} //nolint:gosec // G115: a few dozen instructions
	r, e := seccompCall(unix.SECCOMP_FILTER_FLAG_TSYNC, &prog)
	if e == 0 && r == 0 {
		return true, nil
	}
	if _, e := seccompCall(0, &prog); e != 0 {
		return false, e
	}
	return false, nil
}

// seccompCall runs seccomp(SECCOMP_SET_MODE_FILTER, flags, prog). A package variable, so that the tests can check
// installSeccomp's handling of the results (a failed synchronisation, a refused call) without confining their own
// process; the worker probe of sandbox_test.go installs the real filter.
var seccompCall = func(flags uintptr, prog *unix.SockFprog) (uintptr, syscall.Errno) {
	r, _, e := syscall.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags,
		uintptr(unsafe.Pointer(prog))) //nolint:gosec // G103: seccomp takes a pointer
	return r, e
}
