//go:build linux

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Start starts the worker in new user, PID, network, mount and IPC namespaces (its own uid and gid mapped to 0
// inside, so that it may mount and chroot there before it drops every capability; it is process 1 of its PID
// namespace and cannot name any other process). If the kernel refuses unprivileged
// namespaces, it starts the worker without them. It reports whether the namespaces were used.
func Start(newCmd NewCmd) (*exec.Cmd, bool, error) {
	cmd := newCmd(true)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS |
			syscall.CLONE_NEWIPC,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
	err := startDumpable(cmd)
	if err == nil {
		return cmd, true, nil
	}
	if !namespaceRefused(err) {
		return nil, false, err
	}
	cmd = newCmd(false)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return nil, false, err
	}
	return cmd, false, nil
}

// startDumpable starts a worker in a new user namespace from a process that may be non-dumpable (spec/09 SA-21:
// the CLI and the desktop app harden themselves at start). The forked child inherits the flag, which makes its
// /proc files root's; the parent could then not write the child's uid_map, gid_map and setgroups, and the start
// would fail with EACCES, silently falling back to a worker without namespaces. So the parent is dumpable for the
// start only: the child execs at once and gets a flag of its own, core dumps stay off (RLIMIT_CORE 0), and the
// parent can be traced in that short window only where Yama allows ptrace among processes of the user
// (ptrace_scope 0).
func startDumpable(cmd *exec.Cmd) error {
	defer dumpableFor()()
	return cmd.Start()
}

// dumpableFor makes a non-dumpable process dumpable and returns the function that makes it non-dumpable again; for
// a dumpable process (or when the flag cannot be read) it changes nothing.
func dumpableFor() (restore func()) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return func() {} // PR_GET_DUMPABLE does not fail; a failure leaves the flag alone
	}
	if v != 0 {
		return func() {}
	}
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0)
	return func() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
}

// namespaceRefused reports the errors of a kernel without unprivileged user namespaces (sysctls, seccomp policies
// of containers, exhausted namespace counts).
func namespaceRefused(err error) bool {
	for _, e := range []error{syscall.EPERM, syscall.EINVAL, syscall.ENOSPC, syscall.EACCES, syscall.ENOSYS} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Apply confines the calling process. It must run before the worker reads its input. The steps the worker can
// always perform (no-new-privs, not dumpable, resource limits) are mandatory; the others are best effort and
// reported in the level. The calling goroutine stays locked to its thread, so that per-thread restrictions cover the
// parsing when they cannot be applied to every thread (a binary built with cgo).
func Apply(l Limits, namespaces bool) (Level, error) {
	runtime.LockOSThread()
	lv := Level{Namespaces: namespaces}
	if namespaces {
		lv.EmptyRoot = emptyRoot() == nil
		lv.NoCaps = dropCapabilities() == nil
	}
	all, err := everyThread(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
	if err != nil {
		return lv, err
	}
	lv.NoNewPrivs, lv.AllThreads = true, all
	lv.Landlock, lv.LandlockSockets, lv.AllThreads = landlock(all)
	if useSeccomp {
		all, err := installSeccomp(uint32(unix.Getpid())) //nolint:gosec // G115: a process ID
		lv.Seccomp, lv.AllThreads = seccompLevel(lv.AllThreads, all, err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return lv, err
	}
	if err := setLimits(l); err != nil {
		return lv, err
	}
	lv.Limits = true
	return lv, nil
}

// seccompLevel folds the result of installSeccomp into the level: the filter is in force without an error, and the
// earlier steps' coverage of every thread survives unless the filter is in force on the calling thread only (a
// missing filter is reported as such, not as a gap in the thread coverage). Kept apart from Apply, which runs only in
// the worker process, so that the tests can check it in their own process.
func seccompLevel(allThreads, all bool, err error) (seccomp, stillAll bool) {
	return err == nil, allThreads && (all || err != nil)
}

// everyThread runs a system call on every thread of the process; with cgo, where that is not possible, only on the
// calling (locked) thread. It reports whether every thread was covered.
func everyThread(trap, a1, a2, a3 uintptr) (bool, error) {
	_, _, e := syscall.AllThreadsSyscall(trap, a1, a2, a3)
	if e == 0 {
		return true, nil
	}
	if e != syscall.ENOTSUP {
		return false, e
	}
	_, _, e = syscall.RawSyscall(trap, a1, a2, a3)
	if e != 0 {
		return false, e
	}
	return false, nil
}

// emptyRoot replaces the root of the worker's mount namespace by an empty, read-only tmpfs mounted over /tmp (or /
// itself where /tmp does not exist), so that no file of the host can be named.
func emptyRoot() error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	dir := "/tmp"
	if _, err := os.Stat(dir); err != nil {
		dir = "/"
	}
	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_RDONLY)
	if err := unix.Mount("tmpfs", dir, "tmpfs", flags, "size=4k,nr_inodes=2,mode=0555"); err != nil {
		return err
	}
	if err := unix.Chdir(dir); err != nil {
		return err
	}
	if err := unix.Chroot("."); err != nil {
		return err
	}
	return unix.Chdir("/")
}

// dropCapabilities empties the bounding set and the effective, permitted and inheritable sets (of every thread
// where possible) and locks root's special treatment off, so that no capability of the user namespace remains.
func dropCapabilities() error {
	for c := uintptr(0); c <= 63; c++ {
		_ = unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0) // capabilities above the kernel's last one fail: ignored
	}
	// SECBIT_NOROOT, _LOCKED, SECBIT_NO_SETUID_FIXUP, _LOCKED, SECBIT_KEEP_CAPS_LOCKED (linux/securebits.h)
	bits := uintptr(1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<5)
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, bits, 0, 0, 0); err != nil {
		return err
	}
	capHeader.Version = unix.LINUX_CAPABILITY_VERSION_3
	hdr := uintptr(unsafe.Pointer(&capHeader))   //nolint:gosec // G103: capset takes pointers (package variables never move)
	data := uintptr(unsafe.Pointer(&capData[0])) //nolint:gosec // G103: as above
	_, err := everyThread(unix.SYS_CAPSET, hdr, data, 0)
	return err
}

// capHeader and capData are the arguments of capset: package variables, so that the addresses passed as integers
// stay valid while every thread runs the call.
var (
	capHeader unix.CapUserHeader
	capData   [2]unix.CapUserData
)

// Landlock rights (include/uapi/linux/landlock.h) by ABI version.
const (
	llFSv1    = 0x1fff // execute … make_sym
	llRefer   = unix.LANDLOCK_ACCESS_FS_REFER
	llTrunc   = unix.LANDLOCK_ACCESS_FS_TRUNCATE
	llIoctl   = unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	llUnix    = unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX
	llTCP     = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	llUDP     = unix.LANDLOCK_ACCESS_NET_BIND_UDP | unix.LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP
	llScope   = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	llVersion = unix.LANDLOCK_CREATE_RULESET_VERSION
	llTSync   = unix.LANDLOCK_RESTRICT_SELF_TSYNC
)

// rulesetAttr is struct landlock_ruleset_attr up to ABI 6 (the kernel takes its size as the version).
type rulesetAttr struct {
	fs, net, scoped uint64
}

// landlockAttr returns the ruleset attribute for an ABI version (every right the version knows, nothing allowed)
// and its size; extra adds the rights of newer kernels (pathname Unix sockets, UDP), which older ones refuse.
func landlockAttr(abi int, extra bool) (rulesetAttr, uintptr) {
	attr := rulesetAttr{fs: llFSv1}
	size := unsafe.Sizeof(attr.fs)
	if abi >= 2 {
		attr.fs |= llRefer
	}
	if abi >= 3 {
		attr.fs |= llTrunc
	}
	if abi >= 4 {
		attr.net = llTCP
		size = unsafe.Sizeof(attr.fs) + unsafe.Sizeof(attr.net)
	}
	if abi >= 5 {
		attr.fs |= llIoctl
	}
	if abi >= 6 {
		attr.scoped = llScope
		size = unsafe.Sizeof(attr)
	}
	if extra {
		attr.fs |= llUnix
		attr.net |= llUDP
	}
	return attr, size
}

// landlock restricts the process (or the calling thread) with a ruleset that allows nothing. It returns the ABI
// version in force (0 if Landlock is unavailable), whether the ruleset includes UDP and pathname Unix sockets, and
// whether every thread is covered.
func landlock(all bool) (int, bool, bool) {
	v, _, e := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, llVersion)
	if e != 0 {
		return 0, false, all
	}
	abi := min(int(v), maxLandlockABI)
	fd, extra, ok := landlockRuleset(abi)
	if !ok {
		return 0, false, all
	}
	defer func() { _ = unix.Close(fd) }()
	if _, _, e := syscall.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd), llTSync, 0); e == 0 {
		return abi, extra, true // every thread, with the kernel's thread synchronisation
	}
	covered, err := everyThread(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd), 0, 0)
	if err != nil {
		return 0, false, all
	}
	return abi, extra, covered
}

// maxLandlockABI caps the ABI version used; tests lower it to stand for an older kernel.
var maxLandlockABI = 1 << 16

// landlockRuleset creates the ruleset, first with the rights of newer kernels (reported as true), then without them.
// The newer rights are used only above ABI 6, so that abstract Unix sockets are scoped as well.
func landlockRuleset(abi int) (int, bool, bool) {
	for _, extra := range []bool{abi > 6, false} {
		attr, size := landlockAttr(abi, extra)
		fd, _, e := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0) //nolint:gosec // G103: the ruleset attribute
		if e == 0 {
			return int(fd), extra, true
		}
	}
	return -1, false, false
}

// setLimits sets the resource limits (IE-6): CPU time, private writable memory (RLIMIT_DATA, not under the race
// detector, whose shadow memory is large), no files written, no core dumps, few descriptors. RLIMIT_AS is not used:
// the Go runtime reserves address space it never uses, and how much depends on the number of threads.
func setLimits(l Limits) error {
	set := []struct {
		res       int
		cur, hard uint64
		on        bool
	}{
		{unix.RLIMIT_CPU, l.CPUSeconds, l.CPUSeconds + 1, true},
		{unix.RLIMIT_DATA, l.Memory, l.Memory, l.Memory > 0 && !raceEnabled},
		{unix.RLIMIT_FSIZE, 0, 0, true},
		{unix.RLIMIT_CORE, 0, 0, true},
		{unix.RLIMIT_NOFILE, l.Files, l.Files, true},
	}
	for _, s := range set {
		if !s.on {
			continue
		}
		// A lower hard limit set by whoever started the worker (systemd, a container, a test runner) stays: the
		// worker cannot raise it and would otherwise fail where it is confined more tightly than it asks.
		var was unix.Rlimit
		if err := unix.Getrlimit(s.res, &was); err != nil {
			return err
		}
		lim := unix.Rlimit{Cur: min(s.cur, was.Max), Max: min(s.hard, was.Max)}
		if err := unix.Setrlimit(s.res, &lim); err != nil {
			return err
		}
	}
	return nil
}
