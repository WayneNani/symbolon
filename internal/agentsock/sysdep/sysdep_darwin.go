//go:build darwin

// Package sysdep holds the system calls of the SSH agent transport (spec/09 SA-10, SA-21), one file per platform.
package sysdep

import (
	"bytes"
	"io/fs"
	"syscall"

	"golang.org/x/sys/unix"
)

// PeerCred reads LOCAL_PEERCRED (getpeereid) and LOCAL_PEERPID of a connected Unix socket and, best effort, the
// executable of the peer (display only).
func PeerCred(fd int) (uid, pid int, program string, err error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, "", err
	}
	pid, _ = unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	return int(x.Uid), pid, Executable(pid), nil
}

// Executable returns the path with which pid was started, "" if unknown (display only). kern.procargs2 starts with the number of
// arguments (4 bytes) and this path.
func Executable(pid int) string {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 4 {
		return ""
	}
	path, _, _ := bytes.Cut(b[4:], []byte{0})
	return string(path)
}

// Harden sets RLIMIT_CORE to 0. macOS has no PR_SET_DUMPABLE; the hardened runtime of the app (2.12) denies
// debugger attachment.
func Harden() error { return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}) }

// Hardened reports whether RLIMIT_CORE is 0.
func Hardened() (bool, error) {
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &r); err != nil {
		return false, err
	}
	return r.Cur == 0 && r.Max == 0, nil
}

// Owner returns the owner UID of a file (-1 if unknown).
func Owner(fi fs.FileInfo) int {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(st.Uid)
}
