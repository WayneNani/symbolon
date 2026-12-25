//go:build linux

// Package sysdep holds the system calls of the SSH agent transport (spec/09 SA-10, SA-21), one file per platform.
// It is kept apart from internal/agentsock so that the logic there is the same on every platform and measurable
// with gobco (which does not apply build constraints).
package sysdep

import (
	"io/fs"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// PeerCred reads SO_PEERCRED of a connected Unix socket and, best effort, the executable of the peer (display only).
func PeerCred(fd int) (uid, pid int, program string, err error) {
	u, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, 0, "", err
	}
	return int(u.Uid), int(u.Pid), Executable(int(u.Pid)), nil
}

// Executable returns the program of pid, "" if unknown (display only).
func Executable(pid int) string {
	exe, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	return exe
}

// Harden makes the process non-dumpable (no ptrace by the same user, no core dump) and sets RLIMIT_CORE to 0.
func Harden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}

// Hardened reports whether the process is non-dumpable and has RLIMIT_CORE 0.
func Hardened() (bool, error) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return false, err
	}
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &r); err != nil {
		return false, err
	}
	return v == 0 && r.Cur == 0 && r.Max == 0, nil
}

// Owner returns the owner UID of a file (-1 if unknown).
func Owner(fi fs.FileInfo) int {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(st.Uid)
}
