// Package sandbox confines the import worker (spec/11 IE-1…IE-3): the parent starts it in new user, PID, network,
// mount and IPC namespaces where the kernel allows that (Start), and the worker confines itself before it reads the
// first byte of the file (Apply): an empty read-only root, no capabilities, no-new-privs, Landlock without any
// allowed path or port, a seccomp filter without sockets and without access to other processes, not dumpable, and
// resource limits. The system calls are in sandbox_linux.go; macOS uses its own sandbox (sandbox_darwin.go, needs cgo).
// Other platforms confine nothing and report "reduced" isolation (OI-104).
package sandbox

import (
	"os/exec"
	"strconv"
	"strings"
)

// EnvNamespaces tells the worker whether the parent started it in new namespaces ("1") or not ("0").
const EnvNamespaces = "SYMBOLON_IMPORT_NS"

// Limits are the resource limits of the worker (IE-6).
type Limits struct {
	// CPUSeconds is the CPU time (RLIMIT_CPU); the hard limit is one second more.
	CPUSeconds uint64
	// Memory bounds the private writable memory in bytes (RLIMIT_DATA: heap, anonymous mappings, thread stacks; not
	// the address space the Go runtime reserves without using it); 0 leaves it unlimited.
	Memory uint64
	// Files is the number of open descriptors (RLIMIT_NOFILE).
	Files uint64
}

// Level is what Apply achieved.
type Level struct {
	Namespaces bool // new user, PID, network, mount and IPC namespaces
	EmptyRoot  bool // chroot into an empty, read-only tmpfs
	NoCaps     bool // no capabilities left in the user namespace
	Landlock   int  // Landlock ABI version in force (0: none)
	// LandlockSockets: the ruleset also denies UDP and connecting to pathname Unix sockets (kernels newer than ABI 6).
	LandlockSockets bool
	Seccomp         bool // the seccomp filter of seccomp_linux.go: no sockets, no signals or ptrace to other processes
	Seatbelt        bool // the sandbox of macOS with a profile that denies everything
	AllThreads      bool // no-new-privs, capabilities and Landlock apply to every thread (else to the parsing thread)
	NoNewPrivs      bool
	Limits          bool // resource limits set, process not dumpable
}

// Full reports whether the worker is cut off from the three things a compromised parser could use (spec/11 IE-3):
// the filesystem, every socket (TCP, UDP, pathname and abstract Unix sockets, netlink) and the other processes of
// the user (signals, ptrace).
func (l Level) Full() bool {
	return len(l.open()) == 0
}

// open lists what the worker can still reach.
func (l Level) open() []string {
	if l.Seatbelt {
		return nil
	}
	var open []string
	// An empty root hides every path; Landlock (any ABI) refuses to open one.
	if !l.isolatedRoot() && l.Landlock == 0 {
		open = append(open, "files")
	}
	// The network namespace leaves no interface and no abstract socket of the host, the empty root no socket path;
	// otherwise only the seccomp filter or a Landlock ruleset with UDP and pathname Unix sockets close every socket.
	if !l.isolatedRoot() && !l.Seccomp && !l.LandlockSockets {
		open = append(open, "network and local sockets")
	}
	// The PID namespace hides every other process; else the seccomp filter refuses signals to and ptrace of them, or
	// Landlock 6 scopes signals (Landlock restricts ptrace from ABI 1 on).
	if !l.Namespaces && !l.Seccomp && l.Landlock < 6 {
		open = append(open, "other processes")
	}
	return open
}

// isolatedRoot reports namespaces with an empty root.
func (l Level) isolatedRoot() bool {
	return l.Namespaces && l.EmptyRoot
}

// String describes the level for the user, for example "namespaces, empty root, landlock v6, seccomp,
// no-new-privs, limits" or "reduced (no-new-privs, limits; not isolated: files, network and local sockets, other
// processes)".
func (l Level) String() string {
	var parts []string
	add := func(on bool, s string) {
		if on {
			parts = append(parts, s)
		}
	}
	add(l.Namespaces, "namespaces")
	add(l.EmptyRoot, "empty root")
	add(l.NoCaps, "no capabilities")
	add(l.Landlock > 0, "landlock v"+strconv.Itoa(l.Landlock))
	add(l.LandlockSockets, "landlock sockets")
	add(l.Seccomp, "seccomp")
	add(l.Seatbelt, "seatbelt")
	add(l.NoNewPrivs, "no-new-privs")
	add(l.Limits, "limits")
	if !l.AllThreads {
		parts = append(parts, "parsing thread only")
	}
	s := strings.Join(parts, ", ")
	if open := l.open(); len(open) > 0 {
		return "reduced (" + s + "; not isolated: " + strings.Join(open, ", ") + ")"
	}
	return s
}

// NewCmd builds the worker command; ns says whether it will run in new namespaces. Start may call it twice.
type NewCmd func(ns bool) *exec.Cmd

// RaceEnabled reports a race-detector build, in which no memory limit is set (tests that expect one skip it).
const RaceEnabled = raceEnabled
