// Package sandbox confines the import worker (spec/11 IE-1…IE-3): the parent starts it in new user, network, mount
// and IPC namespaces where the kernel allows that (Start), and the worker confines itself before it reads the
// first byte of the file (Apply): an empty read-only root, no capabilities, no-new-privs, Landlock without any
// allowed path or port, not dumpable, and resource limits. The system calls are in sandbox_linux.go; other
// platforms get the resource limits only and report "reduced" isolation (OI-104).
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
	Namespaces bool // new user, network, mount and IPC namespaces
	EmptyRoot  bool // chroot into an empty, read-only tmpfs
	NoCaps     bool // no capabilities left in the user namespace
	Landlock   int  // Landlock ABI version in force (0: none)
	AllThreads bool // no-new-privs, capabilities and Landlock apply to every thread (else to the parsing thread)
	NoNewPrivs bool
	Limits     bool // resource limits set, process not dumpable
}

// Full reports whether the worker has no network and no view of the filesystem: namespaces with an empty root,
// or Landlock (which also covers TCP from ABI 4 on).
func (l Level) Full() bool {
	if l.EmptyRoot {
		return l.Namespaces
	}
	return l.Landlock >= 4
}

// String describes the level for the user, for example "namespaces, empty root, landlock v6, no-new-privs,
// limits" or "reduced (limits only)".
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
	add(l.NoNewPrivs, "no-new-privs")
	add(l.Limits, "limits")
	if !l.AllThreads {
		parts = append(parts, "parsing thread only")
	}
	s := strings.Join(parts, ", ")
	if !l.Full() {
		return "reduced (" + s + ")"
	}
	return s
}

// NewCmd builds the worker command; ns says whether it will run in new namespaces. Start may call it twice.
type NewCmd func(ns bool) *exec.Cmd

// RaceEnabled reports a race-detector build, in which no memory limit is set (tests that expect one skip it).
const RaceEnabled = raceEnabled
