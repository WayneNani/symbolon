//go:build cgo

package sandbox

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#include <sandbox.h>
#include <signal.h>

// confine leaves the worker the descriptors it already has, its memory and its own threads. The CPU limit ends it only
// through SIGXCPU, which the Go runtime ignores otherwise; macOS has no kill at the hard limit.
static int confine(char **err) {
	signal(SIGXCPU, SIG_DFL);
	// The default leaves the arguments and variables of other processes readable.
	return sandbox_init("(version 1)(deny default)(deny process-info*)(allow signal (target self))", 0, err);
}
*/
import "C"

import (
	"errors"
	"os"
	"os/exec"
	"runtime/metrics"
	"time"
)

// Start starts the worker; it confines itself in Apply.
func Start(newCmd NewCmd) (*exec.Cmd, bool, error) {
	cmd := newCmd(false)
	if err := cmd.Start(); err != nil {
		return nil, false, err
	}
	return cmd, false, nil
}

// Apply confines the whole process with the sandbox of macOS: no files, no network, no local or Mach services, no other
// processes, no new programs. sandbox_init is deprecated without a replacement for a program that confines itself. Unlike
// on Linux an error is final: there is no second barrier.
func Apply(l Limits, _ bool) (Level, error) {
	go watch(l.Memory)
	l.Memory = 0 // macOS refuses RLIMIT_DATA
	if err := setLimits(l); err != nil {
		return Level{}, err
	}
	var msg *C.char
	if C.confine(&msg) != 0 { //nolint:gocritic // dupSubExpr sees the code cgo generates
		defer C.sandbox_free_error(msg)
		return Level{}, errors.New("sandbox: " + C.GoString(msg))
	}
	return Level{Seatbelt: true, Limits: true, AllThreads: true}, nil
}

// watch ends the process when its parent is gone (macOS has no PR_SET_PDEATHSIG) or the Go runtime holds more than limit
// bytes (0: no limit; none under the race detector either).
// ponytail: checked every 10 ms, so a fast allocation overshoots; the parsers' own limits (IE-6) bound single ones.
func watch(limit uint64) {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	for {
		metrics.Read(s)
		if os.Getppid() == 1 || limit > 0 && !raceEnabled && s[0].Value.Uint64()-s[1].Value.Uint64() > limit {
			os.Exit(1)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
