//go:build linux || (darwin && cgo)

package sandbox

import "golang.org/x/sys/unix"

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
