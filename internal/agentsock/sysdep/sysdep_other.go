//go:build !linux && !darwin

// Package sysdep holds the system calls of the SSH agent transport (spec/09 SA-10, SA-21), one file per platform.
// On other platforms (Windows: named pipe in 2.12) the agent socket is refused.
package sysdep

import (
	"errors"
	"io/fs"
)

var errUnsupported = errors.New("sysdep: not supported on this platform")

// PeerCred is not available.
func PeerCred(int) (uid, pid int, program string, err error) { return 0, 0, "", errUnsupported }

// Harden is not available.
func Harden() error { return errUnsupported }

// Hardened is not available.
func Hardened() (bool, error) { return false, errUnsupported }

// Owner is unknown.
func Owner(fs.FileInfo) int { return -1 }
