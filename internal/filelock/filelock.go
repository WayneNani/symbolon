// Package filelock takes an advisory lock on a file, so that the processes that share a data directory do not
// overwrite each other's state (spec/07 CS-4a). The operating system drops the lock when the holder ends, also when it
// crashes, so there is no stale lock to clean up. The file itself holds nothing and stays: removing it would let two
// processes lock two different files of the same name.
package filelock

import (
	"errors"
	"os"
)

// ErrHeld: another open file, in this or another process, holds the lock.
var ErrHeld = errors.New("filelock: the lock is held")

// Try locks the file at path, which it creates (0600) if it is missing, and returns the function that releases the
// lock. It does not wait: a lock that is held is ErrHeld. Child processes do not inherit the lock (O_CLOEXEC).
func Try(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: the caller's data directory
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil // closing the only descriptor releases the lock
}

// lockFile is a seam for a system call that fails.
var lockFile = lock
