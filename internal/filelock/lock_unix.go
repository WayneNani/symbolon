//go:build !windows

package filelock

import (
	"errors"
	"os"
	"syscall"
)

// lock takes an exclusive flock (Linux, Android, macOS): it belongs to the open file, not to the process, so two
// opens in one process exclude each other as well.
func lock(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrHeld
	}
	return err
}
