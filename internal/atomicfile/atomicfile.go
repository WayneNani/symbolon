// Package atomicfile replaces files so that a crash or a power failure leaves the old or the new content, never a
// part, and so that a change that Write reported as done is still there afterwards. Programs that must remember
// something before they sign or send it (the transparency witness, spec/20 WI-2) rely on the second half.
package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
)

// Write replaces the file at path with data and gives it the mode perm. It writes a temporary file in the same
// directory, syncs it, renames it over path and syncs the directory: without the last step a power failure may bring
// the old file back although the rename was visible. After an error the file holds the old content, or, when only the
// sync of the directory failed, already the new one; the caller must not rely on either.
func Write(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // gone after the rename
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Chmod(perm), syncFile(f), f.Close()); err != nil {
		return err
	}
	return Rename(f.Name(), path)
}

// Rename renames a file whose content is synced already within its directory, or replaces another one there, and syncs
// the directory.
func Rename(from, to string) error {
	if err := rename(from, to); err != nil {
		return err
	}
	return syncDir(filepath.Dir(to))
}

// Seams for tests: the order of the steps, and steps that fail.
var (
	syncFile = (*os.File).Sync
	rename   = os.Rename
	syncDir  = syncDirectory
)

func syncDirectory(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the directory of the caller's file
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
