package eso

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/machinehost"
)

// Files of the seed Secret (KE-2) and of the writable directory (KE-3). The machine's own file names are those of
// the CLI's machine directory (core/machine).
const (
	SeedPlatform = machinehost.PlatformFile
	SeedIdentity = "machine-identity"
	SeedState    = "machine-state"
	copyIdentity = "seed-identity"
	copyState    = "seed-state"
)

// Size bounds of the seed files, checked before reading (KE-3).
const (
	maxIdentity = 64 << 10
	maxState    = 8 << 20
)

// Seed prepares the writable machine directory stateDir from the read-only seed directory seedDir (KE-3) and
// returns the platform secret and the store of the machine. If the seed's identity and state equal the copies of the
// last seeding (and the machine's identity file exists), the advanced state is kept; otherwise every file of
// stateDir is removed and the seed and its copies are written. reseeded reports the latter.
func Seed(seedDir, stateDir string) (platform crypto.Secret, store sync.Store, reseeded bool, err error) {
	ps, err := machinehost.ReadPlatform(seedDir)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrSeed, err)
	}
	id, err := readSeed(filepath.Join(seedDir, SeedIdentity), maxIdentity)
	if err != nil {
		return nil, nil, false, err
	}
	st, err := readSeed(filepath.Join(seedDir, SeedState), maxState)
	if err != nil {
		return nil, nil, false, err
	}
	fs := sync.FileStore{Dir: stateDir}
	if current(fs, id, st) {
		return ps, fs, false, nil
	}
	if err := wipe(stateDir); err != nil {
		return nil, nil, false, err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{SeedIdentity, id}, {SeedState, st}, {copyIdentity, id}, {copyState, st}} {
		if err := fs.Save(f.name, f.data); err != nil {
			return nil, nil, false, err
		}
	}
	return ps, fs, true, nil
}

// readSeed reads a seed file of at most limit bytes; a missing, unreadable, empty or larger file is ErrSeed.
func readSeed(path string, limit int64) ([]byte, error) {
	b, err := machinehost.ReadFile(path, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeed, err)
	}
	return b, nil
}

// current reports whether the writable directory was seeded from exactly this seed and still holds the machine.
func current(fs sync.FileStore, id, st []byte) bool {
	if _, err := fs.Load(SeedIdentity); err != nil {
		return false
	}
	// A missing copy loads as nil, which never equals a seed file (seed files are not empty).
	ci, _ := fs.Load(copyIdentity)
	if !bytes.Equal(ci, id) {
		return false
	}
	cs, _ := fs.Load(copyState)
	return bytes.Equal(cs, st)
}

// wipe removes every non-directory entry of dir (creating dir with mode 0700 if it does not exist).
func wipe(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range es {
		if e.IsDir() { // lost+found of a volume
			continue
		}
		errs = append(errs, os.Remove(filepath.Join(dir, e.Name())))
	}
	return errors.Join(errs...)
}
