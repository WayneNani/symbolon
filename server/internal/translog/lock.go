package translog

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/atomicfile"
)

// errLockFile is a lock file that is damaged or of another origin.
var errLockFile = errors.New("the consistency lock is damaged")

// lockState is the consistency lock (LK-3a): the newest checkpoint the log key may have signed.
type lockState struct {
	V      uint64    `cbor:"v"`
	Origin string    `cbor:"origin"`
	Size   uint64    `cbor:"size"`
	Root   tlog.Hash `cbor:"root"`
}

// lockPath returns the lock file of an origin.
func lockPath(dir, origin string) string {
	h := crypto.Hash([]byte(origin))
	return filepath.Join(dir, hex.EncodeToString(h[:])+".lock")
}

// readLock reads the lock of an origin: fs.ErrNotExist if it is missing, errLockFile if it is not one of this origin.
func readLock(path, origin string) (tlog.Checkpoint, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's lock directory
	if err != nil {
		return tlog.Checkpoint{}, err
	}
	var s lockState
	if err := cbor.Unmarshal(b, &s); err != nil || s.V != tlog.Version || s.Origin != origin {
		return tlog.Checkpoint{}, errLockFile
	}
	return tlog.Checkpoint{Origin: s.Origin, Size: s.Size, Root: s.Root}, nil
}

// writeLock replaces the lock; it returns once the change survives a power failure. Tests replace it.
var writeLock = func(path string, c tlog.Checkpoint) error {
	b, err := cbor.Marshal(lockState{V: tlog.Version, Origin: c.Origin, Size: c.Size, Root: c.Root})
	if err != nil {
		return err
	}
	return atomicfile.Write(path, b, 0o600)
}
