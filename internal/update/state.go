package update

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/filelock"
)

// Several update checks at the same time (spec/16 UP-19): two commands, or two instances of the app, share a state
// directory. Each works on the trusted files as it read them at its start and replaces one only while all of them are
// still the same on disk, under a lock that is held for this comparison and the write, never for the network. A check
// that finds other files starts again from them.

// ErrBusy: other update checks kept changing the update state, or one holds its lock. Nothing was replaced.
var ErrBusy = errors.New("update: another update check is using the update state; try again")

// errChanged: another check wrote the trusted metadata since this one read it.
var errChanged = errors.New("update: the trusted metadata was changed by another check")

// lockFile is the lock of a state directory. It holds nothing and stays (internal/filelock).
const lockFile = ".lock"

// lockPoll is the pause between two attempts to take the lock.
const lockPoll = 25 * time.Millisecond

// lockWait bounds the wait for the lock: others hold it only while they compare and write a few small files.
var lockWait = 5 * time.Second

// lockDir locks the state directory dir (ErrBusy after lockWait).
func lockDir(dir string) (func(), error) {
	for left := lockWait; ; left -= lockPoll {
		release, err := filelock.Try(filepath.Join(dir, lockFile))
		if !errors.Is(err, filelock.ErrHeld) {
			return release, err
		}
		if left <= 0 {
			return nil, ErrBusy
		}
		time.Sleep(lockPoll)
	}
}

// trustedFiles are the files whose versions protect against a rollback (UP-7). The root is one of them: a timestamp,
// snapshot or targets file counts only under the root it was verified with.
var trustedFiles = []string{tuf.RootFile, tuf.TimestampFile, tuf.SnapshotFile, tuf.TargetsFile}

// trustedStore is the tuf.Store of one refresh over the state directory (0700, files 0600, written by rename). Load
// answers from the files as they were when the store was opened, and as this refresh wrote them since.
type trustedStore struct {
	dir  string
	seen map[string][]byte
}

// openTrusted reads the trusted files of dir; one that is missing or cannot be read counts as absent.
func openTrusted(dir string) *trustedStore {
	s := &trustedStore{dir: dir, seen: map[string][]byte{}}
	for _, name := range trustedFiles {
		s.seen[name] = s.read(name)
	}
	return s
}

func (s *trustedStore) read(name string) []byte {
	b, _ := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // G304: the fixed TUF role file names of core/tuf
	return b
}

// Load implements tuf.Store.
func (s *trustedStore) Load(name string) ([]byte, error) {
	b := s.seen[name]
	if b == nil {
		return nil, os.ErrNotExist
	}
	return b, nil
}

// Save implements tuf.Store: core/tuf has compared data with what Load returned, so the file is replaced only if that
// is still what the directory holds (errChanged otherwise). A lower version therefore never replaces a higher one.
func (s *trustedStore) Save(name string, data []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	release, err := lockDir(s.dir)
	if err != nil {
		return err
	}
	defer release()
	for _, f := range trustedFiles {
		if !bytes.Equal(s.read(f), s.seen[f]) {
			return errChanged
		}
	}
	if err := writeFile(filepath.Join(s.dir, name), data); err != nil {
		return err
	}
	s.seen[name] = data
	return nil
}
