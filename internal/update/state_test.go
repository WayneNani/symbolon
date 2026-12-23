package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/filelock"
	"github.com/WayneNani/symbolon/internal/tuftest"
)

// interleaved is a store in which something happens right before a file is replaced: after the refresh has compared the
// versions, the moment in which another check can write.
type interleaved struct {
	tuf.Store
	before func(name string)
}

func (s interleaved) Save(name string, data []byte) error {
	s.before(name)
	return s.Store.Save(name, data)
}

// interleave makes every refresh call before(name) before it replaces the file name. Checks that before starts itself
// are not interleaved again.
func interleave(t *testing.T, before func(name string)) {
	t.Helper()
	open, inside := openStore, false
	openStore = func(dir string) tuf.Store {
		if inside {
			return open(dir)
		}
		return interleaved{open(dir), func(name string) {
			inside = true
			defer func() { inside = false }()
			before(name)
		}}
	}
	t.Cleanup(func() { openStore = open })
}

// stored returns the version of a stored file (0: none).
func (f *fixture) stored(t *testing.T, name string) int64 {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.cfg.StateDir, name))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Signed struct {
			Version int64 `json:"version"`
		} `json:"signed"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m.Signed.Version
}

// TestConcurrentCheckKeepsNewer (UP-19): a check that finishes while another one is about to replace a file wins with
// its newer metadata. The other starts again from it, reports the newer release and never puts an older version back,
// also when the online key was rotated and the files of the first check do not verify under the root of the second.
func TestConcurrentCheckKeepsNewer(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		for _, at := range trustedFiles {
			name := at
			if rotate {
				name += ", rotated"
			}
			t.Run(name, func(t *testing.T) {
				f := newFixture(t)
				if at == tuf.RootFile {
					f.repo.WriteRoot(f.repo.Root[0], f.repo.Root[1]) // a root to save
					f.repo.Publish()
				}
				want := map[string]int64{}
				interleave(t, func(name string) {
					if name != at || len(want) > 0 {
						return
					}
					f.repo.AddRelease("1.2.0", map[string][]byte{asset: binary("1.2.0")})
					if rotate {
						f.repo.Online = tuftest.NewKey()
						f.repo.WriteRoot(f.repo.Root[0], f.repo.Root[1])
					}
					f.repo.Publish()
					if _, st := f.check(t); st.Latest.String() != "1.2.0" {
						t.Fatalf("the check in between: %v", st.Latest)
					}
					for _, n := range trustedFiles {
						want[n] = f.stored(t, n)
					}
				})
				_, st := f.check(t)
				if len(want) == 0 {
					t.Fatal("nothing came in between")
				}
				if st.Latest.String() != "1.2.0" {
					t.Errorf("the check reports %v", st.Latest)
				}
				for _, n := range trustedFiles {
					if got := f.stored(t, n); got != want[n] {
						t.Errorf("%s: version %d stored, want %d", n, got, want[n])
					}
				}
			})
		}
	}
}

// TestBusyState (UP-19): a check that others overtake every time gives up with ErrBusy after a bounded number of
// attempts, without touching the newer files.
func TestBusyState(t *testing.T) {
	f := newFixture(t)
	n := 0
	interleave(t, func(string) {
		n++
		f.repo.Publish()
		f.check(t)
	})
	if _, err := f.updater(t).Check(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if n != refreshTries {
		t.Fatalf("%d attempts", n)
	}
	site, err := os.ReadFile(filepath.Join(f.repo.Site, tuf.TimestampFile))
	if err != nil {
		t.Fatal(err)
	}
	if got := content(t, filepath.Join(f.cfg.StateDir, tuf.TimestampFile)); got != string(site) {
		t.Fatal("the stored timestamp is not the newest")
	}
}

// TestHeldLock (UP-19): the wait for the lock is bounded; nothing is replaced without it. The outcome of the check is
// recorded even then, so that checks that always fail are noticed (UP-16).
func TestHeldLock(t *testing.T) {
	f := newFixture(t)
	f.check(t)
	before := f.stored(t, tuf.TimestampFile)
	f.repo.Publish()
	release, err := lockDir(f.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	old := lockWait
	lockWait = lockPoll
	t.Cleanup(func() { lockWait = old })
	if _, err := f.updater(t).Check(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if got := f.stored(t, tuf.TimestampFile); got != before {
		t.Fatalf("version %d replaced %d", got, before)
	}
	if h := loadHealth(f.cfg.StateDir); h.Days != 1 {
		t.Fatalf("%+v", h)
	}
	release()
	f.check(t)
	if f.stored(t, tuf.TimestampFile) <= before {
		t.Fatal("not updated after the release")
	}
}

// TestHangingCheck (UP-19): a check whose mirror does not answer holds no lock: another one completes meanwhile. When
// the first gets its answer, metadata from before, it does not replace the newer files.
func TestHangingCheck(t *testing.T) {
	f := newFixture(t)
	lockWait0 := lockWait
	lockWait = 0 // a lock held over the network fails the other check at once
	t.Cleanup(func() { lockWait = lockWait0 })
	arrived, answer := make(chan struct{}), make(chan struct{})
	site, first := f.repo.Handler(nil), true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/metadata/"+tuf.TimestampFile && first {
			first = false
			old, err := os.ReadFile(filepath.Join(f.repo.Site, tuf.TimestampFile))
			if err != nil {
				t.Error(err)
			}
			close(arrived)
			<-answer
			_, _ = w.Write(old)
			return
		}
		site.ServeHTTP(w, q)
	}))
	defer srv.Close()
	slow := f.cfg
	slow.MetadataURL, slow.HTTP = srv.URL+"/metadata/", srv.Client()
	u, err := New(slow)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := u.Check(context.Background()); done <- err }()
	<-arrived
	f.repo.Publish()
	f.check(t)
	want := f.stored(t, tuf.TimestampFile)
	close(answer)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := f.stored(t, tuf.TimestampFile); got != want {
		t.Fatalf("version %d replaced %d", got, want)
	}
}

// TestParallelChecks (UP-19): checks that run at the same time all succeed.
func TestParallelChecks(t *testing.T) {
	f := newFixture(t)
	srv := httptest.NewTLSServer(f.repo.Handler(nil))
	defer srv.Close()
	f.cfg.MetadataURL, f.cfg.HTTP = srv.URL+"/metadata/", srv.Client()
	var wg sync.WaitGroup
	for range 8 {
		u := f.updater(t)
		wg.Go(func() {
			if st, err := u.Check(context.Background()); err != nil || st.Latest.String() != "1.1.0" {
				t.Errorf("%+v %v", st, err)
			}
		})
	}
	wg.Wait()
	if h := loadHealth(f.cfg.StateDir); h.Never || h.Days != 0 || !h.Since.Equal(f.repo.Now) {
		t.Fatalf("%+v", h)
	}
}

// TestRecordUnderLock (UP-16, UP-19): the record of the checks is read and replaced under the lock, so a failure that
// starts to be recorded before a success of another check does not take the success back.
func TestRecordUnderLock(t *testing.T) {
	f := newFixture(t)
	u := f.updater(t)
	u.record(health.failed)
	u.record(func(h health, now time.Time) health {
		if !h.Never || h.Days != 1 {
			t.Errorf("read %+v", h)
		}
		if _, err := filelock.Try(filepath.Join(f.cfg.StateDir, lockFile)); !errors.Is(err, filelock.ErrHeld) {
			t.Errorf("the record is changed without the lock: %v", err)
		}
		return h.succeeded(now)
	})
	if h := loadHealth(f.cfg.StateDir); h.Never || h.Days != 0 {
		t.Fatalf("%+v", h)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	u.cfg.StateDir = file
	u.record(func(health, time.Time) health { t.Error("changed below a file"); return health{} })
}

// TestTrustedStore: a store answers from what it read when it was opened and wrote since; a directory whose lock cannot
// be created is not written.
func TestTrustedStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := openTrusted(dir)
	if _, err := s.Load(tuf.RootFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := s.Save(tuf.RootFile, []byte("1")); err != nil {
		t.Fatal(err)
	}
	other := openTrusted(dir)
	if err := other.Save(tuf.TimestampFile, []byte("2")); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Load(tuf.RootFile); err != nil || !bytes.Equal(b, []byte("1")) {
		t.Fatalf("%q %v", b, err)
	}
	if err := s.Save(tuf.SnapshotFile, []byte("3")); !errors.Is(err, errChanged) {
		t.Fatal(err)
	}
	if err := other.Save(tuf.SnapshotFile, []byte("3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, lockFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, lockFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := other.Save(tuf.SnapshotFile, []byte("4")); err == nil || errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	// A file that cannot be replaced.
	if err := os.Remove(filepath.Join(dir, lockFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, tuf.TargetsFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := other.Save(tuf.TargetsFile, []byte("5")); err == nil {
		t.Fatal("replaced a directory")
	}
	if _, err := other.Load(tuf.TargetsFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
