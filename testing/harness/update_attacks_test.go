package harness_test

// Updates (spec/16, AP 2.10): the update mirrors (metadata on GitHub Pages, binaries as release assets) are
// untrusted like the Symbolon server. A malicious mirror tampers with metadata or a binary, rolls the metadata back
// to an older validly signed state, freezes it (keeps serving a state past its expiry), serves nothing, mixes files of different
// publications, or serves old metadata to a fresh installation. The client (internal/update over core/tuf, the
// same code the CLI and the desktop app run) refuses all of it and installs nothing; the scenarios are those of the
// core/tuf and internal/update tests, run here end to end over HTTPS against the repository of internal/tuftest.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tuftest"
	"github.com/WayneNani/symbolon/internal/update"
)

const updateAsset = "symbolon_linux_amd64"

// updateMirror serves a chosen metadata state and the release files, both changeable by the test.
type updateMirror struct {
	mu       stdsync.Mutex
	metadata map[string][]byte
	releases map[string][]byte
}

func (m *updateMirror) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	files, name := m.metadata, strings.TrimPrefix(q.URL.Path, "/metadata/")
	if strings.HasPrefix(q.URL.Path, "/releases/") {
		files, name = m.releases, strings.TrimPrefix(q.URL.Path, "/releases/")
	}
	b, ok := files[name]
	if !ok {
		http.NotFound(w, q)
		return
	}
	_, _ = w.Write(b)
}

// set replaces what the mirror serves.
func (m *updateMirror) set(metadata, releases map[string][]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.metadata, m.releases = metadata, releases
}

// siteState is a copy of the published metadata.
func siteState(t *testing.T, r *tuftest.Repo) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(r.Site)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(r.Site, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func cloneFiles(m map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = bytes.Clone(v)
	}
	return out
}

// newestSnapshot is the name of the snapshot file with the highest version.
func newestSnapshot(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var names []string
	for n := range files {
		if strings.HasSuffix(n, "."+tuf.SnapshotFile) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		t.Fatal("no snapshot")
	}
	sort.Slice(names, func(i, j int) bool {
		a, _ := strconv.ParseInt(strings.SplitN(names[i], ".", 2)[0], 10, 64)
		b, _ := strconv.ParseInt(strings.SplitN(names[j], ".", 2)[0], 10, 64)
		return a < b
	})
	return names[len(names)-1]
}

// flipAlnum changes the first letter or digit from the middle of b on (signed payload or signature). The
// replacement is a digit, never a case variant: hex (sig, hashes) and JSON field names are read case-insensitively,
// so a case change can leave the meaning unchanged (spec/16 UP-3). In timestamp.json the middle lies in the hex
// signature, and replacing "a" by "A" there decoded to the same, valid signature in one run of 16.
func flipAlnum(t *testing.T, b []byte) []byte {
	t.Helper()
	for i := len(b) / 2; i < len(b); i++ {
		if c := b[i]; isAlnum(c) {
			b[i] = flipped(c)
			return b
		}
	}
	t.Fatal("nothing to flip")
	return nil
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// flipped is the replacement of c in flipAlnum: a digit other than c.
func flipped(c byte) byte {
	if c == '0' {
		return '1'
	}
	return '0'
}

// The replacement of every letter and digit differs from it also ignoring case, so it changes the decoded value
// of hex and the name of a JSON field.
func TestFlipAlnumNotCaseVariant(t *testing.T) {
	for c := byte(0); c < 128; c++ {
		if isAlnum(c) && strings.EqualFold(string(c), string(flipped(c))) {
			t.Errorf("%q flips to %q", c, flipped(c))
		}
	}
}

type updateWorld struct {
	t       *testing.T
	repo    *tuftest.Repo
	mirror  *updateMirror
	srv     *httptest.Server
	now     time.Time
	state   string // the client's trusted metadata
	exe     string
	old     map[string][]byte // metadata with release 1.0.0 only
	current map[string][]byte // metadata with release 1.1.0
}

func newUpdateWorld(t *testing.T) *updateWorld {
	t0 := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	r := tuftest.New(t, t0)
	r.AddRelease("1.0.0", map[string][]byte{updateAsset: []byte("symbolon 1.0.0\n")})
	r.Publish()
	w := &updateWorld{t: t, repo: r, mirror: &updateMirror{}, state: filepath.Join(t.TempDir(), "state"),
		exe: filepath.Join(t.TempDir(), "symbolon")}
	w.old = siteState(t, r)
	r.AddRelease("1.1.0", map[string][]byte{updateAsset: []byte("symbolon 1.1.0\n")})
	r.Publish()
	w.current = siteState(t, r)
	w.now = r.Now
	w.mirror.set(cloneFiles(w.current), cloneFiles(r.Files))
	w.srv = httptest.NewTLSServer(w.mirror)
	t.Cleanup(w.srv.Close)
	if err := os.WriteFile(w.exe, []byte("symbolon 1.0.0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *updateWorld) updater(current string) *update.Updater {
	w.t.Helper()
	u, err := update.New(update.Config{MetadataURL: w.srv.URL + "/metadata/", TargetsURL: w.srv.URL + "/releases/",
		Root: w.repo.RootFile(1), StateDir: w.state, Asset: updateAsset, Program: "symbolon", Current: current,
		HTTP: w.srv.Client(), Now: func() time.Time { return w.now }, Getenv: func(string) string { return "" },
		SelfTest: func(_ context.Context, path string) (string, error) {
			b, err := os.ReadFile(path)
			return string(b), err
		}})
	if err != nil {
		w.t.Fatal(err)
	}
	return u
}

func (w *updateWorld) check(current string) (*update.Updater, *update.Status, error) {
	u := w.updater(current)
	st, err := u.Check(context.Background())
	return u, st, err
}

func (w *updateWorld) installed() string {
	w.t.Helper()
	b, err := os.ReadFile(w.exe)
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b)
}

func TestRule_UP_UpdateMirror(t *testing.T) {
	// Tampered metadata: a flipped byte in the timestamp breaks its signature.
	w := newUpdateWorld(t)
	bad := cloneFiles(w.current)
	bad[tuf.TimestampFile] = flipAlnum(t, bad[tuf.TimestampFile])
	w.mirror.set(bad, w.repo.Files)
	if _, _, err := w.check("1.0.0"); !errors.Is(err, tuf.ErrSignature) && !errors.Is(err, tuf.ErrFormat) {
		t.Fatalf("tampered timestamp: %v", err)
	}

	// A swapped binary on the release mirror: its target does not match, nothing is installed.
	w = newUpdateWorld(t)
	releases := cloneFiles(w.repo.Files)
	releases["v1.1.0/"+updateAsset] = []byte("symbolon 6.6.6\n")
	w.mirror.set(w.current, releases)
	u, st, err := w.check("1.0.0")
	if err != nil || !st.Available {
		t.Fatalf("check: %v %+v", err, st)
	}
	if err := u.Apply(context.Background(), st, w.exe); !errors.Is(err, tuf.ErrTarget) {
		t.Fatalf("swapped binary: %v", err)
	}
	if w.installed() != "symbolon 1.0.0\n" {
		t.Fatal("swapped binary installed")
	}

	// Rollback: after the client saw 1.1.0, the mirror serves the older, validly signed state.
	w = newUpdateWorld(t)
	if _, _, err := w.check("1.0.0"); err != nil {
		t.Fatal(err)
	}
	w.mirror.set(w.old, w.repo.Files)
	if _, _, err := w.check("1.0.0"); !errors.Is(err, tuf.ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}

	// Freeze: the mirror keeps serving the same state after its timestamp expired.
	w = newUpdateWorld(t)
	if _, _, err := w.check("1.0.0"); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(w.repo.TimestampTTL + time.Minute)
	if _, _, err := w.check("1.0.0"); !errors.Is(err, tuf.ErrExpired) {
		t.Fatalf("freeze: %v", err)
	}

	// Freeze with the online key (CI compromise) and the mirror: fresh snapshots and timestamps over the targets the
	// client has, newer targets withheld. No error, but once the targets are stale the check says so (UP-15).
	w = newUpdateWorld(t)
	if _, _, err := w.check("1.0.0"); err != nil {
		t.Fatal(err)
	}
	start := w.repo.Now
	for _, c := range []struct {
		after time.Duration
		stale bool
	}{{44 * 24 * time.Hour, false}, {46 * 24 * time.Hour, true}} {
		w.now = start.Add(c.after)
		w.repo.Now = w.now
		w.repo.Publish()
		w.mirror.set(siteState(t, w.repo), w.repo.Files)
		if _, st, err := w.check("1.0.0"); err != nil || st.Stale != c.stale {
			t.Fatalf("online-key freeze after %v: %v %+v", c.after, err, st)
		}
	}

	// The mirror serves nothing: each check fails like on a device that is offline; after a week without a success the
	// client says so (UP-16), and a success ends it.
	w = newUpdateWorld(t)
	if _, _, err := w.check("1.0.0"); err != nil {
		t.Fatal(err)
	}
	w.mirror.set(nil, nil)
	start = w.now
	for d := 1; d <= 7; d++ {
		w.now = start.Add(time.Duration(d) * 24 * time.Hour)
		u, _, err := w.check("1.0.0")
		if !errors.Is(err, tuf.ErrNotFound) || (u.Overdue() != "") != (d == 7) {
			t.Fatalf("silent mirror, day %d: %v %q", d, err, u.Overdue())
		}
	}
	w.repo.Now = w.now
	w.repo.Publish()
	w.mirror.set(siteState(t, w.repo), w.repo.Files)
	if u, _, err := w.check("1.0.0"); err != nil || u.Overdue() != "" {
		t.Fatalf("mirror back: %v %q", err, u.Overdue())
	}

	// Mix and match: the current timestamp with the snapshot of the older publication under its name.
	w = newUpdateWorld(t)
	mixed := cloneFiles(w.current)
	mixed[newestSnapshot(t, w.current)] = w.old[newestSnapshot(t, w.old)]
	w.mirror.set(mixed, w.repo.Files)
	if _, _, err := w.check("1.0.0"); !errors.Is(err, tuf.ErrMismatch) {
		t.Fatalf("mix and match: %v", err)
	}

	// A fresh installation of 1.1.0 served the old state: consistent metadata, but no downgrade is offered and
	// Apply refuses.
	w = newUpdateWorld(t)
	w.mirror.set(w.old, w.repo.Files)
	u, st, err = w.check("1.1.0")
	if err != nil || st.Available {
		t.Fatalf("downgrade offered: %v %+v", err, st)
	}
	if err := u.Apply(context.Background(), st, w.exe); !errors.Is(err, update.ErrNoUpdate) {
		t.Fatalf("downgrade applied: %v", err)
	}
}
