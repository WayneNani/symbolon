package update

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tuftest"
	"github.com/WayneNani/symbolon/internal/update/trust"
)

var t0 = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

const (
	asset   = "symbolon_linux_amd64"
	nmAsset = "symbolon-nm_linux_amd64"
)

// fixture is a repository with releases 1.0.0 and 1.1.0, a TLS mirror and an installed 1.0.0.
type fixture struct {
	repo *tuftest.Repo
	srv  *httptest.Server
	hits map[string]int
	cfg  Config
	exe  string
	// selfTest overrides the fake self-test (which prints the file's content, like --version would).
	selfTest func(path string) (string, error)
}

// binary is the content of a fake release binary: what its --version prints.
func binary(v string) []byte { return []byte("symbolon " + v + "\n") }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{repo: tuftest.New(t, t0), hits: map[string]int{}}
	f.repo.AddRelease("1.0.0", map[string][]byte{asset: binary("1.0.0")})
	f.repo.AddRelease("1.1.0", map[string][]byte{asset: binary("1.1.0"), "symbolon_linux_arm64": binary("1.1.0"),
		nmAsset: []byte("symbolon-nm 1.1.0\n")})
	f.repo.Publish()
	f.srv = httptest.NewTLSServer(f.repo.Handler(f.hits))
	t.Cleanup(f.srv.Close)
	f.exe = filepath.Join(t.TempDir(), "symbolon")
	if err := os.WriteFile(f.exe, binary("1.0.0"), 0o750); err != nil {
		t.Fatal(err)
	}
	f.cfg = Config{MetadataURL: f.srv.URL + "/metadata/", TargetsURL: f.srv.URL + "/releases/",
		Root: f.repo.RootFile(1), StateDir: filepath.Join(t.TempDir(), "state"), Asset: asset, Program: "symbolon",
		Current: "1.0.0", HTTP: f.srv.Client(), Now: func() time.Time { return f.repo.Now },
		Getenv: func(string) string { return "" },
		SelfTest: func(_ context.Context, path string) (string, error) {
			if f.selfTest != nil {
				return f.selfTest(path)
			}
			b, err := os.ReadFile(path)
			return string(b), err
		}}
	return f
}

func (f *fixture) updater(t *testing.T) *Updater {
	t.Helper()
	u, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *fixture) check(t *testing.T) (*Updater, *Status) {
	t.Helper()
	u := f.updater(t)
	st, err := u.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return u, st
}

func content(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNew(t *testing.T) {
	// The shipped root is version 1 of the repository (release/tuf, docs/release.md); without a root there is no
	// updater.
	first, err := os.ReadFile("../../release/tuf/1.root.json")
	if err != nil || !bytes.Equal(trust.Root, first) {
		t.Fatal("the shipped root is not release/tuf/1.root.json", err)
	}
	if _, err := New(Config{}); err != nil {
		t.Fatalf("shipped root: %v", err)
	}
	if _, err := New(Config{Root: []byte(" \n")}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty root: %v", err)
	}
	for _, u := range []string{"http://x/", "https://x"} {
		if _, err := New(Config{MetadataURL: u, Root: []byte("x")}); !errors.Is(err, ErrURL) {
			t.Fatalf("%s: %v", u, err)
		}
		if _, err := New(Config{TargetsURL: u, Root: []byte("x")}); !errors.Is(err, ErrURL) {
			t.Fatalf("%s: %v", u, err)
		}
	}
	u, err := New(Config{Root: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	c := u.cfg
	if c.MetadataURL != DefaultMetadataURL || c.TargetsURL != DefaultTargetsURL || c.HTTP == nil || c.Now == nil ||
		c.Getenv == nil || c.SelfTest == nil {
		t.Fatalf("defaults %+v", c)
	}
}

func TestCheck(t *testing.T) {
	f := newFixture(t)
	_, st := f.check(t)
	if !st.Available || st.Latest.String() != "1.1.0" || st.Current != "1.0.0" {
		t.Fatalf("status %+v", st)
	}
	if st.Metadata[0] != 1 || st.Metadata[3] != 3 || !st.Expires.After(f.repo.Now) {
		t.Fatalf("metadata %v %v", st.Metadata, st.Expires)
	}
	if st.Stale || !st.TargetsExpires.Equal(t0.Add(f.repo.TargetsTTL)) {
		t.Fatalf("fresh targets %v %v", st.Stale, st.TargetsExpires)
	}
	for cur, avail := range map[string]bool{"1.1.0": false, "1.2.0": false, "dev": false, "0.9.9": true} {
		f.cfg.Current = cur
		if _, st := f.check(t); st.Available != avail || st.Latest.String() != "1.1.0" {
			t.Fatalf("%s: %+v", cur, st)
		}
	}
	f.cfg.Asset = "symbolon-desktop_linux_amd64"
	if _, st := f.check(t); st.Available || st.Latest != (tuf.Version{}) {
		t.Fatalf("unknown asset: %+v", st)
	}
	// The trusted state is kept: a mirror that serves the first, older site afterwards is a rollback.
	old := t.TempDir()
	if err := os.CopyFS(old, os.DirFS(f.repo.Site)); err != nil {
		t.Fatal(err)
	}
	f.repo.AddRelease("1.2.0", map[string][]byte{asset: binary("1.2.0")})
	f.repo.Publish()
	f.check(t)
	current := f.repo.Site
	f.repo.Site = old
	if _, err := f.updater(t).Check(context.Background()); !errors.Is(err, tuf.ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}
	f.repo.Site = current
	// Frozen metadata: the clock passes the timestamp's expiry.
	f.repo.Now = f.repo.Now.Add(48 * time.Hour)
	if _, err := f.updater(t).Check(context.Background()); !errors.Is(err, tuf.ErrExpired) {
		t.Fatalf("freeze: %v", err)
	}
}

// TestStaleTargets: with the online key and the mirror, an attacker withholds the owner's new targets (a security
// release) and the root that rotates the online key, and keeps re-signing snapshot and timestamp over the old targets
// (spec/16 UP-0). The client cannot tell, but once the targets in use expire within StaleTargets (they are older than
// the monthly renewal allows) the check reports them stale (UP-15); exactly at the bound they are not.
func TestStaleTargets(t *testing.T) {
	f := newFixture(t)
	f.check(t)
	stolen, frozen := f.repo.Online, t.TempDir()
	if err := os.CopyFS(frozen, os.DirFS(f.repo.Dir)); err != nil {
		t.Fatal(err)
	}
	f.repo.AddRelease("1.2.0", map[string][]byte{asset: binary("1.2.0")})
	f.repo.Online = tuftest.NewKey()
	f.repo.WriteRoot(f.repo.Root[0], f.repo.Root[1])
	f.repo.Publish()

	// The attacker's mirror: the frozen offline files (no 2.root.json), snapshot and timestamp from the stolen key.
	f.repo.Dir, f.repo.Online, f.repo.Site = frozen, stolen, t.TempDir()
	for _, c := range []struct {
		after time.Duration
		stale bool
	}{{f.repo.TargetsTTL - StaleTargets, false}, {f.repo.TargetsTTL - StaleTargets + time.Second, true}} {
		f.repo.Now = t0.Add(c.after)
		f.repo.Publish()
		_, st := f.check(t)
		if st.Stale != c.stale || st.Latest.String() != "1.1.0" {
			t.Fatalf("after %v: stale %v, latest %v", c.after, st.Stale, st.Latest)
		}
	}
}

func TestApply(t *testing.T) {
	f := newFixture(t)
	u, st := f.check(t)
	if err := u.Apply(context.Background(), st, f.exe); err != nil {
		t.Fatal(err)
	}
	if got := content(t, f.exe); got != string(binary("1.1.0")) {
		t.Fatalf("installed %q", got)
	}
	if got := content(t, f.exe+".previous"); got != string(binary("1.0.0")) {
		t.Fatalf("previous %q", got)
	}
	info, err := os.Stat(f.exe)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o750 {
		t.Fatalf("mode %v", info.Mode())
	}
	// No leftovers next to the binary; an existing .previous is replaced by the next update.
	entries, _ := os.ReadDir(filepath.Dir(f.exe))
	if len(entries) != 2 {
		t.Fatalf("files %v", entries)
	}
	f.repo.AddRelease("1.2.0", map[string][]byte{asset: binary("1.2.0")})
	f.repo.Publish()
	f.cfg.Current = "1.1.0"
	u, st = f.check(t)
	if err := u.Apply(context.Background(), st, f.exe); err != nil {
		t.Fatal(err)
	}
	if got := content(t, f.exe+".previous"); got != string(binary("1.1.0")) {
		t.Fatalf("previous %q", got)
	}
}

func TestApplyRefuses(t *testing.T) {
	f := newFixture(t)
	u, st := f.check(t)
	u.cfg.Getenv = func(k string) string { return map[string]string{"FLATPAK_ID": "space.symbolon.Desktop"}[k] }
	if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, ErrFlatpak) {
		t.Fatal(err)
	}
	// A package manager's binary, also when root runs the update (UP-13).
	u, st = f.check(t)
	for _, p := range []string{"/usr/bin/symbolon", "/nix/store/x/bin/symbolon"} {
		if err := u.Apply(context.Background(), st, p); !errors.Is(err, ErrPackaged) {
			t.Fatal(p, err)
		}
	}
	f.cfg.Current = "dev"
	u, st = f.check(t)
	if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, ErrDevBuild) {
		t.Fatal(err)
	}
	f.cfg.Current = "1.1.0"
	u, st = f.check(t)
	if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, ErrNoUpdate) {
		t.Fatal(err)
	}
	if content(t, f.exe) != string(binary("1.0.0")) {
		t.Fatal("binary changed")
	}
}

// TestReplacedSinceCheck: another update installed the same or a newer release after the check; it stays (UP-13).
func TestReplacedSinceCheck(t *testing.T) {
	for _, v := range []string{"1.1.0", "1.2.0"} {
		f := newFixture(t)
		u, st := f.check(t)
		if err := os.WriteFile(f.exe, binary(v), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, ErrNoUpdate) {
			t.Fatal(v, err)
		}
		if entries, _ := os.ReadDir(filepath.Dir(f.exe)); content(t, f.exe) != string(binary(v)) || len(entries) != 1 {
			t.Fatal(v, "the newer program was replaced")
		}
	}
}

// TestMaliciousMirror: every file served by the mirror must match the signed metadata.
func TestMaliciousMirror(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(f *fixture, st *Status)
		want   error
	}{
		{"sums missing", func(f *fixture, _ *Status) { delete(f.repo.Files, "v1.1.0/SHA256SUMS") }, tuf.ErrNotFound},
		{"sums changed", func(f *fixture, _ *Status) { f.repo.Files["v1.1.0/SHA256SUMS"][0] ^= 1 }, tuf.ErrTarget},
		{"sig changed", func(f *fixture, _ *Status) { f.repo.Files["v1.1.0/SHA256SUMS.sig"][40] ^= 1 }, tuf.ErrTarget},
		{"binary changed", func(f *fixture, _ *Status) { f.repo.Files["v1.1.0/"+asset][0] ^= 1 }, tuf.ErrTarget},
		{"binary longer", func(f *fixture, _ *Status) {
			f.repo.Files["v1.1.0/"+asset] = append(f.repo.Files["v1.1.0/"+asset], 'x')
		}, tuf.ErrTarget},
		{"binary shorter", func(f *fixture, _ *Status) {
			f.repo.Files["v1.1.0/"+asset] = f.repo.Files["v1.1.0/"+asset][:3]
		}, tuf.ErrTarget},
		{"not in signed sums", func(_ *fixture, st *Status) { st.release.Asset.SHA256[0] ^= 1 }, tuf.ErrRelease},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			u, st := f.check(t)
			c.mutate(f, st)
			if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if content(t, f.exe) != string(binary("1.0.0")) {
				t.Fatal("binary changed")
			}
			entries, _ := os.ReadDir(filepath.Dir(f.exe))
			if len(entries) != 1 {
				t.Fatalf("leftovers %v", entries)
			}
		})
	}
}

func TestSelfTestAndRollback(t *testing.T) {
	// The new binary fails before it is installed.
	f := newFixture(t)
	u, st := f.check(t)
	f.selfTest = func(string) (string, error) { return "", errors.New("exec format error") }
	if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, ErrSelfTest) {
		t.Fatal(err)
	}
	f.selfTest = func(p string) (string, error) {
		if p == f.exe {
			return string(binary("1.0.0")), nil
		}
		return "symbolon 9.9.9", nil
	}
	if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, ErrSelfTest) {
		t.Fatal(err)
	}
	if content(t, f.exe) != string(binary("1.0.0")) {
		t.Fatal("binary changed")
	}

	// The installed binary fails its test after the old one and the download answered: the old one is restored.
	calls := 0
	f.selfTest = func(p string) (string, error) {
		calls++
		if calls == 3 {
			return "", errors.New("segfault")
		}
		b, err := os.ReadFile(p)
		return string(b), err
	}
	if err := u.Apply(context.Background(), st, f.exe); !errors.Is(err, ErrSelfTest) {
		t.Fatal(err)
	}
	if content(t, f.exe) != string(binary("1.0.0")) {
		t.Fatal("not restored")
	}

	// Restoring fails too (the backup is gone): both are reported.
	calls = 0
	f.selfTest = func(p string) (string, error) {
		calls++
		if calls == 3 {
			_ = os.Remove(f.exe + ".previous")
			return "", errors.New("segfault")
		}
		b, err := os.ReadFile(p)
		return string(b), err
	}
	err := u.Apply(context.Background(), st, f.exe)
	if !errors.Is(err, ErrSelfTest) || !strings.Contains(err.Error(), "restoring") {
		t.Fatal(err)
	}
}

func TestInstallErrors(t *testing.T) {
	f := newFixture(t)
	u, st := f.check(t)
	// The binary is gone.
	if err := u.Apply(context.Background(), st, filepath.Join(t.TempDir(), "nope")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	// Its directory is not writable.
	if os.Geteuid() != 0 {
		dir := filepath.Dir(f.exe)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		err := u.Apply(context.Background(), st, f.exe)
		_ = os.Chmod(dir, 0o700)
		if err == nil || !strings.Contains(err.Error(), "cannot write") {
			t.Fatal(err)
		}
	}
	// The backup name is taken by a directory that cannot be removed.
	if err := os.MkdirAll(filepath.Join(f.exe+".previous", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := u.Apply(context.Background(), st, f.exe); err == nil {
		t.Fatal("no error")
	}
	_ = os.RemoveAll(f.exe + ".previous")
	// The "binary" is a directory: no hard link.
	dirExe := filepath.Join(t.TempDir(), "symbolon")
	if err := os.Mkdir(dirExe, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := u.Apply(context.Background(), st, dirExe); err == nil {
		t.Fatal("no error")
	}
}

func TestHTTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write(make([]byte, 11))
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/gone":
			http.NotFound(w, r)
		case "/ok":
			_, _ = w.Write([]byte("0123456789"))
		}
	}))
	defer srv.Close()
	h := httpRemote{srv.URL + "/", srv.Client()}
	ctx := context.Background()
	if b, err := h.Fetch(ctx, "ok", 10); err != nil || string(b) != "0123456789" {
		t.Fatal(b, err)
	}
	if _, err := h.Fetch(ctx, "big", 10); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if _, err := h.Fetch(ctx, "error", 10); !errors.Is(err, ErrHTTP) {
		t.Fatal(err)
	}
	if _, err := h.Fetch(ctx, "gone", 10); !errors.Is(err, tuf.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := h.Fetch(ctx, "\x7f", 10); err == nil {
		t.Fatal("bad URL accepted")
	}
	if _, err := (httpRemote{srv.URL + "/", http.DefaultClient}).Fetch(ctx, "ok", 10); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	// A body that breaks off.
	broken := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("x"))
	}))
	defer broken.Close()
	if _, err := (httpRemote{broken.URL + "/", broken.Client()}).Fetch(ctx, "x", 1000); err == nil {
		t.Fatal("truncated body accepted")
	}
	u := &Updater{cfg: Config{HTTP: broken.Client(), TargetsURL: broken.URL + "/"}}
	if err := u.download(ctx, tuf.Target{Path: "x", Length: 100}, &bytes.Buffer{}); err == nil {
		t.Fatal("truncated download accepted")
	}
}

func TestRedirects(t *testing.T) {
	req := func(s string) *http.Request {
		u, _ := url.Parse(s)
		return &http.Request{URL: u}
	}
	if err := httpsOnly(req("https://x/"), nil); err != nil {
		t.Fatal(err)
	}
	if err := httpsOnly(req("http://x/"), nil); !errors.Is(err, ErrURL) {
		t.Fatal(err)
	}
	if err := httpsOnly(req("https://x/"), make([]*http.Request, 10)); err == nil {
		t.Fatal("11th redirect followed")
	}
}

func TestStoreAndDue(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openTrusted(file).Save(tuf.RootFile, nil); err == nil {
		t.Fatal("saved below a file")
	}
	if err := writeFile(filepath.Join(file, "x"), nil); err == nil {
		t.Fatal("wrote below a file")
	}
	if err := writeFile(filepath.Join(dir, "sub"), []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(filepath.Join(dir, "d"), []byte("a")); err == nil {
		t.Fatal("replaced a directory")
	}

	state := filepath.Join(dir, "state")
	if !Due(state, t0, time.Hour) {
		t.Fatal("not due without a record")
	}
	if err := MarkChecked(state, t0); err != nil {
		t.Fatal(err)
	}
	if Due(state, t0.Add(59*time.Minute), time.Hour) {
		t.Fatal("due too early")
	}
	if !Due(state, t0.Add(time.Hour), time.Hour) {
		t.Fatal("not due after the interval")
	}
	if Due(state, t0, time.Hour) || !Due(state, t0.Add(-time.Second), time.Hour) {
		t.Fatal("a check recorded in the future must be due (UP-14), one recorded now not")
	}
	if err := os.WriteFile(filepath.Join(state, "last-check"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !Due(state, t0, time.Hour) {
		t.Fatal("not due with a broken record")
	}
	if err := MarkChecked(file, t0); err == nil {
		t.Fatal("marked below a file")
	}
}

func TestExecVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	p := filepath.Join(t.TempDir(), "v")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho \"symbolon $#$1\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := execVersion(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if out != "symbolon 1--version\n" {
		t.Fatalf("%q", out)
	}
}

func TestCompanions(t *testing.T) {
	f := newFixture(t)
	nm := filepath.Join(filepath.Dir(f.exe), "symbolon-nm")
	other := filepath.Join(t.TempDir(), "symbolon-nm")
	for _, p := range []string{nm, other} {
		if err := os.WriteFile(p, []byte("symbolon-nm 1.0.0\n"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	f.cfg.Companions = []Companion{
		{Asset: nmAsset, Program: "symbolon-nm", Path: "symbolon-nm"},
		{Asset: nmAsset, Program: "symbolon-nm", Path: nm},                                          // the same again
		{Asset: nmAsset, Program: "symbolon-nm", Path: other},                                       // elsewhere
		{Asset: nmAsset, Program: "symbolon-nm", Path: filepath.Join(t.TempDir(), "missing")},       // not installed
		{Asset: "symbolon-other_linux_amd64", Program: "symbolon-other", Path: f.exe + ".previous"}, // not released
		{Asset: asset, Program: "symbolon", Path: "symbolon"},                                       // the program itself
	}
	u, st := f.check(t)
	if err := u.Apply(context.Background(), st, f.exe); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{nm, other} {
		if got := content(t, p); got != "symbolon-nm 1.1.0\n" {
			t.Fatalf("%s: %q", p, got)
		}
		if got := content(t, p+".previous"); got != "symbolon-nm 1.0.0\n" {
			t.Fatalf("%s.previous: %q", p, got)
		}
	}
	if content(t, f.exe) != string(binary("1.1.0")) {
		t.Fatal("program not updated")
	}

	// A companion that fails its self-test: the program is updated, the companion keeps its version, the error
	// says so.
	f = newFixture(t)
	nm = filepath.Join(filepath.Dir(f.exe), "symbolon-nm")
	if err := os.WriteFile(nm, []byte("symbolon-nm 1.0.0\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	f.cfg.Companions = []Companion{{Asset: nmAsset, Program: "symbolon-nm", Path: "symbolon-nm"}}
	f.selfTest = func(path string) (string, error) {
		b, err := os.ReadFile(path)
		if strings.Contains(path, "symbolon-nm.update-") {
			return "crashed", err // the downloaded companion
		}
		return string(b), err
	}
	u, st = f.check(t)
	err := u.Apply(context.Background(), st, f.exe)
	if !errors.Is(err, ErrSelfTest) || !strings.Contains(err.Error(), "was not updated") {
		t.Fatal(err)
	}
	if content(t, f.exe) != string(binary("1.1.0")) || content(t, nm) != "symbolon-nm 1.0.0\n" {
		t.Fatal("wrong state after a failed companion")
	}
}

// TestCompanionTargets: a companion behind a symlink is replaced where the link points and the link stays; one the
// user cannot write, one of a package manager, one newer than the release, a development build and one that does
// not answer are left as they are, without an error (UP-13).
func TestCompanionTargets(t *testing.T) {
	f := newFixture(t)
	write := func(p, version string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(version), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	real := filepath.Join(t.TempDir(), "symbolon-nm")
	write(real, "symbolon-nm 1.0.0\n")
	link := filepath.Join(t.TempDir(), "symbolon-nm")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	roDir := t.TempDir()
	ro := filepath.Join(roDir, "symbolon-nm")
	write(ro, "symbolon-nm 1.0.0\n")
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
	kept := map[string]string{ro: "symbolon-nm 1.0.0\n"}
	for _, v := range []string{"symbolon-nm 1.2.0\n", "symbolon-nm 1.1.0\n", "symbolon-nm dev\n", "other 1.0.0\n"} {
		p := filepath.Join(t.TempDir(), "symbolon-nm")
		write(p, v)
		kept[p] = v
	}
	f.cfg.Companions = []Companion{{Asset: nmAsset, Program: "symbolon-nm", Path: link},
		{Asset: nmAsset, Program: "symbolon-nm", Path: real}} // the same file again
	for p := range kept {
		f.cfg.Companions = append(f.cfg.Companions, Companion{Asset: nmAsset, Program: "symbolon-nm", Path: p})
	}
	broken := filepath.Join(t.TempDir(), "symbolon-nm")
	write(broken, "symbolon-nm 1.0.0\n")
	f.cfg.Companions = append(f.cfg.Companions, Companion{Asset: nmAsset, Program: "symbolon-nm", Path: broken})
	f.selfTest = func(path string) (string, error) {
		if path == broken {
			return "", errors.New("does not start")
		}
		b, err := os.ReadFile(path)
		return string(b), err
	}
	u, st := f.check(t)
	if err := u.Apply(context.Background(), st, f.exe); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the symlink was replaced: %v %v", fi, err)
	}
	if got := content(t, real); got != "symbolon-nm 1.1.0\n" {
		t.Fatalf("target of the symlink: %q", got)
	}
	if got := content(t, real+".previous"); got != "symbolon-nm 1.0.0\n" {
		t.Fatalf("previous: %q", got)
	}
	for p, v := range kept {
		if got := content(t, p); got != v {
			t.Fatalf("%s replaced: %q", p, got)
		}
	}
	if content(t, broken) != "symbolon-nm 1.0.0\n" {
		t.Fatal("a companion that does not answer was replaced")
	}
}

func TestPackageManaged(t *testing.T) {
	for p, want := range map[string]bool{"/usr/bin/symbolon-nm": true, "/usr/lib/symbolon/symbolon-nm": true,
		"/usr/local/bin/symbolon-nm": false, "/nix/store/x/bin/symbolon-nm": true, "/snap/symbolon/1/symbolon-nm": true,
		"/var/lib/flatpak/app/x": true, "/app/bin/symbolon-nm": true, "/gnu/store/x": true,
		"/home/u/.local/bin/symbolon-nm": false, "/opt/symbolon/symbolon-nm": false} {
		if packageManaged(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
	if replaceable("/usr/bin/true") || replaceable("/nonexistent/x") {
		t.Fatal("replaceable")
	}
}

// TestApplySHA3: targets that also list SHA3-256 install, and a download is checked against it as well.
func TestApplySHA3(t *testing.T) {
	for _, broken := range []bool{false, true} {
		f := newFixture(t)
		f.repo.SHA3 = true
		f.repo.AddRelease("1.2.0", map[string][]byte{asset: binary("1.2.0")})
		f.repo.Publish()
		u, st := f.check(t)
		if !st.release.Asset.HasSHA3 || st.release.Version.String() != "1.2.0" {
			t.Fatalf("release %+v", st.release)
		}
		// Only the SHA3-256 differs: the SHA-256 still matches the target and SHA256SUMS.
		if broken {
			st.release.Asset.SHA3[0] ^= 1
		}
		err := u.Apply(context.Background(), st, f.exe)
		want, wantErr := string(binary("1.2.0")), error(nil)
		if broken {
			want, wantErr = string(binary("1.0.0")), tuf.ErrTarget
		}
		if !errors.Is(err, wantErr) {
			t.Fatalf("broken %v: %v", broken, err)
		}
		if got := content(t, f.exe); got != want {
			t.Fatalf("broken %v: installed %q", broken, got)
		}
	}
}
