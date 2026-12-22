package main

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/internal/tuftest"
	"github.com/WayneNani/symbolon/internal/update"
	"github.com/WayneNani/symbolon/internal/version"
)

// updateWorld is a TUF repository with releases 1.0.0 and 1.1.0 behind a TLS mirror and an installed 1.0.0.
type updateWorld struct {
	repo *tuftest.Repo
	cfg  update.Config
	exe  string
	vars map[string]string
}

func newUpdateWorld(t *testing.T) *updateWorld {
	t.Helper()
	asset := "symbolon_linux_amd64"
	w := &updateWorld{repo: tuftest.New(t, time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)), vars: map[string]string{}}
	w.repo.AddRelease("1.0.0", map[string][]byte{asset: []byte("symbolon 1.0.0\n")})
	w.repo.AddRelease("1.1.0", map[string][]byte{asset: []byte("symbolon 1.1.0\n")})
	w.repo.Publish()
	srv := httptest.NewTLSServer(w.repo.Handler(nil))
	t.Cleanup(srv.Close)
	w.exe = filepath.Join(t.TempDir(), "symbolon")
	if err := os.WriteFile(w.exe, []byte("symbolon 1.0.0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	w.cfg = update.Config{MetadataURL: srv.URL + "/metadata/", TargetsURL: srv.URL + "/releases/",
		Root: w.repo.RootFile(1), StateDir: t.TempDir(), Asset: asset, Program: "symbolon", Current: "1.0.0",
		HTTP: srv.Client(), Now: func() time.Time { return w.repo.Now }, Getenv: func(k string) string { return w.vars[k] },
		SelfTest: func(_ context.Context, p string) (string, error) {
			b, err := os.ReadFile(p)
			return string(b), err
		}}
	return w
}

func (w *updateWorld) run(stdin string, args ...string) result {
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	cfg := w.cfg
	e := &env{stdin: strings.NewReader(stdin), stdout: out, stderr: errb, getenv: func(k string) string { return w.vars[k] },
		now: time.Now, updates: &cfg, executable: func() (string, error) { return w.exe, nil }}
	code := run(context.Background(), args, e)
	return result{out: out.String(), err: errb.String(), code: code}
}

func TestVersionCommand(t *testing.T) {
	w := newUpdateWorld(t)
	for _, args := range [][]string{{"version"}, {"--version"}} {
		r := w.run("", args...)
		if r.code != 0 || r.out != "symbolon "+version.Version+"\n" {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	for _, args := range [][]string{{"version", "x"}, {"update"}, {"update", "frob"}, {"update", "check", "x"},
		{"update", "check", "--bogus"}, {"update", "apply", "--bogus"}, {"update", "apply", "x"}} {
		if r := w.run("", args...); r.code != 2 {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

func TestUpdateCheck(t *testing.T) {
	w := newUpdateWorld(t)
	r := w.run("", "update", "check")
	if r.code != 0 || !strings.Contains(r.out, "newest release: 1.1.0") || !strings.Contains(r.out, "an update is available") ||
		!strings.Contains(r.out, "verified: TUF root 1, ") || r.err != "" {
		t.Fatalf("%+v", r)
	}
	// Targets older than the monthly renewal allows (spec/16 UP-15): a warning, the check still succeeds.
	w.repo.Now = w.repo.Now.Add(w.repo.TargetsTTL - update.StaleTargets + time.Hour)
	w.repo.Publish()
	if r := w.run("", "update", "check"); r.code != 0 || !strings.Contains(r.err, "may be withholding newer releases") ||
		!strings.Contains(r.out, "an update is available") {
		t.Fatalf("%+v", r)
	}
	for cur, want := range map[string]string{"1.1.0": "up to date", "dev": "development build"} {
		w.cfg.Current = cur
		if r := w.run("", "update", "check"); r.code != 0 || !strings.Contains(r.out, want) {
			t.Fatalf("%s: %+v", cur, r)
		}
	}
	w.cfg.Asset = "symbolon_plan9_mips"
	if r := w.run("", "update", "check"); r.code != 0 || !strings.Contains(r.out, "none for this platform") {
		t.Fatalf("%+v", r)
	}
	// A mirror whose metadata has expired: the hint names the freeze.
	w.repo.Now = w.repo.Now.Add(30 * 24 * time.Hour)
	if r := w.run("", "update", "check"); r.code != 1 || !strings.Contains(r.err, "freeze") {
		t.Fatalf("%+v", r)
	}
	w.cfg.Root = []byte{}
	if r := w.run("", "update", "check"); r.code != 1 || !strings.Contains(r.err, "release builds") {
		t.Fatalf("%+v", r)
	}
}

// TestUpdateCheckOverdue (spec/16 UP-16): update check and update apply name a week without a successful check.
func TestUpdateCheckOverdue(t *testing.T) {
	w := newUpdateWorld(t)
	if r := w.run("", "update", "check"); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	since := w.repo.Now.UTC().Format(time.DateOnly)
	w.cfg.MetadataURL += "missing/"
	for d := range 8 {
		w.repo.Now = w.repo.Now.Add(24 * time.Hour)
		cmd := []string{"check", "apply"}[d%2]
		r := w.run("", "update", cmd)
		if warned := strings.Contains(r.err, "warning: No update check has succeeded since "+since); r.code != 1 || warned != (d >= 6) {
			t.Fatalf("day %d: %+v", d+1, r)
		}
	}
}

func TestUpdateApply(t *testing.T) {
	w := newUpdateWorld(t)
	// Declined, no answer (EOF), then accepted.
	for _, stdin := range []string{"n\n", ""} {
		if r := w.run(stdin, "update", "apply"); r.code != 0 || !strings.Contains(r.out, "not installed") {
			t.Fatalf("%q: %+v", stdin, r)
		}
	}
	r := w.run("Y\n", "update", "apply")
	if r.code != 0 || !strings.Contains(r.out, "installed symbolon 1.1.0") || !strings.Contains(r.err, "[y/N]") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(w.exe); string(b) != "symbolon 1.1.0\n" {
		t.Fatalf("binary %q", b)
	}
	// Up to date now: nothing to do, no question.
	w.cfg.Current = "1.1.0"
	if r := w.run("", "update", "apply"); r.code != 0 || !strings.Contains(r.out, "up to date") || r.err != "" {
		t.Fatalf("%+v", r)
	}
	// --yes does not ask; a Flatpak refuses.
	w.cfg.Current = "1.0.0"
	w.vars["FLATPAK_ID"] = "space.symbolon.Desktop"
	if r := w.run("", "update", "apply", "--yes"); r.code != 1 || !strings.Contains(r.err, "flatpak update") || strings.Contains(r.err, "[y/N]") {
		t.Fatalf("%+v", r)
	}
	// Errors of the check and of the executable's path.
	w.cfg.Root = []byte{}
	if r := w.run("", "update", "apply"); r.code != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestUpdateApplyErrors(t *testing.T) {
	w := newUpdateWorld(t)
	cfg := w.cfg
	boom := errors.New("no executable")
	e := &env{stdin: strings.NewReader("y\n"), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{},
		getenv: func(string) string { return "" }, updates: &cfg, executable: func() (string, error) { return "", boom }}
	if err := updateApply(context.Background(), e, false); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	// A read error of the answer (not EOF).
	e = &env{stdin: errReader{}, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{},
		getenv: func(string) string { return "" }, updates: &cfg, executable: func() (string, error) { return w.exe, nil }}
	if err := updateApply(context.Background(), e, false); err == nil {
		t.Fatal("read error ignored")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestUpdateConfig(t *testing.T) {
	cases := []struct {
		vars map[string]string
		dir  string
	}{
		{map[string]string{"XDG_STATE_HOME": "/s", "HOME": "/h"}, "/s/symbolon/update"},
		{map[string]string{"HOME": "/h"}, "/h/.local/state/symbolon/update"},
	}
	for _, c := range cases {
		e := &env{getenv: func(k string) string { return c.vars[k] }, now: time.Now}
		cfg, err := updateConfig(e)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.StateDir != c.dir || cfg.Program != "symbolon" || cfg.Current != version.Version ||
			!strings.HasPrefix(cfg.Asset, "symbolon_") {
			t.Fatalf("%+v", cfg)
		}
	}
	e := &env{getenv: func(string) string { return "" }}
	if _, err := updateConfig(e); err == nil {
		t.Fatal("no home accepted")
	}
	if r := run(context.Background(), []string{"update", "check"}, &env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{},
		getenv: func(string) string { return "" }}); r != 1 {
		t.Fatal(r)
	}
	// The default path of the executable is the resolved path of this test binary.
	p, err := (&env{}).exePath()
	if err != nil || !filepath.IsAbs(p) {
		t.Fatal(p, err)
	}
}
