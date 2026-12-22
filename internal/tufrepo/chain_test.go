package tufrepo_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
	"github.com/WayneNani/symbolon/internal/tuftest"
)

// edit parses the metadata file at p, changes it and writes it signed by keys (none: unsigned).
func edit(t *testing.T, p, role string, change func(*tuf.Signed), keys ...*tuftest.Key) {
	t.Helper()
	s, _, err := tuf.ParseUnverified(mustRead(t, p), role)
	if err != nil {
		t.Fatal(err)
	}
	change(s)
	file := tufrepo.Unsigned(s)
	for _, k := range keys {
		if file, err = tufrepo.Sign(context.Background(), file, role, k, []tuf.Key{k.TUFKey()}); err != nil {
			t.Fatal(err)
		}
	}
	write(t, p, file)
}

// builders are the calls that build on the committed files.
func builders(repo tufrepo.Repo) map[string]func() error {
	return map[string]func() error{
		"latest root":  func() error { _, err := repo.LatestRoot(); return err },
		"newest":       func() error { _, err := repo.NewestSigned(); return err },
		"targets":      func() error { _, err := repo.WriteTargets(t0, nil); return err },
		"root":         func() error { _, err := repo.WriteRoot(tufrepo.RootSpec{}); return err },
		"allowed keys": func() error { _, err := repo.AllowedKeys("", tuf.RoleTargets, nil); return err },
	}
}

// TestRootChain (UP-17): every root must follow from the built-in one before anything is built on it.
func TestRootChain(t *testing.T) {
	stranger := tuftest.NewKey()
	for name, tc := range map[string]struct {
		change func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo)
		want   error
	}{
		"another repository": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) {
			o := tuftest.New(t, t0)
			o.WriteRoot(o.Root[0], o.Root[1])
			write(t, repo.Path(1, tuf.RoleRoot), o.RootFile(1))
			write(t, repo.Path(2, tuf.RoleRoot), o.RootFile(2))
		}, tufrepo.ErrUntrusted},
		"root 2 not signed by root 1": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) {
			o := tuftest.New(t, t0)
			o.WriteRoot(o.Root[0], o.Root[1])
			write(t, repo.Path(2, tuf.RoleRoot), o.RootFile(2))
		}, tufrepo.ErrUntrusted},
		"root 2 with one signature": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) {
			edit(t, repo.Path(2, tuf.RoleRoot), tuf.RoleRoot, func(*tuf.Signed) {}, r.Root[0])
		}, tuf.ErrSignature},
		"root 2 changed": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) {
			edit(t, repo.Path(2, tuf.RoleRoot), tuf.RoleRoot, func(s *tuf.Signed) {
				k := stranger.TUFKey()
				s.Keys[k.ID()] = k
				s.Roles[tuf.RoleTargets] = tuf.Role{KeyIDs: []string{k.ID()}, Threshold: 1}
			}, stranger)
		}, tuf.ErrSignature},
		"root 2 with version 3": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) {
			edit(t, repo.Path(2, tuf.RoleRoot), tuf.RoleRoot, func(s *tuf.Signed) { s.Version = 3 }, r.Root[0], r.Root[1])
		}, tufrepo.ErrUntrusted},
		"root 2 malformed": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) {
			write(t, repo.Path(2, tuf.RoleRoot), []byte("{}"))
		}, tuf.ErrFormat},
		"built-in root newer than the directory": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) {
			repo.Trusted = r.RootFile(2)
			if err := os.Remove(repo.Path(2, tuf.RoleRoot)); err != nil {
				t.Fatal(err)
			}
		}, tufrepo.ErrUntrusted},
		"no built-in root": {func(t *testing.T, r *tuftest.Repo, repo *tufrepo.Repo) { repo.Trusted = nil },
			tufrepo.ErrUntrusted},
	} {
		r := tuftest.New(t, t0)
		r.WriteRoot(r.Root[0], r.Root[1])
		repo := tufrepo.Repo{Dir: r.Dir, Trusted: r.RootFile(1)}
		if root, err := repo.LatestRoot(); err != nil || root.Version != 2 {
			t.Fatal(root, err)
		}
		tc.change(t, r, &repo)
		for call, f := range builders(repo) {
			if err := f(); !errors.Is(err, tc.want) || !errors.Is(err, tufrepo.ErrUntrusted) {
				t.Errorf("%s, %s: %v", name, call, err)
			}
		}
	}
	// The built-in root may be a later one of the chain; the earlier ones still have to lead to it.
	r := tuftest.New(t, t0)
	r.WriteRoot(r.Root[0], r.Root[1])
	repo := tufrepo.Repo{Dir: r.Dir, Trusted: r.RootFile(2)}
	if root, err := repo.LatestRoot(); err != nil || root.Version != 2 {
		t.Fatal(root, err)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(repo.Path(1, tuf.RoleRoot), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.LatestRoot(); !errors.Is(err, os.ErrPermission) {
			t.Fatal(err)
		}
	}
}

// TestPreviousTargets (UP-17): renew, release and sign build only on targets a trusted root signed; entries added to
// a committed version without a signature do not reach the next one.
func TestPreviousTargets(t *testing.T) {
	inject := func(s *tuf.Signed) { s.Targets["v99.0.0/symbolon_linux_amd64"] = tufrepo.FileInfo([]byte("x"), false) }
	for name, change := range map[string]func(t *testing.T, r *tuftest.Repo, p string){
		"entry added, unsigned": func(t *testing.T, _ *tuftest.Repo, p string) { edit(t, p, tuf.RoleTargets, inject) },
		"entry added, old signature": func(t *testing.T, _ *tuftest.Repo, p string) {
			b := mustRead(t, p)
			write(t, p, []byte(strings.Replace(string(b), "v1.0.0/a", "v9.0.0/a", 1)))
		},
		"entry added, another key": func(t *testing.T, r *tuftest.Repo, p string) { edit(t, p, tuf.RoleTargets, inject, r.Release) },
		"another version": func(t *testing.T, r *tuftest.Repo, p string) {
			edit(t, p, tuf.RoleTargets, func(s *tuf.Signed) { s.Version = 7 }, r.Targets[0])
		},
	} {
		r := tuftest.New(t, t0)
		r.AddRelease("1.0.0", map[string][]byte{"a": []byte("x")})
		repo := tufrepo.Repo{Dir: r.Dir, Trusted: r.RootFile(1)}
		if s, err := repo.NewestSigned(); err != nil || s.Version != 2 || len(s.Targets) != 3 {
			t.Fatal(s, err)
		}
		change(t, r, repo.Path(2, tuf.RoleTargets))
		if _, err := repo.NewestSigned(); !errors.Is(err, tufrepo.ErrUntrusted) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := repo.WriteTargets(t0, nil); !errors.Is(err, tufrepo.ErrUntrusted) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(repo.Path(3, tuf.RoleTargets)); err == nil {
			t.Errorf("%s: version 3 written", name)
		}
	}
	// A repository without targets has no newest one.
	r := tuftest.New(t, t0)
	repo := tufrepo.Repo{Dir: r.Dir, Trusted: r.RootFile(1)}
	if err := os.Remove(repo.Path(1, tuf.RoleTargets)); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.NewestSigned(); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	if _, _, err := repo.SignedTargets(1); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	write(t, repo.Path(2, tuf.RoleTargets), nil) // a gap
	if _, err := repo.NewestSigned(); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	write(t, repo.Path(3, tuf.RoleRoot), nil)
	if _, _, err := repo.SignedTargets(1); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
}

// TestSignShowsChanges (UP-17): sign prints what the new version changes against the verified version before it, and
// signs nothing when that one does not verify.
func TestSignShowsChanges(t *testing.T) {
	r := tuftest.New(t, t0)
	r.AddRelease("1.0.0", map[string][]byte{"a": []byte("a"), "b": []byte("b")})
	repo := tufrepo.Repo{Dir: r.Dir, Trusted: r.RootFile(1)}
	targets := func(string) tufrepo.Signer { return r.Targets[0] }
	root := func(string) tufrepo.Signer { return r.Root[0] }

	p, err := repo.WriteTargets(t0.Add(48*time.Hour), map[string]tuf.TargetFile{
		"v1.1.0/a": tufrepo.FileInfo([]byte("a2"), false), "v1.1.0/b": tufrepo.FileInfo([]byte("b2"), false)})
	if err != nil {
		t.Fatal(err)
	}
	out := mustRun(t, t0, targets, "sign", "-dir", r.Dir, "-key", "k", p)
	want := "3.targets.json against version 2:\n  expires " + t0.Add(48*time.Hour).Format(tuf.ExpiresLayout) + " (before: " +
		t0.Add(r.TargetsTTL).Format(tuf.ExpiresLayout) + ")\n  added v1.1.0: 2 files: a b\n  unchanged: 4 targets\n"
	if !strings.HasPrefix(out, want) || strings.Contains(out, "WARNING") {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
	// Removed and changed entries, which no command writes, stand out.
	edit(t, p, tuf.RoleTargets, func(s *tuf.Signed) {
		delete(s.Targets, "v1.0.0/a")
		s.Targets["v1.0.0/b"] = tufrepo.FileInfo([]byte("c"), false)
	})
	out = mustRun(t, t0, targets, "sign", "-dir", r.Dir, "-key", "k", p)
	if !strings.Contains(out, "  CHANGED v1.0.0/b\n  REMOVED v1.0.0/a\n") || !strings.Contains(out, "unchanged: 2 targets") {
		t.Fatal(out)
	}
	// add-signature shows the same.
	s, _, _ := tuf.ParseUnverified(mustRead(t, p), tuf.RoleTargets)
	sig := p + ".sig"
	write(t, sig, r.Targets[1].Armored(tuf.NamespaceMetadata, s.Canonical()))
	if out = mustRun(t, t0, nil, "add-signature", "-dir", r.Dir, p, sig); !strings.Contains(out, "  REMOVED v1.0.0/a\n") {
		t.Fatal(out)
	}

	// A root: thresholds and keys.
	old := r.Targets[1]
	r.Targets[1] = tuftest.NewKey()
	r.WriteRoot(r.Root[1])
	root2 := repo.Path(2, tuf.RoleRoot)
	out = mustRun(t, t0, root, "sign", "-dir", r.Dir, "-key", "k", root2)
	for _, line := range []string{"2.root.json against version 1:\n",
		"  targets: threshold 1 (before: 1) of 2 keys (before: 2)\n    + key " + r.Targets[1].TUFKey().ID() + "  ssh SHA256:",
		"    - key " + old.TUFKey().ID() + "  ssh SHA256:", "  root: threshold 2 (before: 2) of 3 keys (before: 3)\n  snapshot:"} {
		if !strings.Contains(out, line) {
			t.Fatalf("missing %q in\n%s", line, out)
		}
	}
	// The first version is compared with nothing.
	if out = mustRun(t, t0, root, "sign", "-dir", r.Dir, "-key", "k", repo.Path(1, tuf.RoleRoot)); !strings.Contains(out,
		"1.root.json against nothing (the first version):\n") || strings.Count(out, "    + key ") != 8 {
		t.Fatal(out)
	}

	// The file name must fit the version in it.
	edit(t, p, tuf.RoleTargets, func(s *tuf.Signed) { s.Version = 9 })
	if code, _, errOut := run(t, t0, targets, "sign", "-dir", r.Dir, "-key", "k", p); code != 1 || !strings.Contains(errOut, "version 9") {
		t.Fatal(code, errOut)
	}
	write(t, p, []byte("{}"))
	if code, _, _ := run(t, t0, targets, "sign", "-dir", r.Dir, "-key", "k", p); code != 1 {
		t.Fatal(code)
	}
	// Nothing is signed on a version before it that does not verify.
	edit(t, repo.Path(2, tuf.RoleTargets), tuf.RoleTargets, func(*tuf.Signed) {})
	write(t, p, tufrepo.Unsigned(tufrepo.Targets(3, t0, nil)))
	if code, _, errOut := run(t, t0, targets, "sign", "-dir", r.Dir, "-key", "k", p); code != 1 || !strings.Contains(errOut, "targets 2") {
		t.Fatal(code, errOut)
	}
	if _, sigs, _ := tuf.ParseUnverified(mustRead(t, p), tuf.RoleTargets); len(sigs) != 0 {
		t.Fatal("signed")
	}
}

// TestTargetsKeyReplaced: after a rotation of the targets keys the version before is signed under an earlier root
// only. renew builds on it, sign says so and lists every target; symbolon-release waits for the renewal.
func TestTargetsKeyReplaced(t *testing.T) {
	r := tuftest.New(t, t0)
	r.AddRelease("1.0.0", map[string][]byte{"a": []byte("a")})
	r.Targets = []*tuftest.Key{tuftest.NewKey()}
	r.WriteRoot(r.Root[0], r.Root[1])
	repo := tufrepo.Repo{Dir: r.Dir, Trusted: r.RootFile(1)}
	if _, under, err := repo.SignedTargets(2); err != nil || under != 1 {
		t.Fatal(under, err)
	}
	if _, err := repo.NewestSigned(); !errors.Is(err, tufrepo.ErrUntrusted) || !strings.Contains(err.Error(), "renew") {
		t.Fatal(err)
	}
	sig := func(string) tufrepo.Signer { return r.Targets[0] }
	mustRun(t, t0, sig, "renew", "-dir", r.Dir, "-expires", "90d")
	out := mustRun(t, t0, sig, "sign", "-dir", r.Dir, "-key", "k", repo.Path(3, tuf.RoleTargets))
	if !strings.HasPrefix(out, "WARNING: 2.targets.json is signed only under root 1, not under the newest root 2.") ||
		!strings.Contains(out, "  added v1.0.0: 3 files: SHA256SUMS SHA256SUMS.sig a\n  unchanged: 0 targets\n") {
		t.Fatal(out)
	}
	if s, err := repo.NewestSigned(); err != nil || s.Version != 3 {
		t.Fatal(s, err)
	}
}
