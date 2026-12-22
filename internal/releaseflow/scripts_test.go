package releaseflow

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The scripts of the release run here with real files and, for podman and the like, with stand-ins.

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// script runs scripts/<name> of the repository in dir and returns stdout and stderr.
func script(t *testing.T, dir string, env []string, name string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), filepath.Join(repoRoot(t), "scripts", name), args...)
	var o, e bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, append(os.Environ(), env...), &o, &e
	err = cmd.Run()
	return o.String(), e.String(), err
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestArtifactScript: a job of release.yml uses only the files whose checksum the job that built them published.
func TestArtifactScript(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"a/x": "1", "a/sub/y": "2"})
	run := func(args ...string) (string, string, error) { return script(t, dir, nil, "artifact.sh", args...) }
	out, list, err := run("sum", "a")
	sum := strings.TrimSpace(out)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sum) || !strings.Contains(list, "  sub/y\n") {
		t.Fatal(out, list, err)
	}
	if _, stderr, err := run("check", "a", sum); err != nil {
		t.Fatal(stderr)
	}
	if named, _, err := run("sum", "a", "x", "sub/y"); err != nil || named != out {
		t.Fatal(named, err)
	}
	if one, _, err := run("sum", "a", "x"); err != nil || one == out {
		t.Fatal(one, err)
	}
	for name, change := range map[string]func(p string) error{
		"content":  func(p string) error { return os.WriteFile(filepath.Join(p, "x"), []byte("3"), 0o600) },
		"added":    func(p string) error { return os.WriteFile(filepath.Join(p, "z"), []byte("1"), 0o600) },
		"removed":  func(p string) error { return os.Remove(filepath.Join(p, "x")) },
		"renamed":  func(p string) error { return os.Rename(filepath.Join(p, "x"), filepath.Join(p, "w")) },
		"link":     func(p string) error { return os.Symlink("x", filepath.Join(p, "l")) },
		"odd name": func(p string) error { return os.WriteFile(filepath.Join(p, "n\nx"), nil, 0o600) },
		"all gone": os.RemoveAll,
	} {
		p := filepath.Join(dir, "b")
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
		writeFiles(t, dir, map[string]string{"b/x": "1", "b/sub/y": "2"})
		if _, stderr, err := run("check", "b", sum); err != nil {
			t.Fatal(stderr)
		}
		if err := change(p); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := run("check", "b", sum); err == nil || !strings.Contains(stderr, "artifact: ") {
			t.Errorf("%s: accepted: %s", name, stderr)
		}
	}
	// The other job published nothing (an output that does not exist is empty), or there is nothing to sum up.
	writeFiles(t, dir, map[string]string{"empty/sub/.keep": ""})
	if err := os.Remove(filepath.Join(dir, "empty/sub/.keep")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"check", "a", ""}, {"check", "a", "x"}, {"sum", "empty"}, {"sum", "a", "none"},
		{"sum", "a/x"}, {"sum"}, {"check", "a"}, {"take", "a", "b"}, {}} {
		if out, _, err := run(args...); err == nil || out != "" {
			t.Errorf("%q: %q", args, out)
		}
	}
	// take: exactly the expected names, nothing is replaced.
	writeFiles(t, dir, map[string]string{"sbom/p.json": "p", "sbom/q.json": "q", "to/program": "good"})
	if _, stderr, err := run("take", "sbom", "to", "q.json", "p.json"); err != nil {
		t.Fatal(stderr)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "to", "p.json")); err != nil || string(b) != "p" {
		t.Fatal(string(b), err)
	}
	if _, stderr, err := run("take", "sbom", "to", "p.json", "q.json"); err == nil || !strings.Contains(stderr, "exists") {
		t.Error(stderr)
	}
	writeFiles(t, dir, map[string]string{"sbom/program": "evil"})
	if _, stderr, err := run("take", "sbom", "to", "p.json", "q.json"); err == nil || !strings.Contains(stderr, "> program") {
		t.Error(stderr)
	}
	if _, stderr, err := run("take", "sbom", "to2", "p.json", "q.json", "program", "r.json"); err == nil ||
		!strings.Contains(stderr, "< r.json") {
		t.Error(stderr)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "to", "program")); err != nil || string(b) != "good" {
		t.Fatal(string(b), err)
	}
}

// TestReleaseWorkflowArtifacts: every job of release.yml compares every artifact it downloads with an output of the
// job that built it, before it runs anything else.
func TestReleaseWorkflowArtifacts(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, jobs, ok := strings.Cut(string(b), "\njobs:\n")
	if !ok {
		t.Fatal("no jobs")
	}
	download := regexp.MustCompile(`(?m)^          (name|pattern|path): (.+)$`)
	downloads := 0
	for _, body := range regexp.MustCompile(`(?m)^  [a-z-]+:$`).Split(jobs, -1) {
		steps := strings.Split(body, "\n      - ")
		var paths []string
		for _, s := range steps {
			switch {
			case strings.HasPrefix(s, "uses: actions/download-artifact@"):
				m := download.FindAllStringSubmatch(s, -1)
				if len(m) != 2 || m[0][1] != "name" || m[1][1] != "path" {
					t.Errorf("a download without exactly name and path:\n%s", s)
					continue
				}
				downloads++
				path := m[1][2]
				if path == "${{ runner.temp }}/share" {
					path = `"$RUNNER_TEMP/share"`
				}
				paths = append(paths, path)
			case len(paths) > 0:
				// The step after the last download.
				env := regexp.MustCompile(`(?m)^          ([A-Z_]+): \$\{\{ needs\.[a-z]+\.outputs\.(sum|a|b) \}\}$`).FindAllStringSubmatch(s, -1)
				for _, p := range paths {
					found := false
					for _, e := range env {
						found = found || strings.Contains(s+"\n", "scripts/artifact.sh check "+p+` "$`+e[1]+"\"\n")
					}
					if !found {
						t.Errorf("%s is not compared right after the downloads", p)
					}
				}
				paths = nil
			}
		}
		if len(paths) > 0 {
			t.Errorf("%q are not compared", paths)
		}
	}
	if downloads != 16 {
		t.Errorf("%d downloads found", downloads)
	}
}

// TestPackageNames: the names the job sign expects are those that packages.sh build makes.
func TestPackageNames(t *testing.T) {
	out, stderr, err := script(t, t.TempDir(), []string{"SYMBOLON_VERSION=1.2.3"}, "packages.sh", "names")
	if err != nil {
		t.Fatal(stderr)
	}
	want := `symbolon_1.2.3_amd64.deb
symbolon-1.2.3.x86_64.rpm
symbolon-server_1.2.3_amd64.deb
symbolon-server-1.2.3.x86_64.rpm
symbolon_1.2.3_arm64.deb
symbolon-1.2.3.aarch64.rpm
symbolon-server_1.2.3_arm64.deb
symbolon-server-1.2.3.aarch64.rpm
symbolon-desktop_1.2.3_amd64.deb
symbolon-desktop-1.2.3.x86_64.rpm
`
	if out != want {
		t.Error(out)
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"out/desktop/symbolon-desktop": "x GLIBC_2.34 GLIBC_2.4 x",
		"nfpm": "#!/bin/sh\nfor a; do last=$a; done\necho \"$PKG_ARCH $BIN_DIR $GLIBC_MIN\" > \"$last\"\n"})
	if err := os.Chmod(filepath.Join(dir, "nfpm"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"SYMBOLON_VERSION=1.2.3", "SOURCE_DATE_EPOCH=1", "NFPM=" + filepath.Join(dir, "nfpm")}
	if _, stderr, err := script(t, dir, env, "packages.sh", "build", "pk"); err != nil {
		t.Fatal(stderr)
	}
	if _, stderr, err := script(t, dir, nil, "artifact.sh", append([]string{"take", "pk", t.TempDir()},
		strings.Fields(want)...)...); err != nil {
		t.Error(stderr)
	}
	if _, _, err := script(t, dir, append(env, "NFPM=false"), "packages.sh", "build", "pk"); err == nil {
		t.Error("a failing nfpm is ignored")
	}
}
