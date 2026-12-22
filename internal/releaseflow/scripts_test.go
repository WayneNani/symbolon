package releaseflow

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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

func command(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir = dir
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %q: %v\n%s", name, args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func program(t *testing.T, dir, name, content string) {
	t.Helper()
	writeFiles(t, dir, map[string]string{name: content})
	if err := os.Chmod(filepath.Join(dir, name), 0o700); err != nil {
		t.Fatal(err)
	}
}

func needs(t *testing.T, programs ...string) {
	t.Helper()
	for _, p := range programs {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs ", p)
		}
	}
}

// TestPackageSignature: without the key for package signatures a package must be the local build byte for byte; with
// it, the build plus a signature that verifies.
func TestPackageSignature(t *testing.T) {
	needs(t, "ar", "gpg")
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"debian-binary": "2.0\n", "control.tar.gz": "control", "data.tar.gz": "data"})
	command(t, dir, "ar", "rcD", "a.deb", "debian-binary", "control.tar.gz", "data.tar.gz")
	sign := func(user, home string) {
		g := func(args ...string) {
			command(t, dir, "gpg", append([]string{"--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		}
		home = filepath.Join(dir, home)
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		g("--quick-gen-key", user+" <"+user+"@example.org>", "ed25519", "sign", "never")
		g("--armor", "--output", user+".asc", "--export", user)
		command(t, dir, "sh", "-c", "cat debian-binary control.tar.gz data.tar.gz > content")
		g("--armor", "--output", "_gpgorigin", "--detach-sign", "content")
		command(t, dir, "cp", "a.deb", user+".deb")
		command(t, dir, "ar", "qD", user+".deb", "_gpgorigin")
		if err := os.Remove(filepath.Join(dir, "_gpgorigin")); err != nil {
			t.Fatal(err)
		}
		command(t, dir, "gpgconf", "--homedir", home, "--kill", "all")
	}
	sign("owner", "h1")
	sign("other", "h2")
	command(t, dir, "sh", "-c", "cp owner.deb trailing.deb; printf 'xx' >> trailing.deb; "+
		"cp a.deb changed.deb; printf 'X' | dd of=changed.deb bs=1 seek=70 conv=notrunc 2>/dev/null; "+
		"cp a.deb junk.deb; echo junk > _gpgorigin; ar qD junk.deb _gpgorigin")
	for _, tc := range []struct{ pkg, key, msg string }{
		{"a.deb", "none.asc", ""},
		{"a.deb", "owner.asc", ""}, // the key is checked in, the secret not set yet
		{"owner.deb", "owner.asc", ""},
		{"owner.deb", "none.asc", "there is no key"},
		{"other.deb", "owner.asc", "does not verify"},
		{"junk.deb", "owner.asc", "does not verify"},
		{"changed.deb", "owner.asc", "not the local build"},
		{"trailing.deb", "owner.asc", "not the local build"},
		{"missing.deb", "owner.asc", "not the local build"},
	} {
		_, stderr, err := script(t, dir, nil, "packages.sh", "verify", tc.pkg, "a.deb", tc.key)
		if (err == nil) != (tc.msg == "") || !strings.Contains(stderr, tc.msg) {
			t.Errorf("%s with %s: %v %s", tc.pkg, tc.key, err, stderr)
		}
	}
	if _, _, err := script(t, dir, nil, "packages.sh", "verify", "a.deb", "a.deb"); err == nil {
		t.Error("accepted without a key argument")
	}

	// An rpm: lead, signature header (here without entries but with 8 bytes of data) and the rest. rpmkeys is a
	// stand-in: it reports success for an unsigned package too.
	rpm := func(sig, body string) string {
		return strings.Repeat("L", 96) + "\x8e\xad\xe8\x01\x00\x00\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x08" + sig + body
	}
	writeFiles(t, dir, map[string]string{"a.rpm": rpm("00000000", "body"), "s.rpm": rpm("11111111", "body"),
		"c.rpm": rpm("11111111", "bodx")})
	program(t, dir, "bin/rpmkeys", `#!/bin/sh
case "$*" in *--import*) exit 0 ;; esac
for a; do last=$a; done
[ "$LC_ALL" = C ] || RPM_SAYS="translated"
echo "$last: $RPM_SAYS"
[ "$RPM_SAYS" != "digests SIGNATURES NOT OK" ]
`)
	path := "PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH")
	for _, tc := range []struct {
		pkg, says string
		ok        bool
	}{
		{"a.rpm", "digests OK", true}, {"s.rpm", "digests signatures OK", true}, {"s.rpm", "digests OK", false},
		{"s.rpm", "digests SIGNATURES NOT OK", false}, {"c.rpm", "digests signatures OK", false},
	} {
		_, stderr, err := script(t, dir, []string{path, "RPM_SAYS=" + tc.says}, "packages.sh", "verify", tc.pkg, "a.rpm", "owner.asc")
		if (err == nil) != tc.ok {
			t.Errorf("%s, %s: %v %s", tc.pkg, tc.says, err, stderr)
		}
	}
}

// taggedRepo is a git repository with the scripts and the files the release checks read, tagged v1.2.3.
func taggedRepo(t *testing.T, scripts ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, s := range scripts {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", s))
		if err != nil {
			t.Fatal(err)
		}
		program(t, dir, "scripts/"+s, string(b))
	}
	digest := "@sha256:" + strings.Repeat("a", 64)
	writeFiles(t, dir, map[string]string{
		".gitignore": "/out/\n/bin/\n/log\n/fixture/\n",
		"Makefile":   "RELEASE_PKGS := cmd/a\nRELEASE_ARCHS := amd64 arm64\nNFPM_VERSION ?= v2.0.0\n",
		"server/deploy/Containerfile": "FROM docker.io/library/golang:1" + digest + " AS build\n" +
			"FROM docker.io/library/node:24.0.0-slim" + digest + " AS share\nFROM gcr.io/distroless/static:nonroot" + digest + "\n",
		"cmd/a/main.go":    "package main\n",
		"share/SHA256SUMS": shaHex("page") + "  index.html\n",
	})
	command(t, dir, "git", "init", "-q")
	command(t, dir, "git", "add", "-A")
	command(t, dir, "git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x")
	command(t, dir, "git", "tag", "v1.2.3")
	return dir
}

func shaHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// runIn runs scripts/<name> of dir itself.
func runIn(t *testing.T, dir string, env []string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), filepath.Join(dir, "scripts", name), args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

// TestRebuildParts: npm and nfpm run in containers that get copies only: no mount, nothing of the environment.
func TestRebuildParts(t *testing.T) {
	needs(t, "git")
	dir := taggedRepo(t, "rebuild.sh")
	writeFiles(t, dir, map[string]string{"out/release/linux_amd64/a": "A", "out/release/linux_arm64/a": "B",
		"out/desktop/symbolon-desktop": "D"})
	program(t, dir, "bin/podman", `#!/bin/sh
echo "podman $*" >> "$LOG"
case "$1" in
  create) echo "c$(grep -c '^podman create' "$LOG")" ;;
  cp) case "$2" in
      *:/tmp/out/.)
        mkdir -p "$3/extension" "$3/packages" "$3/share"
        case "$2" in
          c1:*) echo c > "$3/extension/symbolon-chromium.zip"; echo f > "$3/extension/symbolon-firefox.zip"; echo x > "$3/share/x" ;;
          c2:*) echo d > "$3/packages/a.deb"; echo r > "$3/packages/a.rpm" ;;
        esac ;;
      *) (cd "$2" && find . -type f | sort) >> "$LOG" ;;
    esac ;;
  inspect) echo "${EXIT:-0}" ;;
esac
`)
	log := filepath.Join(dir, "log")
	env := []string{"PODMAN=" + filepath.Join(dir, "bin/podman"), "LOG=" + log, "GH_TOKEN=secret-token"}
	out, err := runIn(t, dir, env, "rebuild.sh", "--parts", "out/parts", "v1.2.3")
	if err != nil {
		t.Fatal(out)
	}
	if got := command(t, dir, "ls", "out/parts"); got != "a.deb\na.rpm\nsymbolon-chromium.zip\nsymbolon-firefox.zip" {
		t.Error(got)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(b)
	if strings.Count(calls, "podman create ") != 2 || strings.Count(calls, "podman start ") != 2 ||
		!strings.Contains(calls, "./pkg/bin/linux_arm64/a\n") || !strings.Contains(calls, "./pkg/symbolon-desktop\n") {
		t.Error(calls)
	}
	for _, not := range []string{" -v ", "--volume", "--mount", "--privileged", "secret-token", "GH_TOKEN", os.Getenv("HOME") + "/.ssh"} {
		if strings.Contains(calls, not) {
			t.Errorf("podman gets %s:\n%s", not, calls)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "out", "rebuild.*")); len(left) > 0 {
		t.Error(left)
	}
	for _, args := range [][]string{{"--parts", "out/parts"}, {"--parts"}, {"--parts", ""}, {"--parts", "x", "--twice", "v1.2.3"}} {
		if out, err := runIn(t, dir, env, "rebuild.sh", args...); err == nil || !strings.Contains(out, "usage: ") {
			t.Errorf("%q: %s", args, out)
		}
	}
	if out, err := runIn(t, dir, append(env, "EXIT=1"), "rebuild.sh", "--parts", "out/parts2", "v1.2.3"); err == nil {
		t.Error(out)
	}
}

// TestReleaseVerify: the owner's check of the draft with stand-ins for GitHub, the builds and the image.
func TestReleaseVerify(t *testing.T) {
	needs(t, "git", "ar")
	names := []string{"symbolon-desktop.flatpak", "symbolon-hid.flatpak", "symbolon-chromium.zip", "symbolon-firefox.zip",
		"symbolon-desktop_linux_amd64", "symbolon-desktop_linux_amd64.spdx.json", "symbolon-server-image_linux_amd64.spdx.json",
		"symbolon-server-image_linux_arm64.spdx.json", "symbolon_linux_amd64", "symbolon_linux_amd64.spdx.json",
		"symbolon_linux_arm64", "symbolon_linux_arm64.spdx.json"}
	packages, _, err := script(t, t.TempDir(), []string{"SYMBOLON_VERSION=1.2.3"}, "packages.sh", "names")
	if err != nil {
		t.Fatal(err)
	}
	names = append(names, strings.Fields(packages)...)
	for name, tc := range map[string]struct {
		change func(files map[string]string)
		extra  map[string]string // in the draft, not in SHA256SUMS
		msg    string
	}{
		"good":              {},
		"signed by another": {extra: map[string]string{"SHA256SUMS.sig": "s", "SHA256SUMS.sigs": "s"}},
		"unlisted asset":    {extra: map[string]string{"SHA256SUMS.sigs2": "s"}, msg: "+SHA256SUMS.sigs2"},
		"other package": {change: func(f map[string]string) { f["symbolon_1.2.3_arm64.deb"] = "evil" },
			msg: "MISMATCH: symbolon_1.2.3_arm64.deb"},
		"other extension": {change: func(f map[string]string) { f["symbolon-firefox.zip"] = "evil" }, msg: "MISMATCH: the local build of symbolon-firefox.zip"},
		"no package":      {change: func(f map[string]string) { delete(f, "symbolon_1.2.3_arm64.deb") }, msg: "-symbolon_1.2.3_arm64.deb"},
		"one more listed": {change: func(f map[string]string) { f["x.deb"] = "x" }, msg: "+x.deb"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := taggedRepo(t, "release-verify.sh", "packages.sh")
			files := map[string]string{"symbolon-server-image.txt": "ghcr.io/o/r/symbolon-server@sha256:" + strings.Repeat("b", 64) + "\n"}
			for _, n := range names {
				files[n] = n
			}
			if tc.change != nil {
				tc.change(files)
			}
			var sums strings.Builder
			for n, c := range files {
				sums.WriteString(shaHex(c) + "  " + n + "\n")
			}
			files["SHA256SUMS"], files["SHA256SUMS.sigstore.json"] = sums.String(), "{}"
			for n, c := range tc.extra {
				files[n] = c
			}
			for n, c := range files {
				writeFiles(t, dir, map[string]string{"fixture/" + n: c})
			}
			token := `[ -z "$GH_TOKEN$GITHUB_TOKEN" ] || { echo "a build sees the token"; exit 1; }` + "\n"
			program(t, dir, "bin/gh", "#!/bin/sh\ncase \"$1\" in repo) echo O/r ;; release) cp fixture/* \"$7\" ;; esac\n")
			program(t, dir, "bin/cosign", "#!/bin/sh\n"+token)
			program(t, dir, "bin/make", "#!/bin/sh\n"+token+`case "$1" in
  release-binaries) for a in amd64 arm64; do mkdir -p out/release/linux_$a; printf symbolon_linux_$a > out/release/linux_$a/symbolon; done ;;
  desktop) mkdir -p out/desktop; printf symbolon-desktop_linux_amd64 > out/desktop/symbolon-desktop ;;
  flatpak) mkdir -p out/flatpak; for b in desktop hid; do printf symbolon-$b.flatpak > out/flatpak/symbolon-$b.flatpak; done ;;
  *) echo "make $1 on the signing machine"; exit 1 ;;
esac
`)
			for _, n := range []string{"node", "npm", "nfpm"} {
				program(t, dir, "bin/"+n, "#!/bin/sh\necho \"$0 runs on the signing machine\"; exit 1\n")
			}
			program(t, dir, "scripts/image-verify.sh", "#!/bin/sh\n"+token)
			program(t, dir, "scripts/rebuild.sh", "#!/bin/sh\n"+token+`[ "$1 $3" = "--parts v1.2.3" ] || exit 1
mkdir -p "$2"
for n in symbolon-chromium.zip symbolon-firefox.zip $(SYMBOLON_VERSION=1.2.3 scripts/packages.sh names); do printf "$n" > "$2/$n"; done
`)
			command(t, dir, "git", "add", "-A")
			command(t, dir, "git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "y")
			command(t, dir, "git", "tag", "-f", "v1.2.3")
			out, err := runIn(t, dir, []string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH"), "GH_TOKEN=x",
				"GITHUB_TOKEN=y"}, "release-verify.sh", "v1.2.3")
			if (err == nil) != (tc.msg == "") || !strings.Contains(out, tc.msg) ||
				strings.Contains(out, "Next (offline signature") != (tc.msg == "") {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
}

// tarOf writes a container export: directories (names with a trailing slash) and files, owned by root.
func tarOf(t *testing.T, path string, files map[string]string) {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, n := range slices.Sorted(maps.Keys(files)) {
		h := &tar.Header{Name: n, Mode: 0o755, Size: int64(len(files[n])), Typeflag: tar.TypeReg}
		if strings.HasSuffix(n, "/") {
			h.Typeflag = tar.TypeDir
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, filepath.Dir(path), map[string]string{filepath.Base(path): b.String()})
}

// TestImageVerify: the server image must have the base's configuration with exactly the known changes; podman is a
// stand-in that serves the configurations and file systems of the test.
func TestImageVerify(t *testing.T) {
	needs(t, "git", "jq", "tar")
	dir := taggedRepo(t, "image-verify.sh")
	commit := command(t, dir, "git", "rev-parse", "HEAD")
	command(t, dir, "git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "commit", "-q",
		"--allow-empty", "-m", "later")
	command(t, dir, "git", "tag", "v9.9.9") // on another commit
	command(t, dir, "git", "checkout", "-q", "v1.2.3")
	fx := filepath.Join(dir, "fixture")
	program(t, dir, "bin/podman", `#!/bin/sh
for a; do last=$a; done
case "$1" in
  manifest) echo '{"manifests":[{"platform":{"os":"linux","architecture":"amd64"}},{"platform":{"os":"linux","architecture":"arm64"}}]}' ;;
  pull) case "$last" in ghcr*) k=image ;; *) k=base ;; esac; cat "fixture/$k-${4#linux/}.id" ;;
  save) mkdir -p "$6/blobs/sha256"; cp "fixture/$last.json" "$6/blobs/sha256/$last" ;;
  create) echo "$last" ;;
  export) cp "fixture/$last.tar" "$3" ;;
esac
`)
	base := map[string]string{"etc/": "", "etc/passwd": "root"}
	image := map[string]string{"usr/": "", "usr/local/": "", "usr/local/bin/": "", "usr/share/": "", "usr/share/symbolon/": "",
		"usr/share/symbolon/share/": "", "usr/share/symbolon/share/index.html": "page"}
	maps.Copy(image, base)
	verify := func(t *testing.T, change func(c, config map[string]any)) (string, error) {
		t.Helper()
		if err := os.RemoveAll(fx); err != nil {
			t.Fatal(err)
		}
		for _, arch := range []string{"amd64", "arm64"} {
			fs := maps.Clone(image)
			for _, b := range []string{"symbolon-server", "symbolon-admin"} {
				fs["usr/local/bin/"+b] = b + arch
				writeFiles(t, dir, map[string]string{"out/release/linux_" + arch + "/" + b: b + arch})
			}
			bc := map[string]any{"architecture": arch, "os": "linux", "created": "1970-01-01T00:00:00Z",
				"config":  map[string]any{"Env": []any{"PATH=/bin"}, "User": "65532", "WorkingDir": "/home/nonroot", "Cmd": nil},
				"history": []any{map[string]any{"created_by": "base"}}, "rootfs": map[string]any{"type": "layers", "diff_ids": []any{"l1", "l2"}}}
			if arch == "arm64" {
				bc["variant"] = "v8"
			}
			config := map[string]any{"Env": []any{"PATH=/bin", "SYMBOLON_LISTEN_ADDR=0.0.0.0:8080"}, "User": "65532:65532",
				"WorkingDir": "/home/nonroot", "ExposedPorts": map[string]any{"8080/tcp": map[string]any{}},
				"Entrypoint": []any{"/usr/local/bin/symbolon-server"}, "Labels": map[string]any{
					"org.opencontainers.image.licenses": "Apache-2.0", "org.opencontainers.image.revision": commit,
					"org.opencontainers.image.source": "https://github.com/O/r", "org.opencontainers.image.version": "1.2.3"}}
			c := map[string]any{"architecture": arch, "os": "linux", "created": "2026-01-01T00:00:00Z", "config": config,
				"history": []any{}, "rootfs": map[string]any{"type": "layers", "diff_ids": []any{"l1", "l2", "l3", "l4"}}}
			if change != nil && arch == "arm64" {
				change(c, config)
			}
			for k, x := range map[string]struct {
				c  map[string]any
				fs map[string]string
			}{"base": {bc, base}, "image": {c, fs}} {
				b, err := json.Marshal(x.c)
				if err != nil {
					t.Fatal(err)
				}
				id := shaHex(string(b))
				writeFiles(t, fx, map[string]string{k + "-" + arch + ".id": id + "\n", id + ".json": string(b)})
				tarOf(t, filepath.Join(fx, id+".tar"), x.fs)
			}
		}
		return runIn(t, dir, []string{"PODMAN=" + filepath.Join(dir, "bin/podman")}, "image-verify.sh",
			"ghcr.io/o/r/symbolon-server@sha256:"+strings.Repeat("b", 64), "out/image")
	}
	if out, err := verify(t, nil); err != nil {
		t.Fatal(out)
	}
	if out, err := verify(t, func(c, config map[string]any) {
		c["variant"], config["Volumes"], config["Cmd"] = "v8", nil, nil
	}); err != nil {
		t.Fatal(out)
	}
	label := func(name, v string) func(c, config map[string]any) {
		return func(_, config map[string]any) {
			config["Labels"].(map[string]any)["org.opencontainers.image."+name] = v
		}
	}
	set := func(k string, v any) func(c, config map[string]any) {
		return func(_, config map[string]any) { config[k] = v }
	}
	top := func(k string, v any) func(c, config map[string]any) {
		return func(c, _ map[string]any) { c[k] = v }
	}
	for name, change := range map[string]func(c, config map[string]any){
		"health check": set("Healthcheck", map[string]any{"Test": []any{"CMD", "/x"}}), "stop signal": set("StopSignal", "SIGKILL"),
		"on build": set("OnBuild", []any{"RUN x"}), "volumes": set("Volumes", map[string]any{"/data": map[string]any{}}),
		"shell": set("Shell", []any{"/bin/sh"}), "cmd": set("Cmd", []any{"-debug"}), "unknown field": set("user", "0"),
		"user": set("User", "0"), "entrypoint": set("Entrypoint", []any{"/usr/local/bin/symbolon-admin"}),
		"working directory": set("WorkingDir", "/"), "no working directory": set("WorkingDir", nil),
		"ports":                set("ExposedPorts", map[string]any{"8080/tcp": map[string]any{}, "22/tcp": map[string]any{}}),
		"environment":          set("Env", []any{"PATH=/bin", "SYMBOLON_LISTEN_ADDR=0.0.0.0:8080", "SYMBOLON_X=1"}),
		"replaced environment": set("Env", []any{"PATH=/evil", "SYMBOLON_LISTEN_ADDR=0.0.0.0:8080"}),
		"unknown label":        label("title", "x"), "revision": label("revision", strings.Repeat("0", 40)),
		"source": label("source", "https://github.com/mallory/r"), "version without tag": label("version", "1.2.4"),
		"version of another commit": label("version", "9.9.9"), "odd version": label("version", "1.2.3^{commit}"),
		"licenses":              label("licenses", "x"),
		"unknown top-level key": top("container_config", map[string]any{}), "author": top("author", "x"), "variant": top("variant", "v9"),
		"os features": top("os.features", []any{"x"}), "one layer more": top("rootfs", map[string]any{"type": "layers",
			"diff_ids": []any{"l1", "l2", "l3", "l4", "l5"}}),
		"other base":   top("rootfs", map[string]any{"type": "layers", "diff_ids": []any{"l1", "lx", "l3", "l4"}}),
		"architecture": top("architecture", "arm"),
	} {
		out, err := verify(t, change)
		if err == nil || !strings.Contains(out, "MISMATCH: linux/arm64: the configuration") || !strings.Contains(out, "is NOT the image") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if strings.Contains(out, "MISMATCH: linux/amd64") {
			t.Errorf("%s: %s", name, out)
		}
	}
	// podman hands out something else than the configuration with this ID.
	program(t, dir, "bin/podman2", "#!/bin/sh\n[ \"$1\" != save ] || { for a; do last=$a; done; "+
		"mkdir -p \"$6/blobs/sha256\"; echo '{}' > \"$6/blobs/sha256/$last\"; exit; }\nexec bin/podman \"$@\"\n")
	if out, err := runIn(t, dir, []string{"PODMAN=bin/podman2"}, "image-verify.sh",
		"ghcr.io/o/r/symbolon-server@sha256:"+strings.Repeat("b", 64), "out/image"); err == nil || !strings.Contains(out, "gave no configuration") {
		t.Error(out)
	}
}
