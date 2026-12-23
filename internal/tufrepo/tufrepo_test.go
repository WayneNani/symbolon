package tufrepo_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	stdsha3 "crypto/sha3"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
	"github.com/WayneNani/symbolon/internal/tuftest"
)

var t0 = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

// run runs the command line with the clock at now and returns exit code, stdout and stderr.
func run(t *testing.T, now time.Time, signer func(string) tufrepo.Signer, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := tufrepo.Run(context.Background(), args, tufrepo.Env{Stdout: &out, Stderr: &errOut,
		Now: func() time.Time { return now }, Signer: signer, Trusted: trustedOf(args)})
	return code, out.String(), errOut.String()
}

// trustedOf returns root 1 of the directory after -dir as the built-in root (nil before the first ceremony).
func trustedOf(args []string) []byte {
	if i := slices.Index(args, "-dir"); i >= 0 && i+1 < len(args) {
		return root1(args[i+1])
	}
	return nil
}

func root1(dir string) []byte {
	b, _ := os.ReadFile(filepath.Join(dir, "1.root.json"))
	return b
}

func mustRun(t *testing.T, now time.Time, signer func(string) tufrepo.Signer, args ...string) string {
	t.Helper()
	code, out, errOut := run(t, now, signer, args...)
	if code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, errOut)
	}
	return out
}

func sshKeygen(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	return bin
}

func genKey(t *testing.T, bin, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if out, err := exec.Command(bin, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", p).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return p
}

// writeRelease writes release assets, SHA256SUMS and SHA256SUMS.sig (signed by sign) into a new directory.
func writeRelease(t *testing.T, assets map[string]string, sign func(sums []byte) []byte) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for name, data := range assets {
		sum := sha256.Sum256([]byte(data))
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
		write(t, filepath.Join(dir, name), []byte(data))
	}
	write(t, filepath.Join(dir, tuf.SumsName), []byte(sums.String()))
	write(t, filepath.Join(dir, tuf.SigName), sign([]byte(sums.String())))
	return dir
}

func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestCeremonyWithSSHKeygen runs the whole ceremony of docs/release.md with file keys and the real ssh-keygen:
// root 2 of 3, a release, publication, client check, a root rotation and a renewal of targets.
func TestCeremonyWithSSHKeygen(t *testing.T) {
	bin := sshKeygen(t)
	keys := t.TempDir()
	r1, r2, r3 := genKey(t, bin, keys, "root1"), genKey(t, bin, keys, "root2"), genKey(t, bin, keys, "root3")
	tk, online, rel := genKey(t, bin, keys, "targets"), genKey(t, bin, keys, "online"), genKey(t, bin, keys, "release")
	relPub, err := os.ReadFile(rel + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(keys, "allowed_signers")
	write(t, signers, []byte("# comment\n\nrelease@symbolon.space namespaces=\"symbolon-release\" "+string(relPub)))
	dir, site := t.TempDir(), t.TempDir()

	mustRun(t, t0, nil, "root", "-dir", dir, "-expires", "365d", "-root", r1+".pub", "-root", r2+".pub",
		"-root", r3+".pub", "-targets", tk+".pub", "-online", online+".pub", "-release-signers", signers)
	root1 := filepath.Join(dir, "1.root.json")
	mustRun(t, t0, nil, "sign", "-dir", dir, "-key", r1, root1)
	if out := mustRun(t, t0, nil, "sign", "-dir", dir, "-key", r2, root1); !strings.Contains(out, "2 signature(s)") {
		t.Fatal(out)
	}

	assets := writeRelease(t, map[string]string{"symbolon_linux_amd64": "binary"}, func(sums []byte) []byte {
		cmd := exec.Command(bin, "-Y", "sign", "-q", "-f", rel, "-n", tuf.NamespaceRelease)
		cmd.Stdin = bytes.NewReader(sums)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
	mustRun(t, t0, nil, "release", "-dir", dir, "-tag", "v1.0.0", "-assets", assets, "-expires", "90d")
	targets1 := filepath.Join(dir, "1.targets.json")
	// Air-gapped signing: payload out, ssh-keygen elsewhere, signature back in.
	payload := mustRun(t, t0, nil, "payload", targets1)
	cmd := exec.Command(bin, "-Y", "sign", "-q", "-f", tk, "-n", tuf.NamespaceMetadata)
	cmd.Stdin = strings.NewReader(payload)
	sig, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(keys, "targets.sig"), sig)
	mustRun(t, t0, nil, "add-signature", "-dir", dir, targets1, filepath.Join(keys, "targets.sig"))

	mustRun(t, t0, nil, "publish", "-dir", dir, "-out", site, "-key", online)
	out := mustRun(t, t0, nil, "verify", "-site", site, "-root", root1, "-release-signers", signers)
	if !strings.HasPrefix(out, "verified: root 1, timestamp ") {
		t.Fatal(out)
	}
	// The release keys of the root must be exactly those of allowed_signers.
	other := genKey(t, bin, keys, "other")
	otherPub, _ := os.ReadFile(other + ".pub")
	for _, content := range []string{
		"r namespaces=\"symbolon-release\" " + string(otherPub),
		"r " + string(relPub) + "r " + string(otherPub),
	} {
		write(t, filepath.Join(keys, "signers2"), []byte(content))
		code, _, errOut := run(t, t0, nil, "verify", "-site", site, "-root", root1, "-release-signers", filepath.Join(keys, "signers2"))
		if code != 1 || !strings.Contains(errOut, "release key") {
			t.Fatal(code, errOut)
		}
	}
	code, _, _ := run(t, t0, nil, "verify", "-site", site, "-root", root1, "-release-signers", filepath.Join(keys, "missing"))
	if code != 1 {
		t.Fatal(code)
	}
	code, _, _ = run(t, t0, nil, "verify", "-site", keys, "-root", root1, "-release-signers", signers)
	if code != 1 {
		t.Fatal(code)
	}

	// Root rotation: root3 is replaced by root4; root 2 is signed by two old and two new root keys.
	r4 := genKey(t, bin, keys, "root4")
	mustRun(t, t0, nil, "root", "-dir", dir, "-expires", "365d", "-root", r1+".pub", "-root", r2+".pub",
		"-root", r4+".pub", "-targets", tk+".pub", "-online", online+".pub", "-release-signers", signers)
	root2 := filepath.Join(dir, "2.root.json")
	for _, k := range []string{r3, r4, r1} {
		mustRun(t, t0, nil, "sign", "-dir", dir, "-key", k, root2)
	}
	mustRun(t, t0, nil, "renew", "-dir", dir, "-expires", "90d")
	mustRun(t, t0, nil, "sign", "-dir", dir, "-key", tk, filepath.Join(dir, "2.targets.json"))
	later := t0.Add(time.Hour)
	mustRun(t, later, nil, "publish", "-dir", dir, "-out", site, "-key", online)
	out = mustRun(t, later, nil, "verify", "-site", site, "-root", root1)
	if !strings.HasPrefix(out, "verified: root 2, ") || !strings.Contains(out, "targets 2;") {
		t.Fatal(out)
	}
	// A key that is not a root key cannot sign the root.
	code, _, errOut := run(t, t0, nil, "sign", "-dir", dir, "-key", tk, root2)
	if code != 1 || !strings.Contains(errOut, "not a key of this role") {
		t.Fatal(code, errOut)
	}
	// ssh-keygen fails (no such key file).
	code, _, errOut = run(t, t0, nil, "sign", "-dir", dir, "-key", filepath.Join(keys, "nope"), root2)
	if code != 1 || !strings.Contains(errOut, "ssh-keygen -Y sign") {
		t.Fatal(code, errOut)
	}
}

func TestUsage(t *testing.T) {
	cases := []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"nope"}, 2},
		{[]string{"root", "-h"}, 0},
		{[]string{"root", "-x"}, 2},
		{[]string{"root", "-dir", "d"}, 2},
		{[]string{"root", "-dir", "d", "-release-signers", "s", "-expires", "0s"}, 2},
		{[]string{"root", "-dir", "d", "-release-signers", "s", "-expires", "xd"}, 2},
		{[]string{"root", "-dir", "d", "-release-signers", "s", "-expires", "1y"}, 2},
		{[]string{"release", "-dir", "d", "-expires", "1h"}, 2},
		{[]string{"renew", "-expires", "1h"}, 2},
		{[]string{"sign", "-dir", "d", "-key", "k"}, 2},
		{[]string{"add-signature", "-dir", "d", "x"}, 2},
		{[]string{"payload"}, 2},
		{[]string{"publish", "-dir", "d"}, 2},
		{[]string{"verify", "-site", "s"}, 2},
	}
	for _, c := range cases {
		if code, _, errOut := run(t, t0, nil, c.args...); code != c.code {
			t.Errorf("%v: exit %d, want %d: %s", c.args, code, c.code, errOut)
		}
	}
}

func TestCommandErrors(t *testing.T) {
	r := tuftest.New(t, t0)
	missing := filepath.Join(t.TempDir(), "missing")
	pub := r.Root[0].WriteKey(t, t.TempDir(), "k")
	sig := func(string) tufrepo.Signer { return r.Targets[0] }
	cases := [][]string{
		{"root", "-dir", r.Dir, "-expires", "1h", "-root", missing, "-release-signers", missing},
		{"root", "-dir", r.Dir, "-expires", "1h", "-root", pub, "-targets", missing, "-release-signers", missing},
		{"root", "-dir", r.Dir, "-expires", "1h", "-root", pub, "-targets", pub, "-online", missing, "-release-signers", missing},
		{"root", "-dir", r.Dir, "-expires", "1h", "-root", pub, "-targets", pub, "-online", pub, "-release-signers", missing},
		{"root", "-dir", r.Dir, "-expires", "1h", "-root", pub, "-targets", pub, "-online", pub, "-release-signers", pub},
		{"release", "-dir", missing, "-tag", "v1.0.0", "-assets", missing, "-expires", "1h"},
		{"release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", missing, "-expires", "1h"},
		{"renew", "-dir", missing, "-expires", "1h"},
		{"sign", "-dir", r.Dir, "-key", "k", filepath.Join(r.Dir, "x.json")},
		{"sign", "-dir", r.Dir, "-key", "k", filepath.Join(r.Dir, "9.root.json")},
		{"sign", "-dir", missing, "-key", "k", filepath.Join(r.Dir, "1.targets.json")},
		{"add-signature", "-dir", r.Dir, filepath.Join(r.Dir, "1.root.json"), missing},
		{"add-signature", "-dir", r.Dir, filepath.Join(r.Dir, "1.root.json"), filepath.Join(r.Dir, "1.root.json")},
		{"payload", "x.json"},
		{"payload", filepath.Join(r.Dir, "9.root.json")},
		{"publish", "-dir", missing, "-out", missing, "-key", "k"},
		{"verify", "-site", r.Site, "-root", missing},
		{"verify", "-site", missing, "-root", filepath.Join(r.Dir, "1.root.json")},
	}
	for _, args := range cases {
		if code, _, _ := run(t, t0, sig, args...); code != 1 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	// A payload of a file that does not parse.
	bad := filepath.Join(t.TempDir(), "1.root.json")
	write(t, bad, []byte("{}"))
	if code, _, _ := run(t, t0, sig, "payload", bad); code != 1 {
		t.Fatal(code)
	}
	// Writing the signed file fails (read-only directory).
	if os.Geteuid() != 0 {
		p := filepath.Join(r.Dir, "1.targets.json")
		if err := os.Chmod(r.Dir, 0o500); err != nil {
			t.Fatal(err)
		}
		code, _, _ := run(t, t0, sig, "sign", "-dir", r.Dir, "-key", "k", p)
		_ = os.Chmod(r.Dir, 0o700)
		if code != 1 {
			t.Fatal(code)
		}
	}
}

func TestReleaseTargets(t *testing.T) {
	r := tuftest.New(t, t0)
	root, err := tufrepo.Repo{Dir: r.Dir, Trusted: root1(r.Dir)}.LatestRoot()
	if err != nil {
		t.Fatal(err)
	}
	good := func(sums []byte) []byte { return r.Release.Armored(tuf.NamespaceRelease, sums) }
	dir := writeRelease(t, map[string]string{"a": "1", "b": "2"}, good)
	add, err := tufrepo.ReleaseTargets("v1.0.0", dir, root, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(add) != 4 {
		t.Fatalf("%v", add)
	}
	for _, tag := range []string{"1.0.0", "v1.0", "v1.0.0-rc1"} {
		if _, err := tufrepo.ReleaseTargets(tag, dir, root, false); !errors.Is(err, tufrepo.ErrRelease) {
			t.Fatalf("%s: %v", tag, err)
		}
	}
	// Signed by another key, not armored, SHA256SUMS malformed, an asset differs or is missing, no signature file.
	other := tuftest.NewKey()
	if _, err := tufrepo.ReleaseTargets("v1.0.0", writeRelease(t, map[string]string{"a": "1"},
		func(s []byte) []byte { return other.Armored(tuf.NamespaceRelease, s) }), root, false); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	if _, err := tufrepo.ReleaseTargets("v1.0.0", writeRelease(t, map[string]string{"a": "1"},
		func([]byte) []byte { return []byte("x") }), root, false); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	d := writeRelease(t, map[string]string{"a": "1"}, good)
	write(t, filepath.Join(d, tuf.SumsName), []byte("x\n"))
	write(t, filepath.Join(d, tuf.SigName), good([]byte("x\n")))
	if _, err := tufrepo.ReleaseTargets("v1.0.0", d, root, false); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	d = writeRelease(t, map[string]string{"a": "1"}, good)
	write(t, filepath.Join(d, "a"), []byte("2"))
	if _, err := tufrepo.ReleaseTargets("v1.0.0", d, root, false); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	// A name that SHA256SUMS may list, but whose target path v1.0.0/<name> no client accepts.
	fits := strings.Repeat("a", tuf.MaxTargetPath-len("v1.0.0/"))
	if _, err := tufrepo.ReleaseTargets("v1.0.0", writeRelease(t, map[string]string{fits: "1"}, good), root, false); err != nil {
		t.Fatal(err)
	}
	if _, err := tufrepo.ReleaseTargets("v1.0.0", writeRelease(t, map[string]string{fits + "a": "1"}, good), root,
		false); !errors.Is(err, tufrepo.ErrRelease) {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(d, "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := tufrepo.ReleaseTargets("v1.0.0", d, root, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(d, tuf.SigName)); err != nil {
		t.Fatal(err)
	}
	if _, err := tufrepo.ReleaseTargets("v1.0.0", d, root, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	// Through the command line: a release is added, the same again is fine, other content under the same path is
	// a conflict.
	sig := func(string) tufrepo.Signer { return r.Targets[0] }
	mustRun(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", dir, "-expires", "90d")
	// Nothing is built on an unsigned version (UP-17).
	if code, _, errOut := run(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", dir, "-expires", "90d"); code != 1 ||
		!strings.Contains(errOut, "targets 2") {
		t.Fatal(code, errOut)
	}
	signNewest(t, r)
	mustRun(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", dir, "-expires", "90d")
	signNewest(t, r)
	for _, changed := range []string{"x", "changed"} { // same length, other length
		dir2 := writeRelease(t, map[string]string{"a": changed}, good)
		code, _, errOut := run(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", dir2, "-expires", "90d")
		if code != 1 || !strings.Contains(errOut, "other content") {
			t.Fatal(code, errOut)
		}
	}
	// Bad assets for the command.
	code, _, _ := run(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v2.0.0", "-assets", d, "-expires", "90d")
	if code != 1 {
		t.Fatal(code)
	}
}

// signNewest signs the newest targets with the first targets key.
func signNewest(t *testing.T, r *tuftest.Repo) {
	t.Helper()
	repo := tufrepo.Repo{Dir: r.Dir}
	v, _, err := repo.Latest(tuf.RoleTargets)
	if err != nil {
		t.Fatal(err)
	}
	mustRun(t, t0, func(string) tufrepo.Signer { return r.Targets[0] }, "sign", "-dir", r.Dir, "-key", "k",
		repo.Path(v, tuf.RoleTargets))
}

func TestRootSpec(t *testing.T) {
	k := tuftest.NewKey().AuthorizedKey()
	base := tufrepo.RootSpec{Version: 1, Expires: t0, Root: []string{k}, RootThreshold: 1, Targets: []string{k},
		TargetsThreshold: 1, Online: []string{k}, Release: []string{k}}
	if _, err := tufrepo.Root(base); err != nil {
		t.Fatal(err)
	}
	bad := base
	bad.Root = []string{"ssh-ed25519 !"}
	if _, err := tufrepo.Root(bad); err == nil {
		t.Fatal("bad key accepted")
	}
	bad = base
	bad.RootThreshold = 2
	if _, err := tufrepo.Root(bad); err == nil {
		t.Fatal("threshold above the key count accepted")
	}
	if got := tufrepo.AllowedSigners([]byte("p ssh-ed25519\n# x a b\np opt=1 " + k + " comment\np bad key\n")); len(got) != 1 || got[0] != k {
		t.Fatalf("%v", got)
	}
}

func TestRepoLayout(t *testing.T) {
	dir := t.TempDir()
	r := tufrepo.Repo{Dir: dir, Trusted: root1(dir)}
	if _, err := r.LatestRoot(); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	if err := tufrepo.Publish(context.Background(), r, t.TempDir(), nil, t0, time.Hour, time.Hour); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "x.root.json"), nil)
	if _, err := r.Versions("root.json"); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	if _, err := r.LatestRoot(); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	if _, err := r.WriteRoot(tufrepo.RootSpec{}); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	// Targets need the newest root (spec/16 PQ-7: sha3-256 under a hybrid root).
	if _, err := r.WriteTargets(t0, nil); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "x.root.json")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "2.root.json"), nil)
	if _, err := r.Versions("root.json"); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	if _, err := (tufrepo.Repo{Dir: filepath.Join(dir, "missing")}).Versions("root.json"); err == nil {
		t.Fatal("missing directory")
	}
	for _, p := range []string{"1.root.json", "/a/12.targets.json"} {
		if _, err := tufrepo.RoleOf(p); err != nil {
			t.Fatal(p, err)
		}
	}
	for _, p := range []string{"root.json", "x.root.json", "1.snapshot.json", "1.targets.json.sig"} {
		if _, err := tufrepo.RoleOf(p); !errors.Is(err, tufrepo.ErrLayout) {
			t.Fatal(p, err)
		}
	}
	// WriteTargets on a broken newest targets file.
	d2 := t.TempDir()
	write(t, filepath.Join(d2, "1.targets.json"), []byte("{}"))
	if _, err := (tufrepo.Repo{Dir: d2, Trusted: root1(d2)}).WriteTargets(t0, nil); err == nil {
		t.Fatal("broken targets accepted")
	}
	// AllowedKeys of a root whose previous version is missing or broken.
	tr := tuftest.New(t, t0)
	rr := tufrepo.Repo{Dir: tr.Dir, Trusted: root1(tr.Dir)}
	tr.WriteRoot(tr.Root[0], tr.Root[1])
	file2, _ := os.ReadFile(rr.Path(2, tuf.RoleRoot))
	write(t, rr.Path(1, tuf.RoleRoot), []byte("{}"))
	if _, err := rr.AllowedKeys("", tuf.RoleRoot, file2); err == nil {
		t.Fatal("broken previous root")
	}
	if err := os.Remove(rr.Path(1, tuf.RoleRoot)); err != nil {
		t.Fatal(err)
	}
	if _, err := rr.AllowedKeys("", tuf.RoleRoot, file2); err == nil {
		t.Fatal("missing previous root")
	}
	if _, err := rr.AllowedKeys("", tuf.RoleRoot, []byte("{}")); err == nil {
		t.Fatal("broken root")
	}
	if _, err := rr.AllowedKeys("", tuf.RoleTargets, nil); err == nil {
		t.Fatal("targets without a valid root layout")
	}
}

type failSigner struct{ out []byte }

func (f failSigner) Sign(context.Context, string, []byte) ([]byte, error) {
	if f.out == nil {
		return nil, errors.New("token missing")
	}
	return f.out, nil
}

func TestPublishErrors(t *testing.T) {
	r := tuftest.New(t, t0)
	repo := tufrepo.Repo{Dir: r.Dir, Trusted: root1(r.Dir)}
	ctx := context.Background()
	publish := func(out string, s tufrepo.Signer) error {
		return tufrepo.Publish(ctx, repo, out, s, t0.Add(time.Hour), time.Hour, time.Hour)
	}
	if err := publish(t.TempDir(), failSigner{}); err == nil {
		t.Fatal("signer error")
	}
	if err := publish(t.TempDir(), failSigner{[]byte("x")}); err == nil {
		t.Fatal("bad armor")
	}
	// A key that is not the online key.
	if err := publish(t.TempDir(), r.Targets[0]); !errors.Is(err, tufrepo.ErrNotAllowed) {
		t.Fatal(err)
	}
	// The site does not verify: the clock is past the targets' expiry.
	if err := tufrepo.Publish(ctx, repo, t.TempDir(), r.Online, t0.Add(100*24*time.Hour), time.Hour, time.Hour); !errors.Is(err, tuf.ErrExpired) {
		t.Fatal(err)
	}
	// A root that cannot be read, or that does not parse.
	if os.Geteuid() != 0 {
		p := repo.Path(1, tuf.RoleRoot)
		_ = os.Chmod(p, 0o000)
		err := publish(t.TempDir(), r.Online)
		_ = os.Chmod(p, 0o600)
		if err == nil {
			t.Fatal("unreadable root")
		}
	}
	file := filepath.Join(t.TempDir(), "f")
	write(t, file, nil)
	if err := publish(file, r.Online); err == nil {
		t.Fatal("site below a file")
	}
	// No targets yet.
	d := t.TempDir()
	if err := copyDir(r.Dir, d, ".root.json"); err != nil {
		t.Fatal(err)
	}
	if err := tufrepo.Publish(ctx, tufrepo.Repo{Dir: d, Trusted: root1(d)}, t.TempDir(), r.Online, t0, time.Hour, time.Hour); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	// Targets with a gap.
	write(t, filepath.Join(d, "2.targets.json"), nil)
	if err := tufrepo.Publish(ctx, tufrepo.Repo{Dir: d, Trusted: root1(d)}, t.TempDir(), r.Online, t0, time.Hour, time.Hour); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	// The newest root does not parse; a root version with a gap.
	write(t, filepath.Join(d, "1.root.json"), []byte("{}"))
	if err := tufrepo.Publish(ctx, tufrepo.Repo{Dir: d, Trusted: root1(d)}, t.TempDir(), r.Online, t0, time.Hour, time.Hour); !errors.Is(err, tuf.ErrFormat) {
		t.Fatal(err)
	}
	write(t, filepath.Join(d, "3.root.json"), nil)
	if err := tufrepo.Publish(ctx, tufrepo.Repo{Dir: d, Trusted: root1(d)}, t.TempDir(), r.Online, t0, time.Hour, time.Hour); !errors.Is(err, tufrepo.ErrLayout) {
		t.Fatal(err)
	}
	// The site directory exists as a read-only directory.
	if os.Geteuid() != 0 {
		ro := t.TempDir()
		_ = os.Chmod(ro, 0o500)
		err := publish(ro, r.Online)
		_ = os.Chmod(ro, 0o700)
		if err == nil {
			t.Fatal("read-only site")
		}
	}
	// DirRemote: a file larger than the limit.
	if _, err := tufrepo.DirRemote(r.Site).Fetch(ctx, "1.root.json", 10); err == nil {
		t.Fatal("limit ignored")
	}
	if _, err := tufrepo.DirRemote(file).Fetch(ctx, "x", 10); err == nil {
		t.Fatal("below a file")
	}
}

func copyDir(from, to, suffix string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func TestAddSignature(t *testing.T) {
	r := tuftest.New(t, t0)
	repo := tufrepo.Repo{Dir: r.Dir, Trusted: root1(r.Dir)}
	file, _ := os.ReadFile(repo.Path(1, tuf.RoleTargets))
	allowed := []tuf.Key{r.Targets[0].TUFKey(), r.Targets[1].TUFKey()}
	s, _, _ := tuf.ParseUnverified(file, tuf.RoleTargets)
	// Over other data, in another namespace, a non-SSHSIG armor, a wrong role.
	cases := map[string][]byte{
		"other data":      r.Targets[1].Armored(tuf.NamespaceMetadata, []byte("x")),
		"other namespace": r.Targets[1].Armored(tuf.NamespaceRelease, s.Canonical()),
		"not armored":     []byte("x"),
	}
	for name, sig := range cases {
		if _, err := tufrepo.AddSignature(file, tuf.RoleTargets, sig, allowed); err == nil {
			t.Fatal(name)
		}
	}
	if _, err := tufrepo.AddSignature(file, tuf.RoleRoot, r.Targets[1].Armored(tuf.NamespaceMetadata, s.Canonical()), allowed); err == nil {
		t.Fatal("wrong role")
	}
	if _, err := tufrepo.Sign(context.Background(), file, tuf.RoleRoot, r.Targets[1], allowed); err == nil {
		t.Fatal("wrong role")
	}
	if _, err := tufrepo.Sign(context.Background(), file, tuf.RoleTargets, failSigner{}, allowed); err == nil {
		t.Fatal("signer error")
	}
	// The same key twice: replaced, not added.
	out, err := tufrepo.Sign(context.Background(), file, tuf.RoleTargets, r.Targets[0], allowed)
	if err != nil {
		t.Fatal(err)
	}
	if _, sigs, _ := tuf.ParseUnverified(out, tuf.RoleTargets); len(sigs) != 1 {
		t.Fatalf("%d signatures", len(sigs))
	}
	out, err = tufrepo.Sign(context.Background(), out, tuf.RoleTargets, r.Targets[1], allowed)
	if err != nil {
		t.Fatal(err)
	}
	if _, sigs, _ := tuf.ParseUnverified(out, tuf.RoleTargets); len(sigs) != 2 {
		t.Fatalf("%d signatures", len(sigs))
	}
}

func TestMemStore(t *testing.T) {
	var m tufrepo.MemStore
	if _, err := m.Load("x"); !errors.Is(err, tuf.ErrNotFound) {
		t.Fatal(err)
	}
	if err := m.Save("x", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if b, err := m.Load("x"); err != nil || string(b) != "1" {
		t.Fatal(b, err)
	}
}

// TestTimestampOutlivesCron: the workflow tuf re-signs snapshot and timestamp on a schedule; the timestamp must outlive
// at least three intervals, so that GitHub's delayed or dropped scheduled runs never leave clients with expired
// metadata (spec/16 §4).
func TestTimestampOutlivesCron(t *testing.T) {
	wf, err := os.ReadFile("../../.github/workflows/tuf.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*- cron: "\d+ \*/(\d+) \* \* \*"$`).FindSubmatch(wf)
	if m == nil {
		t.Fatal("tuf.yml: no schedule of the form \"M */H * * *\"")
	}
	hours, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	interval := time.Duration(hours) * time.Hour
	if tufrepo.TimestampLifetime < 3*interval {
		t.Fatalf("timestamp lifetime %v < 3 × the schedule's %v", tufrepo.TimestampLifetime, interval)
	}
	r := tuftest.New(t, t0)
	r.SnapshotTTL, r.TimestampTTL = tufrepo.SnapshotLifetime, tufrepo.TimestampLifetime
	r.Publish()
	// The next three runs fail or are late: the published site still verifies.
	if _, err := tufrepo.Verify(context.Background(), r.Site, r.RootFile(1), r.Now.Add(3*interval)); err != nil {
		t.Fatal(err)
	}
}

// TestSSHKeygenKeepsStdin: the data goes to ssh-keygen as a file, stdin stays the caller's (the terminal on which
// ssh-keygen asks for the PIN of a FIDO2 key; with the data on stdin it ran ssh-askpass instead). The temporary
// directory is gone afterwards, also after a failure.
func TestSSHKeygenKeepsStdin(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	bin := filepath.Join(t.TempDir(), "fake-ssh-keygen")
	write(t, bin, []byte(`#!/bin/sh
[ "$#" -eq 8 ] && [ "$1 $2 $3 $4 $6" = "-Y sign -q -f -n" ] && [ "$5" = key ] && [ "$7" = ns ] && [ -f "$8" ] || exit 9
{ cat "$8"; printf '|'; cat; } > "$8.sig"
`))
	if err := os.Chmod(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(t.TempDir(), "stdin")
	write(t, in, []byte("terminal"))
	f, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()

	sig, err := tufrepo.SSHKeygen{Program: bin, KeyFile: "key"}.Sign(context.Background(), "ns", []byte("payload"))
	if err != nil || string(sig) != "payload|terminal" {
		t.Fatalf("%q %v", sig, err)
	}
	if _, err := (tufrepo.SSHKeygen{Program: bin, KeyFile: "other"}).Sign(context.Background(), "ns", nil); err == nil ||
		!strings.Contains(err.Error(), "exit status 9") {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	t.Setenv("TMPDIR", filepath.Join(tmp, "missing"))
	if _, err := (tufrepo.SSHKeygen{Program: bin, KeyFile: "key"}).Sign(context.Background(), "ns", nil); err == nil {
		t.Fatal("no temporary directory")
	}
}

// TestSHA3: -sha3 writes SHA3-256 next to SHA-256 into targets, snapshot and timestamp; the same file keeps every
// hash on a second release, a differing SHA3-256 is a conflict, and the site verifies like a client.
func TestSHA3(t *testing.T) {
	x := []byte("x")
	sum2, sum3 := sha256.Sum256(x), stdsha3.Sum256(x)
	if f := tufrepo.FileInfo(x, false); len(f.Hashes) != 1 || f.Hashes[tuf.HashSHA256] != hex.EncodeToString(sum2[:]) {
		t.Fatalf("%v", f)
	}
	f := tufrepo.FileInfo(x, true)
	if len(f.Hashes) != 2 || f.Length != 1 || f.Hashes[tuf.HashSHA3] != hex.EncodeToString(sum3[:]) ||
		f.Hashes[tuf.HashSHA256] != hex.EncodeToString(sum2[:]) {
		t.Fatalf("%v", f)
	}

	r := tuftest.New(t, t0)
	repo := tufrepo.Repo{Dir: r.Dir, Trusted: root1(r.Dir)}
	targets := func() map[string]tuf.TargetFile {
		t.Helper()
		_, b, err := repo.Latest(tuf.RoleTargets)
		if err != nil {
			t.Fatal(err)
		}
		s, _, err := tuf.ParseUnverified(b, tuf.RoleTargets)
		if err != nil {
			t.Fatal(err)
		}
		return s.Targets
	}
	hashes := func(want int) {
		t.Helper()
		for p, f := range targets() {
			if len(f.Hashes) != want {
				t.Fatalf("%s: %v", p, f.Hashes)
			}
		}
	}
	good := func(sums []byte) []byte { return r.Release.Armored(tuf.NamespaceRelease, sums) }
	dir := writeRelease(t, map[string]string{"a": "1"}, good)
	sig := func(string) tufrepo.Signer { return r.Targets[0] }
	mustRun(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", dir, "-expires", "90d")
	hashes(1)
	signNewest(t, r)
	// The same release with -sha3 adds SHA3-256; without it again, nothing is lost.
	mustRun(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", dir, "-expires", "90d", "-sha3")
	hashes(2)
	signNewest(t, r)
	mustRun(t, t0, sig, "release", "-dir", r.Dir, "-tag", "v1.0.0", "-assets", dir, "-expires", "90d")
	hashes(2)
	signNewest(t, r)
	// Same length and SHA-256, other SHA3-256 (below and above the right one): other content.
	p := "v1.0.0/a"
	for _, c := range []string{"0", "f"} {
		other := targets()[p]
		other.Hashes = map[string]string{tuf.HashSHA256: other.Hashes[tuf.HashSHA256], tuf.HashSHA3: strings.Repeat(c, 64)}
		if _, err := repo.WriteTargets(t0, map[string]tuf.TargetFile{p: other}); !errors.Is(err, tufrepo.ErrConflict) {
			t.Fatal(c, err)
		}
	}
	// An algorithm only one side lists does not count, also with an empty value.
	q := "v1.0.0/q"
	first := tufrepo.FileInfo([]byte("q"), false)
	first.Hashes["other"] = ""
	later := t0.Add(90 * 24 * time.Hour)
	if _, err := repo.WriteTargets(later, map[string]tuf.TargetFile{q: first}); err != nil {
		t.Fatal(err)
	}
	signNewest(t, r)
	if _, err := repo.WriteTargets(later, map[string]tuf.TargetFile{q: tufrepo.FileInfo([]byte("q"), true)}); err != nil {
		t.Fatal(err)
	}
	if h := targets()[q].Hashes; len(h) != 3 {
		t.Fatalf("%v", h)
	}

	// Sign the newest targets and publish with -sha3: snapshot and timestamp list it, and the site verifies.
	v, _, err := repo.Latest(tuf.RoleTargets)
	if err != nil {
		t.Fatal(err)
	}
	mustRun(t, t0, sig, "sign", "-dir", r.Dir, "-key", "k", repo.Path(v, tuf.RoleTargets))
	site := t.TempDir()
	online := func(string) tufrepo.Signer { return r.Online }
	if out := mustRun(t, t0, online, "publish", "-dir", r.Dir, "-out", site, "-key", "k", "-sha3"); !strings.Contains(out, "published and verified") {
		t.Fatal(out)
	}
	ts, err := os.ReadFile(filepath.Join(site, tuf.TimestampFile))
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := tuf.ParseUnverified(ts, tuf.RoleTimestamp)
	if err != nil {
		t.Fatal(err)
	}
	snapRef := s.Meta[tuf.SnapshotFile]
	snap, err := os.ReadFile(filepath.Join(site, strconv.FormatInt(snapRef.Version, 10)+"."+tuf.SnapshotFile))
	if err != nil {
		t.Fatal(err)
	}
	snapSum := stdsha3.Sum256(snap)
	if snapRef.Hashes[tuf.HashSHA3] != hex.EncodeToString(snapSum[:]) {
		t.Fatalf("%v", snapRef.Hashes)
	}
	out := mustRun(t, t0, nil, "verify", "-site", site, "-root", filepath.Join(site, "1.root.json"))
	if !strings.HasPrefix(out, "verified: ") {
		t.Fatal(out)
	}
}
