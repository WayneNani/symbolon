// Package releaseflow drives a release from the tip of main to published update metadata (docs/betrieb.md
// "Release"): one command for the owner, who only touches the hardware key twice, for the offline signature of
// SHA256SUMS and for the targets metadata. Every step looks at the state on GitHub first and does only what is
// missing, so the command can be run again after any failure and continues where it stopped.
//
// The checks are the existing ones: the release workflow's gate and build, scripts/release-verify.sh on a clean
// worktree of the tag (rebuilds and compares byte for byte), the publish job, symbolon-tuf release (assets against
// the signed SHA256SUMS) and the workflow tuf. This package adds no check of its own that could replace one of them;
// it only chains them and waits.
package releaseflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
)

// Cmd is one external command.
type Cmd struct {
	Dir  string
	Env  []string // added to the environment, "NAME=value" ("NAME=" sets it empty)
	Name string
	Args []string
	// Stdin is the input; nil means none.
	Stdin []byte
	// Terminal attaches the owner's terminal (PIN prompts): nothing is captured.
	Terminal bool
	// Log receives stdout and stderr (long builds); nothing is captured.
	Log string
}

// Runner runs external commands and returns their stdout (empty for Terminal and Log).
type Runner interface {
	Run(ctx context.Context, c Cmd) ([]byte, error)
}

// Config is one release.
type Config struct {
	Tag string // vX.Y.Z
	// Root is a checkout of the repository; its branch and working tree stay as they are (the tag and the TUF
	// branch get worktrees below Root/out/release/<tag>).
	Root string
	// ReleaseKey and TargetsKey are the key handles (ssh-keygen -K) of the release and the TUF targets key.
	ReleaseKey, TargetsKey string
	// Podman is the podman command for scripts/release-verify.sh (default "podman").
	Podman string
	// Principal is the identity in release/allowed_signers (default release@symbolon.space).
	Principal string
	// Poll is the interval between looks at GitHub (default 30 s); Wait bounds every wait (default 3 h).
	Poll, Wait time.Duration

	Runner Runner
	Out    io.Writer
	// Confirm asks the owner a yes/no question (rerunning failed jobs).
	Confirm func(question string) bool
	// Sleep waits (default: a timer that ends with ctx).
	Sleep func(ctx context.Context, d time.Duration) error
	// LookPath finds a program (exec.LookPath).
	LookPath func(string) (string, error)
	// Published checks the published update metadata like a client and returns the newest release.
	Published func(ctx context.Context) (tuf.Version, error)
}

// Errors.
var (
	ErrUsage   = errors.New("usage")
	ErrState   = errors.New("unexpected state")
	ErrFailed  = errors.New("failed")
	ErrTimeout = errors.New("timed out")
)

var tagRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

type flow struct {
	Config
	repo      string // owner/name
	sha       string // commit of the tag
	tagged    bool   // the tag exists on GitHub
	version   tuf.Version
	published bool // the release is published (no draft)
	tufDone   bool // the targets on main name the release
	worktree  string
	assets    string // verified assets in the worktree
	last      string // last status line (printed once)
}

// Run performs the release.
func Run(ctx context.Context, cfg Config) error {
	f := &flow{Config: cfg}
	f.Podman = cmpOr(f.Podman, "podman")
	f.Principal = cmpOr(f.Principal, "release@symbolon.space")
	f.Poll = cmpOr(f.Poll, 30*time.Second)
	f.Wait = cmpOr(f.Wait, 3*time.Hour)
	if f.Sleep == nil {
		f.Sleep = sleep
	}
	steps := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"preflight", f.preflight},
		{"ci of the commit", f.ci},
		{"tag", f.tag},
		{"draft release", f.draft},
		{"rebuild and compare (scripts/release-verify.sh)", f.verify},
		{"offline signature of SHA256SUMS", f.sign},
		{"publish", f.publish},
		{"update metadata (TUF targets)", f.targets},
		{"client check of the published metadata", f.client},
		{"clean up", f.cleanup},
	}
	for _, s := range steps {
		_, _ = fmt.Fprintf(f.Out, "== %s\n", s.name)
		if err := s.fn(ctx); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	_, _ = fmt.Fprintf(f.Out, "release %s is published and in the update metadata\n", f.Tag)
	return nil
}

func cmpOr[T comparable](v, def T) T {
	var zero T
	if v == zero {
		return def
	}
	return v
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// status prints a line once (a wait repeats it every poll).
func (f *flow) status(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if msg != f.last {
		_, _ = fmt.Fprintln(f.Out, "   "+msg)
		f.last = msg
	}
}

// until calls look every Poll until it reports done or fails, at most Wait long.
func (f *flow) until(ctx context.Context, what string, look func() (bool, error)) error {
	for range int(f.Wait/f.Poll) + 1 {
		done, err := look()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if err := f.Sleep(ctx, f.Poll); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: %s", ErrTimeout, what)
}

func (f *flow) out(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	return f.Runner.Run(ctx, Cmd{Dir: dir, Name: name, Args: args})
}

func (f *flow) git(ctx context.Context, dir string, args ...string) (string, error) {
	b, err := f.out(ctx, dir, "git", args...)
	return strings.TrimSpace(string(b)), err
}

// api calls the GitHub API and decodes the JSON answer into v.
func (f *flow) api(ctx context.Context, v any, path string) error {
	b, err := f.out(ctx, f.Root, "gh", "api", path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("gh api %s: %w", path, err)
	}
	return nil
}

// https is the remote for fetch and push: the owner's gh login, never the SSH remote (its hardware key would ask
// for a third touch).
func (f *flow) https() []string {
	return []string{"-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"}
}

func (f *flow) remote() string { return "https://github.com/" + f.repo + ".git" }

func (f *flow) preflight(ctx context.Context) error {
	if !tagRE.MatchString(f.Tag) {
		return fmt.Errorf("%w: tag %q is not vMAJOR.MINOR.PATCH", ErrUsage, f.Tag)
	}
	f.version, _ = tuf.ParseVersion(f.Tag[1:]) // the pattern admits only valid versions
	podman := strings.Fields(f.Podman)
	if len(podman) == 0 {
		return fmt.Errorf("%w: empty podman command", ErrUsage)
	}
	for _, p := range append([]string{"git", "gh", "ssh-keygen", "cosign", "go", "node", "npm", "zip", "jq", "tar",
		"ar", "sha256sum"}, podman[0]) {
		if _, err := f.LookPath(p); err != nil {
			return fmt.Errorf("%w: %s is not installed (scripts/release-verify.sh needs it)", ErrUsage, p)
		}
	}
	for _, k := range []string{f.ReleaseKey, f.TargetsKey} {
		if _, err := os.Stat(k); err != nil {
			return fmt.Errorf("%w: key handle: %w", ErrUsage, err)
		}
	}
	repo, err := f.out(ctx, f.Root, "gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
	if err != nil {
		return err
	}
	f.repo = strings.TrimSpace(string(repo))
	if _, err := f.git(ctx, f.Root, append(f.https(), "fetch", "--quiet", f.remote(),
		"+refs/heads/main:refs/remotes/origin/main")...); err != nil {
		return err
	}
	refs, err := f.refs(ctx, f.Tag)
	if err != nil {
		return err
	}
	f.tagged = slices.Contains(refs, "refs/tags/"+f.Tag)
	if f.tagged {
		if _, err := f.git(ctx, f.Root, append(f.https(), "fetch", "--quiet", f.remote(),
			"+refs/tags/"+f.Tag+":refs/tags/"+f.Tag)...); err != nil {
			return err
		}
		f.sha, err = f.git(ctx, f.Root, "rev-parse", "refs/tags/"+f.Tag+"^{commit}")
	} else {
		f.sha, err = f.git(ctx, f.Root, "rev-parse", "refs/remotes/origin/main")
	}
	if err != nil {
		return err
	}
	if err := f.newer(ctx); err != nil {
		return err
	}
	if err := f.nodeVersion(ctx); err != nil {
		return err
	}
	rel, err := f.release(ctx)
	if err != nil {
		return err
	}
	f.published = rel != nil && !rel.Draft
	f.tufDone, err = f.onMain(ctx)
	if err != nil {
		return err
	}
	f.status("%s at %s (tag %s, release %s, update metadata %s)", f.Tag, f.sha[:min(12, len(f.sha))],
		yes(f.tagged, "exists", "new"), yes(f.published, "published", "not published"),
		yes(f.tufDone, "done", "missing"))
	return nil
}

func yes(b bool, t, e string) string {
	if b {
		return t
	}
	return e
}

// refs returns the tags on GitHub that start with prefix.
func (f *flow) refs(ctx context.Context, prefix string) ([]string, error) {
	var refs []struct{ Ref string }
	err := f.api(ctx, &refs, "repos/"+f.repo+"/git/matching-refs/tags/"+prefix)
	var names []string
	for _, r := range refs {
		names = append(names, r.Ref)
	}
	return names, err
}

// newer refuses a new tag that is not above every release tag.
func (f *flow) newer(ctx context.Context) error {
	if f.tagged {
		return nil
	}
	refs, err := f.refs(ctx, "v")
	if err != nil {
		return err
	}
	for _, r := range refs {
		t := strings.TrimPrefix(r, "refs/tags/")
		if !tagRE.MatchString(t) {
			continue
		}
		if v, _ := tuf.ParseVersion(t[1:]); !v.Less(f.version) {
			return fmt.Errorf("%w: %s is not newer than the existing tag %s", ErrUsage, f.Tag, t)
		}
	}
	return nil
}

// nodeVersion: the extension packages are compared byte for byte, so node must be the one of the release.
func (f *flow) nodeVersion(ctx context.Context) error {
	want, err := f.git(ctx, f.Root, "show", f.sha+":extension/.nvmrc")
	if err != nil {
		return err
	}
	have, err := f.out(ctx, f.Root, "node", "--version")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(have)) != "v"+want {
		return fmt.Errorf("%w: node %s, the release uses v%s (nvm install %s && nvm use %s)", ErrUsage,
			strings.TrimSpace(string(have)), want, want, want)
	}
	return nil
}

type run struct {
	ID         int64  `json:"id"`
	Event      string `json:"event"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	URL        string `json:"html_url"`
}

func (r *run) failed() bool { return r.Status == "completed" && r.Conclusion != "success" }
func (r *run) ok() bool     { return r.Conclusion == "success" } // GitHub sets a conclusion once a run completed

// runs returns the runs of a workflow, newest first.
func (f *flow) runs(ctx context.Context, workflow, query string) ([]run, error) {
	var r struct {
		Runs []run `json:"workflow_runs"`
	}
	err := f.api(ctx, &r, "repos/"+f.repo+"/actions/workflows/"+workflow+"/runs?per_page=100&"+query)
	slices.SortFunc(r.Runs, func(a, b run) int { return int(b.ID - a.ID) })
	return r.Runs, err
}

func newest(rs []run, event string) *run {
	for i := range rs {
		if rs[i].Event == event {
			return &rs[i]
		}
	}
	return nil
}

// rerun asks whether to rerun the failed jobs of r and does it; false if the owner declines.
func (f *flow) rerun(ctx context.Context, r *run, what string) error {
	if !f.Confirm(fmt.Sprintf("%s failed (%s). Rerun the failed jobs?", what, r.URL)) {
		return fmt.Errorf("%w: %s: %s", ErrFailed, what, r.URL)
	}
	_, err := f.out(ctx, f.Root, "gh", "run", "rerun", strconv.FormatInt(r.ID, 10), "--failed", "--repo", f.repo)
	f.status("rerunning the failed jobs of %s", what)
	return err
}

// ci waits for the gate of the release workflow: a successful push run of ci and a full run (by hand or nightly)
// of the commit. A missing full run is started.
func (f *flow) ci(ctx context.Context) error {
	if f.tagged {
		f.status("the tag exists; the release workflow checked ci")
		return nil
	}
	started := false
	return f.until(ctx, "ci of "+f.sha, func() (bool, error) {
		rs, err := f.runs(ctx, "ci.yml", "head_sha="+f.sha)
		if err != nil {
			return false, err
		}
		nightly, err := f.runs(ctx, "nightly.yml", "head_sha="+f.sha)
		if err != nil {
			return false, err
		}
		push, full := newest(rs, "push"), newest(rs, "workflow_dispatch")
		for _, r := range []struct {
			r    *run
			what string
		}{{push, "ci (push)"}, {full, "ci (full run)"}} {
			if r.r != nil && r.r.failed() {
				return false, f.rerun(ctx, r.r, r.what)
			}
		}
		fullOK := (full != nil && full.ok()) || slices.ContainsFunc(nightly, func(r run) bool { return r.ok() })
		if full == nil && !fullOK && !started {
			if _, err := f.out(ctx, f.Root, "gh", "workflow", "run", "ci.yml", "--ref", "main", "--repo",
				f.repo); err != nil {
				return false, err
			}
			started = true
			f.status("started a full ci run")
		}
		done := push != nil && push.ok() && fullOK
		if !done {
			f.status("waiting for ci (push %s, full run %s)", state(push), state(full))
		}
		return done, nil
	})
}

func state(r *run) string {
	if r == nil {
		return "missing"
	}
	return cmpOr(r.Conclusion, r.Status)
}

func (f *flow) tag(ctx context.Context) error {
	if f.tagged {
		return nil
	}
	if _, err := f.git(ctx, f.Root, "-c", "tag.gpgSign=false", "tag", "-a", f.Tag, "-m",
		"Symbolon "+f.version.String(), f.sha); err != nil {
		return err
	}
	if _, err := f.git(ctx, f.Root, append(f.https(), "push", "--quiet", f.remote(),
		"refs/tags/"+f.Tag)...); err != nil {
		return err
	}
	f.status("pushed %s", f.Tag)
	return nil
}

type release struct {
	Tag    string `json:"tag_name"`
	Draft  bool   `json:"draft"`
	Assets []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

func (r *release) has(name string) bool {
	return slices.ContainsFunc(r.Assets, func(a struct {
		Name string `json:"name"`
	}) bool {
		return a.Name == name
	})
}

// release returns the release of the tag, a draft included (nil if there is none).
func (f *flow) release(ctx context.Context) (*release, error) {
	var rs []release
	if err := f.api(ctx, &rs, "repos/"+f.repo+"/releases?per_page=100"); err != nil {
		return nil, err
	}
	for i := range rs {
		if rs[i].Tag == f.Tag {
			return &rs[i], nil
		}
	}
	return nil, nil
}

// releaseRun returns the newest run of the release workflow for the tag (nil if there is none yet).
func (f *flow) releaseRun(ctx context.Context) (*run, error) {
	rs, err := f.runs(ctx, "release.yml", "event=push&branch="+f.Tag)
	return newest(rs, "push"), err
}

func (f *flow) draft(ctx context.Context) error {
	return f.until(ctx, "the draft release of "+f.Tag, func() (bool, error) {
		rel, err := f.release(ctx)
		if err != nil {
			return false, err
		}
		if rel != nil {
			return true, nil
		}
		r, err := f.releaseRun(ctx)
		if err != nil {
			return false, err
		}
		if r != nil && r.ok() {
			return false, fmt.Errorf("%w: the release workflow succeeded without a release %s", ErrState, f.Tag)
		}
		if r != nil && r.failed() {
			return false, f.rerun(ctx, r, "the release workflow")
		}
		f.status("waiting for the release workflow (%s)", state(r))
		return false, nil
	})
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// remoteSums downloads SHA256SUMS of the release.
func (f *flow) remoteSums(ctx context.Context) ([]byte, error) {
	return f.out(ctx, f.Root, "gh", "release", "download", f.Tag, "--repo", f.repo, "--pattern", "SHA256SUMS",
		"--output", "-")
}

// verify runs scripts/release-verify.sh in a clean worktree of the tag, once per SHA256SUMS of the draft.
func (f *flow) verify(ctx context.Context) error {
	f.worktree = filepath.Join(f.Root, "out", "release", f.Tag, "src")
	dir := filepath.Join(f.worktree, "out", "release-verify", f.Tag)
	f.assets = filepath.Join(dir, "assets")
	if f.published && f.tufDone {
		f.status("published and in the update metadata: nothing to verify")
		return nil
	}
	if err := f.checkout(ctx); err != nil {
		return err
	}
	remote, err := f.remoteSums(ctx)
	if err != nil {
		return err
	}
	marker := filepath.Join(dir, "verified")
	if m, _ := os.ReadFile(marker); string(m) == sum(remote) { //nolint:gosec // G304: below Root; none: ""
		f.status("already verified (SHA256SUMS %s)", sum(remote)[:16])
		return nil
	}
	gomod, err := os.ReadFile(filepath.Join(f.worktree, "go.mod"))
	if err != nil {
		return err
	}
	m := regexp.MustCompile(`(?m)^go ([0-9.]+)$`).FindSubmatch(gomod)
	if m == nil {
		return fmt.Errorf("%w: no go version in go.mod", ErrState)
	}
	log := filepath.Join(f.Root, "out", "release", f.Tag, "verify.log")
	f.status("rebuilding %s and comparing (20-40 minutes; log: %s)", f.Tag, log)
	// TZ: the zip files of the extension carry local file times. GOTOOLCHAIN: go run of pinned tools.
	if _, err := f.Runner.Run(ctx, Cmd{Dir: f.worktree, Name: "scripts/release-verify.sh", Args: []string{f.Tag},
		Env: []string{"TZ=UTC", "PODMAN=" + f.Podman, "GOTOOLCHAIN=go" + string(m[1])}, Log: log}); err != nil {
		return fmt.Errorf("%w: the release is not reproducible or the check failed; do not sign (log: %s): %w",
			ErrFailed, log, err)
	}
	local, err := os.ReadFile(filepath.Join(f.assets, "SHA256SUMS"))
	if err != nil {
		return err
	}
	if !bytes.Equal(local, remote) {
		return fmt.Errorf("%w: SHA256SUMS of the draft changed during the check", ErrState)
	}
	f.status("all assets and the server image match the local build")
	return os.WriteFile(marker, []byte(sum(local)), 0o600) //nolint:gosec // G703: below Root
}

// checkout makes the worktree of the tag (or checks the one there: the tag's commit, no changes).
func (f *flow) checkout(ctx context.Context) error {
	if _, err := os.Stat(f.worktree); errors.Is(err, os.ErrNotExist) {
		_, err := f.git(ctx, f.Root, "worktree", "add", "--quiet", "--detach", f.worktree, "refs/tags/"+f.Tag)
		return err
	}
	// --show-toplevel: a stray directory below Root would otherwise answer for Root.
	head, err := f.git(ctx, f.worktree, "rev-parse", "--show-toplevel", "HEAD")
	if err != nil {
		return err
	}
	changes, err := f.git(ctx, f.worktree, "status", "--porcelain", "--untracked-files=no")
	if err != nil {
		return err
	}
	top, _ := filepath.EvalSymlinks(f.worktree) // "" on an error: never a match
	if head != top+"\n"+f.sha || changes != "" {
		return fmt.Errorf("%w: %s is not a clean checkout of %s; remove it (git worktree remove --force %s)",
			ErrState, f.worktree, f.Tag, f.worktree)
	}
	return nil
}

// verifySig checks sig over sums against release/allowed_signers of the tag.
func (f *flow) verifySig(ctx context.Context, sums []byte, sig string) error {
	_, err := f.Runner.Run(ctx, Cmd{Dir: f.worktree, Name: "ssh-keygen", Args: []string{"-Y", "verify", "-f",
		filepath.Join(f.worktree, "release", "allowed_signers"), "-I", f.Principal, "-n", "symbolon-release", "-s",
		sig}, Stdin: sums})
	return err
}

func (f *flow) sign(ctx context.Context) error {
	if f.published {
		return nil
	}
	rel, err := f.release(ctx)
	if err != nil {
		return err
	}
	if rel == nil {
		return fmt.Errorf("%w: no release %s", ErrState, f.Tag)
	}
	sumsFile := filepath.Join(f.assets, "SHA256SUMS")
	sums, err := os.ReadFile(sumsFile) //nolint:gosec // G304: below Root
	if err != nil {
		return err
	}
	sig := sumsFile + ".sig"
	if rel.has("SHA256SUMS.sig") {
		up := filepath.Join(filepath.Dir(f.assets), "uploaded.sig")
		if _, err := f.out(ctx, f.Root, "gh", "release", "download", f.Tag, "--repo", f.repo, "--pattern",
			"SHA256SUMS.sig", "--output", up, "--clobber"); err != nil {
			return err
		}
		if err := f.verifySig(ctx, sums, up); err != nil {
			return fmt.Errorf("%w: the draft has a SHA256SUMS.sig that does not verify; delete it (gh release "+
				"delete-asset %s SHA256SUMS.sig): %w", ErrState, f.Tag, err)
		}
		f.status("the draft has a valid signature")
		return f.signPQ(ctx, rel, sums, up)
	}
	if err := f.verifySig(ctx, sums, sig); err != nil {
		_ = os.Remove(sig)
		_, _ = fmt.Fprintf(f.Out, "   touch YubiKey and enter the PIN (release key %s)\n", filepath.Base(f.ReleaseKey))
		if _, err := f.Runner.Run(ctx, Cmd{Dir: f.worktree, Name: "ssh-keygen", Args: []string{"-Y", "sign", "-q",
			"-f", f.ReleaseKey, "-n", "symbolon-release", sumsFile}, Env: []string{"SSH_AUTH_SOCK="},
			Terminal: true}); err != nil {
			return err
		}
		if err := f.verifySig(ctx, sums, sig); err != nil {
			return fmt.Errorf("%w: the new signature does not verify against release/allowed_signers: %w",
				ErrFailed, err)
		}
	}
	remote, err := f.remoteSums(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(remote, sums) {
		return fmt.Errorf("%w: SHA256SUMS of the draft is not the verified one", ErrState)
	}
	if _, err := f.out(ctx, f.Root, "gh", "release", "upload", f.Tag, sig, "--repo", f.repo); err != nil {
		return err
	}
	f.status("uploaded SHA256SUMS.sig")
	return f.signPQ(ctx, rel, sums, sig)
}

// signPQ adds SHA256SUMS.sigs to the draft under a hybrid root (spec/16 PQ-4): the SSHSIG of SHA256SUMS.sig (sig)
// with the SLH-DSA half of the release key from the YubiKey (one more touch and PIN), checked against the newest
// root of the tag before it is uploaded. Under a classical root it does nothing.
func (f *flow) signPQ(ctx context.Context, rel *release, sums []byte, sig string) error {
	root := hybridRoot(filepath.Join(f.worktree, "release", "tuf"))
	if root == nil {
		return nil
	}
	if rel.has(tuf.SigsName) {
		up := filepath.Join(filepath.Dir(f.assets), "uploaded.sigs")
		if _, err := f.out(ctx, f.Root, "gh", "release", "download", f.Tag, "--repo", f.repo, "--pattern",
			tuf.SigsName, "--output", up, "--clobber"); err != nil {
			return err
		}
		b, err := os.ReadFile(up) //nolint:gosec // G304: below Root
		if err != nil {
			return err
		}
		if tuf.VerifyReleaseSignatures(root, sums, b) != nil {
			return fmt.Errorf("%w: the draft has a %s that does not meet the release role; delete it (gh release "+
				"delete-asset %s %s)", ErrState, tuf.SigsName, f.Tag, tuf.SigsName)
		}
		f.status("the draft has valid hybrid signatures")
		return nil
	}
	sigs := filepath.Join(f.assets, tuf.SigsName)
	// An existing file below the threshold stays: sign-release keeps the valid entries of other release keys (a
	// second machine, release threshold 2) and drops the rest.
	if b, err := os.ReadFile(sigs); err != nil || tuf.VerifyReleaseSignatures(root, sums, b) != nil { //nolint:gosec // G304: below Root
		_, _ = fmt.Fprintf(f.Out, "   touch YubiKey and enter the PIN (SLH-DSA half of release key %s)\n",
			filepath.Base(f.ReleaseKey))
		if _, err := f.Runner.Run(ctx, Cmd{Dir: f.worktree, Name: "go", Args: []string{"run", "./cmd/symbolon-tuf",
			"sign-release", "-dir", "release/tuf", "-assets", f.assets, "-sig", sig, "-pq"},
			Env: []string{"SSH_AUTH_SOCK="}, Terminal: true}); err != nil {
			return err
		}
		b, err := os.ReadFile(sigs) //nolint:gosec // G304: below Root
		if err != nil {
			return err
		}
		if tuf.VerifyReleaseSignatures(root, sums, b) != nil {
			return fmt.Errorf("%w: %s does not meet the release role of the newest root (a threshold above 1 "+
				"needs the signature of the second machine first)", ErrFailed, tuf.SigsName)
		}
	}
	if _, err := f.out(ctx, f.Root, "gh", "release", "upload", f.Tag, sigs, "--repo", f.repo); err != nil {
		return err
	}
	f.status("uploaded %s", tuf.SigsName)
	return nil
}

// hybridRoot returns the newest root file of dir (N.root.json) if its keys are hybrid (spec/16 §10), else nil.
func hybridRoot(dir string) []byte {
	entries, _ := os.ReadDir(dir) // none: no root
	var newest int64
	for _, e := range entries {
		v, ok := strings.CutSuffix(e.Name(), ".root.json")
		if n, err := strconv.ParseInt(v, 10, 64); ok && err == nil && n > newest {
			newest = n
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, strconv.FormatInt(newest, 10)+".root.json")) //nolint:gosec // G304: below Root
	s, _, err := tuf.ParseUnverified(b, tuf.RoleRoot)
	if err != nil {
		return nil
	}
	for _, k := range s.Keys {
		if k.IsHybrid() {
			return b
		}
	}
	return nil
}

type job struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}

// publish approves the job publish (environment release) and waits for the release.
func (f *flow) publish(ctx context.Context) error {
	approved := false
	err := f.until(ctx, "publishing "+f.Tag, func() (bool, error) {
		rel, err := f.release(ctx)
		if err != nil {
			return false, err
		}
		if rel != nil && !rel.Draft {
			return true, nil
		}
		r, err := f.releaseRun(ctx)
		if err != nil {
			return false, err
		}
		if r == nil {
			return false, fmt.Errorf("%w: no run of the release workflow for %s", ErrState, f.Tag)
		}
		if r.failed() {
			approved = false // a rerun of publish waits for a new approval
			return false, f.rerun(ctx, r, "the release workflow")
		}
		var pending []struct {
			Environment struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			} `json:"environment"`
		}
		path := "repos/" + f.repo + "/actions/runs/" + strconv.FormatInt(r.ID, 10) + "/pending_deployments"
		if err := f.api(ctx, &pending, path); err != nil {
			return false, err
		}
		for _, p := range pending {
			if p.Environment.Name != "release" || approved {
				continue
			}
			body, _ := json.Marshal(map[string]any{"environment_ids": []int64{p.Environment.ID}, "state": "approved",
				"comment": "SHA256SUMS signed offline after scripts/release-verify.sh"})
			if _, err := f.Runner.Run(ctx, Cmd{Dir: f.Root, Name: "gh", Args: []string{"api", "--method", "POST",
				path, "--input", "-"}, Stdin: body}); err != nil {
				return false, err
			}
			approved = true
			f.status("approved the job publish")
		}
		f.status("waiting for the job publish")
		return false, nil
	})
	if err != nil {
		return err
	}
	f.status("%s is published", f.Tag)
	return nil
}

// newestTargets returns the newest <n>.targets.json among names and n ("" and 0 if there is none).
func newestTargets(names []string) (string, int) {
	best, n := "", 0
	for _, name := range names {
		v, ok := strings.CutSuffix(filepath.Base(name), ".targets.json")
		i, _ := strconv.Atoi(v) // 0 if v is no number: never newest
		if ok && i > n {
			best, n = name, i
		}
	}
	return best, n
}

// inspect reports whether targets metadata is signed and names a target of the tag.
func inspect(b []byte, tag string) (signed bool, has bool, err error) {
	var m struct {
		Signed struct {
			Targets map[string]json.RawMessage `json:"targets"`
		} `json:"signed"`
		Signatures []json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return false, false, fmt.Errorf("%w: targets metadata: %w", ErrState, err)
	}
	for k := range m.Signed.Targets {
		if strings.HasPrefix(k, tag+"/") {
			has = true
		}
	}
	return len(m.Signatures) > 0, has, nil
}

// onMain reports whether the newest targets on main name the release.
func (f *flow) onMain(ctx context.Context) (bool, error) {
	ls, err := f.git(ctx, f.Root, "ls-tree", "--name-only", "refs/remotes/origin/main", "release/tuf/")
	if err != nil {
		return false, err
	}
	file, _ := newestTargets(strings.Fields(ls))
	if file == "" {
		return false, nil
	}
	b, err := f.out(ctx, f.Root, "git", "show", "refs/remotes/origin/main:"+file)
	if err != nil {
		return false, err
	}
	_, has, err := inspect(b, f.Tag)
	return has, err
}

func (f *flow) targets(ctx context.Context) error {
	if f.tufDone {
		return nil
	}
	branch := "tuf-" + f.Tag
	var prs []struct {
		Number int `json:"number"`
	}
	b, err := f.out(ctx, f.Root, "gh", "pr", "list", "--repo", f.repo, "--head", branch, "--state", "open", "--json",
		"number")
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &prs); err != nil {
		return fmt.Errorf("gh pr list: %w", err)
	}
	pr := 0
	if len(prs) > 0 {
		pr = prs[0].Number
	} else if pr, err = f.newTargets(ctx, branch); err != nil {
		return err
	}
	merge, err := f.merge(ctx, pr)
	if err != nil {
		return err
	}
	if _, err := f.out(ctx, f.Root, "gh", "api", "--method", "DELETE", "repos/"+f.repo+"/git/refs/heads/"+
		branch); err != nil {
		f.status("could not delete the branch %s: %v", branch, err)
	}
	return f.until(ctx, "the workflow tuf", func() (bool, error) {
		rs, err := f.runs(ctx, "tuf.yml", "head_sha="+merge)
		if err != nil {
			return false, err
		}
		r := newest(rs, "push")
		if r != nil && r.failed() {
			return false, fmt.Errorf("%w: the workflow tuf: %s", ErrFailed, r.URL)
		}
		done := r != nil && r.ok()
		if !done {
			f.status("waiting for the workflow tuf (%s)", state(r))
		}
		return done, nil
	})
}

// newTargets writes and signs the next targets with the release in a worktree of main, commits, pushes and opens
// the pull request.
func (f *flow) newTargets(ctx context.Context, branch string) (int, error) {
	wt := filepath.Join(f.Root, "out", "release", f.Tag, "tuf")
	if _, err := os.Stat(wt); errors.Is(err, os.ErrNotExist) {
		if _, err := f.git(ctx, f.Root, "worktree", "add", "--quiet", "-B", branch, wt,
			"refs/remotes/origin/main"); err != nil {
			return 0, err
		}
	}
	dir := filepath.Join(wt, "release", "tuf")
	entries, _ := os.ReadDir(dir) // none: reading "" below fails
	var list []string
	for _, e := range entries {
		list = append(list, e.Name())
	}
	file, _ := newestTargets(list)
	b, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // G304: below Root
	if err != nil {
		return 0, err
	}
	signed, has, err := inspect(b, f.Tag)
	if err != nil {
		return 0, err
	}
	env := []string{"SSH_AUTH_SOCK="}
	// Under a hybrid root (spec/16 §10) the targets carry SHA3-256 (PQ-7) and both halves are signed.
	hybrid := hybridRoot(dir) != nil
	if !has {
		args := []string{"run", "./cmd/symbolon-tuf", "release", "-dir", "release/tuf", "-tag", f.Tag, "-assets",
			f.assets, "-expires", "90d"}
		if hybrid {
			args = append(args, "-sha3")
		}
		out, err := f.Runner.Run(ctx, Cmd{Dir: wt, Name: "go", Args: args})
		if err != nil {
			return 0, err
		}
		file, _, _ = strings.Cut(strings.TrimSpace(string(out)), " written")
		file, signed = filepath.Base(file), false
	}
	if !signed {
		_, _ = fmt.Fprintf(f.Out, "   touch YubiKey and enter the PIN (targets key %s)\n", filepath.Base(f.TargetsKey))
		args := []string{"run", "./cmd/symbolon-tuf", "sign", "-dir", "release/tuf", "-key", f.TargetsKey}
		if hybrid {
			args = append(args, "-pq") // and the SLH-DSA half from the same YubiKey (one more touch)
		}
		if _, err := f.Runner.Run(ctx, Cmd{Dir: wt, Name: "go", Args: append(args, filepath.Join("release", "tuf",
			file)), Env: env, Terminal: true}); err != nil {
			return 0, err
		}
	}
	changes, err := f.git(ctx, wt, "status", "--porcelain")
	if err != nil {
		return 0, err
	}
	if changes != "" {
		if _, err := f.git(ctx, wt, "add", filepath.Join("release", "tuf", file)); err != nil {
			return 0, err
		}
		if _, err := f.git(ctx, wt, "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "TUF: "+f.Tag); err != nil {
			return 0, err
		}
	}
	if _, err := f.git(ctx, wt, append(f.https(), "push", "--quiet", "--force", f.remote(),
		"HEAD:refs/heads/"+branch)...); err != nil {
		return 0, err
	}
	body := "Adds the release " + f.Tag + " to the update metadata (" + file + ", signed with the targets key " +
		filepath.Base(f.TargetsKey) + "). The assets were checked against SHA256SUMS and its offline signature; " +
		"scripts/release-verify.sh rebuilt them before.\n\nOpened by symbolon-release."
	out, err := f.out(ctx, f.Root, "gh", "pr", "create", "--repo", f.repo, "--base", "main", "--head", branch,
		"--title", "TUF: "+f.Tag, "--body", body)
	if err != nil {
		return 0, err
	}
	url := strings.TrimSpace(string(out))
	n, err := strconv.Atoi(url[strings.LastIndex(url, "/")+1:])
	if err != nil {
		return 0, fmt.Errorf("%w: gh pr create: %q", ErrState, url)
	}
	f.status("opened %s", url)
	return n, nil
}

// merge waits until every required check of main passed on the pull request, merges it (squash; the owner's
// bypass of the review, like every merge of the owner) and returns the merge commit.
func (f *flow) merge(ctx context.Context, pr int) (string, error) {
	var rules []struct {
		Type       string `json:"type"`
		Parameters struct {
			Checks []struct {
				Context string `json:"context"`
			} `json:"required_status_checks"`
		} `json:"parameters"`
	}
	if err := f.api(ctx, &rules, "repos/"+f.repo+"/rules/branches/main"); err != nil {
		return "", err
	}
	var required []string
	for _, r := range rules {
		for _, c := range r.Parameters.Checks {
			required = append(required, c.Context)
		}
	}
	n := strconv.Itoa(pr)
	err := f.until(ctx, "the checks of pull request #"+n, func() (bool, error) {
		var view struct {
			Head string `json:"headRefOid"`
		}
		b, err := f.out(ctx, f.Root, "gh", "pr", "view", n, "--repo", f.repo, "--json", "headRefOid")
		if err != nil {
			return false, err
		}
		if err := json.Unmarshal(b, &view); err != nil {
			return false, fmt.Errorf("gh pr view: %w", err)
		}
		var checks struct {
			Runs []job `json:"check_runs"`
		}
		if err := f.api(ctx, &checks, "repos/"+f.repo+"/commits/"+view.Head+"/check-runs?per_page=100"); err != nil {
			return false, err
		}
		pending := 0
		for _, c := range checks.Runs {
			switch {
			case c.Status != "completed":
				pending++
			case !slices.Contains([]string{"success", "skipped", "neutral"}, c.Conclusion):
				return false, fmt.Errorf("%w: check %s of pull request #%s: %s", ErrFailed, c.Name, n, c.Conclusion)
			}
		}
		for _, want := range required {
			if !slices.ContainsFunc(checks.Runs, func(c job) bool { return c.Name == want }) {
				pending++
			}
		}
		done := pending == 0 && len(checks.Runs) > 0
		if !done {
			f.status("waiting for the checks of pull request #%s (%d pending)", n, pending)
		}
		return done, nil
	})
	if err != nil {
		return "", err
	}
	if _, err := f.out(ctx, f.Root, "gh", "pr", "merge", n, "--repo", f.repo, "--squash", "--admin"); err != nil {
		return "", err
	}
	var view struct {
		Merge struct {
			OID string `json:"oid"`
		} `json:"mergeCommit"`
	}
	f.status("merged pull request #%s", n)
	b, err := f.out(ctx, f.Root, "gh", "pr", "view", n, "--repo", f.repo, "--json", "mergeCommit")
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(b, &view); err != nil {
		return "", fmt.Errorf("gh pr view: %w", err)
	}
	if view.Merge.OID == "" {
		return "", fmt.Errorf("%w: pull request #%s has no merge commit", ErrState, n)
	}
	return view.Merge.OID, nil
}

// client checks the published metadata like a client until it names the release (the site may lag a few minutes).
func (f *flow) client(ctx context.Context) error {
	return f.until(ctx, "the published update metadata", func() (bool, error) {
		v, err := f.Published(ctx)
		if err != nil {
			f.status("client check: %v", err)
			return false, nil
		}
		f.status("client check: newest release %s", v)
		return !v.Less(f.version), nil
	})
}

// cleanup removes the worktrees, the local branch and the verified assets.
func (f *flow) cleanup(ctx context.Context) error {
	base := filepath.Join(f.Root, "out", "release", f.Tag)
	for _, wt := range []string{filepath.Join(base, "src"), filepath.Join(base, "tuf")} {
		if _, err := os.Stat(wt); err == nil {
			if _, err := f.git(ctx, f.Root, "worktree", "remove", "--force", wt); err != nil {
				return err
			}
		}
	}
	branch, err := f.git(ctx, f.Root, "branch", "--list", "tuf-"+f.Tag)
	if err != nil {
		return err
	}
	if branch != "" {
		if _, err := f.git(ctx, f.Root, "branch", "--quiet", "-D", "tuf-"+f.Tag); err != nil {
			return err
		}
	}
	return os.RemoveAll(base)
}
