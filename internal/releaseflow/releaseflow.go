// Package releaseflow drives a release from the tip of main to published update metadata (docs/betrieb.md
// "Release"): one command for the owner, who only touches the hardware key twice, for the offline signature of
// SHA256SUMS and for the targets metadata. Every step looks at the state on GitHub first and does only what is
// missing, so the command can be run again after any failure and continues where it stopped.
//
// The checks are the existing ones: the release workflow's gate and build, scripts/release-verify.sh on a clean
// worktree of the tag (rebuilds and compares byte for byte), the publish job, symbolon-tuf release (assets against
// the signed SHA256SUMS) and the workflow tuf. This package chains them and waits. What GitHub says decides only when to
// go on, never what is signed or merged (spec/16 UP-18): the owner approves the changes since the last release that was
// signed offline, the tools run from the approved commit, and the pull request must be the commit pushed here.
package releaseflow

import (
	"bytes"
	"cmp"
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
	"github.com/WayneNani/symbolon/internal/tufrepo"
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
	// Trusted is the root built into the program (internal/update/trust.Root), the anchor of release/tuf on main.
	Trusted []byte
	// Confirm asks the owner a yes/no question (rerunning failed jobs).
	Confirm func(question string) bool
	// Ask shows a question and returns the line the owner types; an error without a terminal.
	Ask func(question string) (string, error)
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
	me        account // the owner's gh login
	baseTag   string  // the last release in the signed targets on main ("" none)
	published bool    // the release is published (no draft)
	tufDone   bool    // the targets on main name the release
	worktree  string
	toolDir   string // a clean checkout of the release commit for symbolon-tuf ("" until it is needed)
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
		{"changes since the last signed release", f.review},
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
	msg := line(fmt.Sprintf(format, args...))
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

// fetchMain updates origin/main. --no-tags: tags are fetched one by one, where the flow checks them.
func (f *flow) fetchMain(ctx context.Context) error {
	_, err := f.git(ctx, f.Root, append(f.https(), "fetch", "--quiet", "--no-tags", f.remote(),
		"+refs/heads/main:"+mainRef)...)
	return err
}

func (f *flow) preflight(ctx context.Context) error {
	if !tagRE.MatchString(f.Tag) {
		return fmt.Errorf("%w: tag %q is not vMAJOR.MINOR.PATCH", ErrUsage, f.Tag)
	}
	f.version, _ = tuf.ParseVersion(f.Tag[1:]) // the pattern admits only valid versions
	podman := strings.Fields(f.Podman)
	if len(podman) == 0 {
		return fmt.Errorf("%w: empty podman command", ErrUsage)
	}
	for _, p := range append([]string{"git", "gh", "ssh-keygen", "cosign", "go", "jq", "tar",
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
	if err := f.api(ctx, &f.me, "user"); err != nil {
		return err
	}
	if f.me.Login == "" {
		return fmt.Errorf("%w: gh knows no login", ErrState)
	}
	if err := f.fetchMain(ctx); err != nil {
		return err
	}
	refs, err := f.refs(ctx, f.Tag)
	if err != nil {
		return err
	}
	_, f.tagged = refs["refs/tags/"+f.Tag]
	if f.tagged {
		if _, err := f.git(ctx, f.Root, append(f.https(), "fetch", "--quiet", "--no-tags", f.remote(),
			"+refs/tags/"+f.Tag+":refs/tags/"+f.Tag)...); err != nil {
			return err
		}
		f.sha, err = f.git(ctx, f.Root, "rev-parse", "refs/tags/"+f.Tag+"^{commit}")
	} else {
		f.sha, err = f.git(ctx, f.Root, "rev-parse", mainRef)
	}
	if err != nil {
		return err
	}
	if err := f.newer(ctx); err != nil {
		return err
	}
	rel, err := f.release(ctx)
	if err != nil {
		return err
	}
	f.published = rel != nil && !rel.Draft
	signed, err := f.onMain(ctx)
	if err != nil {
		return err
	}
	f.baseTag = signedBefore(signed, f.version)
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

// refs returns the tags on GitHub that start with prefix and the objects they name.
func (f *flow) refs(ctx context.Context, prefix string) (map[string]string, error) {
	var refs []struct {
		Ref    string `json:"ref"`
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := f.api(ctx, &refs, "repos/"+f.repo+"/git/matching-refs/tags/"+prefix)
	out := map[string]string{}
	for _, r := range refs {
		out[r.Ref] = r.Object.SHA
	}
	return out, err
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
	for r := range refs {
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

type run struct {
	ID         int64     `json:"id"`
	Workflow   int64     `json:"workflow_id"`
	Suite      int64     `json:"check_suite_id"`
	Repo       *repoName `json:"head_repository"` // null if the fork was deleted
	Branch     string    `json:"head_branch"`
	SHA        string    `json:"head_sha"`
	Event      string    `json:"event"`
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
	URL        string    `json:"html_url"`
}

func (r *run) failed() bool { return r.Status == "completed" && r.Conclusion != "success" }
func (r *run) ok() bool     { return r.Conclusion == "success" } // GitHub sets a conclusion once a run completed

// listRuns returns the workflow runs of path that belong to this repository, newest first. Runs of pull requests from
// forks are in the same lists and can carry the same commit and branch name.
func (f *flow) listRuns(ctx context.Context, path string) ([]run, error) {
	var r struct {
		Runs []run `json:"workflow_runs"`
	}
	err := f.api(ctx, &r, path)
	rs := slices.DeleteFunc(r.Runs, func(r run) bool { return !r.Repo.is(f.repo) })
	slices.SortFunc(rs, func(a, b run) int { return cmp.Compare(b.ID, a.ID) })
	return rs, err
}

// runs returns the runs of a workflow for a branch or tag of this repository, newest first.
func (f *flow) runs(ctx context.Context, workflow, ref, query string) ([]run, error) {
	rs, err := f.listRuns(ctx, "repos/"+f.repo+"/actions/workflows/"+workflow+"/runs?per_page=100&branch="+ref+"&"+query)
	return slices.DeleteFunc(rs, func(r run) bool { return r.Branch != ref }), err
}

func newest(rs []run, events ...string) *run {
	for i := range rs {
		if slices.Contains(events, rs[i].Event) {
			return &rs[i]
		}
	}
	return nil
}

// rerun asks whether to rerun the failed jobs of r and does it; false if the owner declines.
func (f *flow) rerun(ctx context.Context, r *run, what string) error {
	if !f.Confirm(line(fmt.Sprintf("%s failed (%s). Rerun the failed jobs?", what, r.URL))) {
		return fmt.Errorf("%w: %s: %s", ErrFailed, what, line(r.URL))
	}
	_, err := f.out(ctx, f.Root, "gh", "run", "rerun", strconv.FormatInt(r.ID, 10), "--failed", "--repo", f.repo)
	f.status("rerunning the failed jobs of %s", what)
	return err
}

// ciRuns are the runs the gate of the release workflow requires for the commit, unless a nightly run, which has both,
// passed. The push run of ci is not one of them: it leaves out what did not change.
var ciRuns = []struct {
	file, what string
	events     []string
}{
	{"ci.yml", "full ci run", []string{"workflow_dispatch"}},
	{"macos.yml", "macos run", []string{"push", "workflow_dispatch"}},
}

// ci waits for the gate of the release workflow (ciRuns) and starts the runs that are missing.
func (f *flow) ci(ctx context.Context) error {
	if f.tagged {
		f.status("the tag exists; the release workflow checked ci")
		return nil
	}
	started := map[string]bool{}
	return f.until(ctx, "ci of "+f.sha, func() (bool, error) {
		nightly, err := f.runs(ctx, "nightly.yml", "main", "head_sha="+f.sha)
		if err != nil || slices.ContainsFunc(nightly, func(r run) bool { return r.ok() }) {
			return err == nil, err
		}
		done, states := true, []string{}
		for _, c := range ciRuns {
			rs, err := f.runs(ctx, c.file, "main", "head_sha="+f.sha)
			if err != nil {
				return false, err
			}
			r := newest(rs, c.events...)
			if r != nil && r.failed() {
				return false, f.rerun(ctx, r, c.what)
			}
			if r == nil && !started[c.file] {
				if _, err := f.out(ctx, f.Root, "gh", "workflow", "run", c.file, "--ref", "main", "--repo",
					f.repo); err != nil {
					return false, err
				}
				started[c.file] = true
				f.status("started a %s", c.what)
			}
			done = done && r != nil && r.ok()
			states = append(states, c.what+" "+state(r))
		}
		if !done {
			f.status("waiting for ci (%s)", strings.Join(states, ", "))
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
	// A run that stopped between tag and push left the tag here.
	old, err := f.tagObject(ctx, f.Tag)
	if err != nil {
		return err
	}
	if old != "" {
		commit, err := f.git(ctx, f.Root, "rev-parse", "refs/tags/"+f.Tag+"^{commit}")
		if err != nil {
			return err
		}
		if commit != f.sha {
			return fmt.Errorf("%w: the tag %s exists here, not on GitHub, and names %s instead of %s; delete it (git tag -d %s)",
				ErrState, f.Tag, commit, f.sha, f.Tag)
		}
	} else if _, err := f.git(ctx, f.Root, "-c", "tag.gpgSign=false", "tag", "-a", f.Tag, "-m",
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
	rs = slices.DeleteFunc(rs, func(r release) bool { return r.Tag != f.Tag })
	if len(rs) > 1 { // gh would pick one of them, the workflow perhaps another
		return nil, fmt.Errorf("%w: %d releases (drafts included) have the tag %s; look at them and delete the wrong one",
			ErrState, len(rs), f.Tag)
	}
	if len(rs) == 0 {
		return nil, nil
	}
	return &rs[0], nil
}

// releaseRun returns the newest run of the release workflow for the tag (nil if there is none yet).
func (f *flow) releaseRun(ctx context.Context) (*run, error) {
	rs, err := f.runs(ctx, "release.yml", f.Tag, "event=push&head_sha="+f.sha)
	return newest(rs, "push"), err
}

func (f *flow) draft(ctx context.Context) error {
	return f.until(ctx, "the draft release of "+f.Tag, func() (bool, error) {
		rel, err := f.release(ctx)
		if err != nil {
			return false, err
		}
		r, err := f.releaseRun(ctx)
		if err != nil {
			return false, err
		}
		// GitHub shows a draft before its files are uploaded: they are complete once the run waits for the approval.
		if rel != nil && !slices.Contains([]string{"queued", "in_progress"}, state(r)) {
			return true, nil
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

// download writes the file name of the release to path.
func (f *flow) download(ctx context.Context, name, path string) error {
	_, err := f.out(ctx, f.Root, "gh", "release", "download", f.Tag, "--repo", f.repo, "--pattern", name, "--output",
		path, "--clobber")
	return err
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
	f.status("rebuilding %s and comparing (5-30 minutes; log: %s)", f.Tag, log)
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
		// --force: git may still know a worktree whose directory was removed.
		if _, err := f.git(ctx, f.Root, "worktree", "add", "--force", "--quiet", "--detach", f.worktree, f.sha); err != nil {
			return err
		}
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
		if err := f.download(ctx, tuf.SigName, up); err != nil {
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
	repo := tufrepo.Repo{Dir: filepath.Join(f.worktree, "release", "tuf"), Trusted: f.Trusted}
	root, hybrid, err := newestRoot(repo)
	if err != nil {
		return err
	}
	if !hybrid {
		return nil
	}
	if rel.has(tuf.SigsName) {
		up := filepath.Join(filepath.Dir(f.assets), "uploaded.sigs")
		if err := f.download(ctx, tuf.SigsName, up); err != nil {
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
		if err := f.tufTool(ctx, true, "sign-release", "-dir", repo.Dir, "-assets", f.assets, "-sig", sig,
			"-pq"); err != nil {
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

// cleanup removes the worktrees, the verified assets and the record of the review.
func (f *flow) cleanup(ctx context.Context) error {
	base := filepath.Join(f.Root, "out", "release", f.Tag)
	for _, wt := range []string{filepath.Join(base, "src"), filepath.Join(base, "tuf"), filepath.Join(base, "tool")} {
		if _, err := os.Stat(wt); err == nil {
			if _, err := f.git(ctx, f.Root, "worktree", "remove", "--force", wt); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(base)
}
