package releaseflow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
)

// The pull request with the new targets (spec/16 UP-18). Anyone can open a pull request with the same branch name from
// a fork, and its workflow runs carry the same commit id if it holds the same commit. The flow therefore never takes
// over the content of a pull request: it signs here, pushes its own commit and merges exactly that commit. The checks
// count only from GitHub Actions runs of this repository.

const (
	mainRef = "refs/remotes/origin/main"
	// actionsApp is the GitHub App id of GitHub Actions (scripts/github-ruleset.sh binds the required checks to it).
	actionsApp = 15368
	// headLag is how many polls GitHub may take to show the pushed commit as the head of the pull request.
	headLag = 10
	// keepFor is the lifetime that signed targets of an interrupted run must have left to be used again.
	keepFor = 80 * 24 * time.Hour
)

// change is the commit with the signed targets.
type change struct {
	file    string // release/tuf/<n>.targets.json
	content []byte
	blob    string // git object of content
	sha     string // the commit, on top of main
}

type pull struct {
	Number  int    `json:"number"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
	Merge   string `json:"merge_commit_sha"`
	URL     string `json:"html_url"`
	Changed int    `json:"changed_files"`
	User    struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		SHA  string    `json:"sha"`
		Repo *repoName `json:"repo"` // null if the fork was deleted
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

type repoName struct {
	FullName string `json:"full_name"`
}

func (r *repoName) is(repo string) bool { return r != nil && strings.EqualFold(r.FullName, repo) }

func (f *flow) targets(ctx context.Context) error {
	if f.tufDone {
		return nil
	}
	// main may have moved since preflight (the rebuild takes long).
	if err := f.fetchMain(ctx); err != nil {
		return err
	}
	if _, err := f.onMain(ctx); err != nil {
		return err
	}
	if f.tufDone {
		f.status("the update metadata on main name the release already")
		return nil
	}
	c, err := f.newTargets(ctx)
	if err != nil {
		return err
	}
	branch := "tuf-" + f.Tag
	if _, err := f.git(ctx, f.Root, append(f.https(), "push", "--quiet", "--force", f.remote(),
		c.sha+":refs/heads/"+branch)...); err != nil {
		return err
	}
	pr, err := f.pullRequest(ctx, branch, c)
	if err != nil {
		return err
	}
	merge, err := f.merge(ctx, pr, c)
	if err != nil {
		return err
	}
	if _, err := f.out(ctx, f.Root, "gh", "api", "--method", "DELETE", "repos/"+f.repo+"/git/refs/heads/"+
		branch); err != nil {
		f.status("could not delete the branch %s: %v", branch, err)
	}
	return f.until(ctx, "the workflow tuf", func() (bool, error) {
		rs, err := f.runs(ctx, "tuf.yml", "main", "head_sha="+merge)
		if err != nil {
			return false, err
		}
		r := newest(rs, "push")
		if r != nil && r.failed() {
			return false, fmt.Errorf("%w: the workflow tuf: %s", ErrFailed, line(r.URL))
		}
		done := r != nil && r.ok()
		if !done {
			f.status("waiting for the workflow tuf (%s)", state(r))
		}
		return done, nil
	})
}

// fresh makes a new worktree of commit below out/release/<tag>.
func (f *flow) fresh(ctx context.Context, name, commit string) (string, error) {
	wt := filepath.Join(f.Root, "out", "release", f.Tag, name)
	if err := os.RemoveAll(wt); err != nil {
		return "", err
	}
	// --force: git may still know the removed worktree.
	_, err := f.git(ctx, f.Root, "worktree", "add", "--force", "--quiet", "--detach", wt, commit)
	return wt, err
}

// tufTool runs symbolon-tuf of the release commit, which the owner approved, never the code of main, which may have
// moved. It runs from a fresh checkout: the one of the rebuild holds the output of build steps.
func (f *flow) tufTool(ctx context.Context, terminal bool, args ...string) error {
	if f.toolDir == "" {
		dir, err := f.fresh(ctx, "tool", f.sha)
		if err != nil {
			return err
		}
		f.toolDir = dir
	}
	_, err := f.Runner.Run(ctx, Cmd{Dir: f.toolDir, Name: "go", Args: append([]string{"run", "./cmd/symbolon-tuf"},
		args...), Env: []string{"SSH_AUTH_SOCK="}, Terminal: terminal})
	return err
}

// newTargets writes and signs the next targets with the release in a fresh worktree of main and commits them. The
// signed file of an interrupted run is used again if it still is what would be signed now.
func (f *flow) newTargets(ctx context.Context) (*change, error) {
	wt, err := f.fresh(ctx, "tuf", mainRef)
	if err != nil {
		return nil, err
	}
	repo := tufrepo.Repo{Dir: filepath.Join(wt, "release", "tuf"), Trusted: f.Trusted}
	root, hybrid, err := newestRoot(repo)
	if err != nil {
		return nil, err
	}
	if err := f.publishedSums(ctx, hybrid); err != nil {
		return nil, err
	}
	args := []string{"release", "-dir", repo.Dir, "-tag", f.Tag, "-assets", f.assets, "-expires", "90d"}
	if hybrid { // spec/16 §10: the targets carry SHA3-256 (PQ-7) and both halves are signed
		args = append(args, "-sha3")
	}
	if err := f.tufTool(ctx, false, args...); err != nil {
		return nil, err
	}
	n, b, err := repo.Latest(tuf.RoleTargets)
	if err != nil {
		return nil, err
	}
	next, _, err := tuf.ParseUnverified(b, tuf.RoleTargets)
	if err != nil {
		return nil, fmt.Errorf("%w: targets metadata: %w", ErrState, err)
	}
	path := repo.Path(n, tuf.RoleTargets)
	c := &change{file: "release/tuf/" + filepath.Base(path)}
	kept := filepath.Join(filepath.Dir(wt), filepath.Base(path))
	c.content, _ = os.ReadFile(kept) //nolint:gosec // G304: below Root; none: not usable
	if old, err := tuf.VerifyMetadata(root, c.content, tuf.RoleTargets); err == nil && usable(old, next) {
		f.status("using %s, signed in an earlier run", filepath.Base(path))
		if err := os.WriteFile(path, c.content, 0o600); err != nil { //nolint:gosec // G703: below Root
			return nil, err
		}
	} else if c.content, err = f.signTargets(ctx, repo.Dir, path, root, hybrid, next); err != nil {
		return nil, err
	} else if err := os.WriteFile(kept, c.content, 0o600); err != nil { //nolint:gosec // G703: below Root
		return nil, err
	}
	return c, f.commit(ctx, wt, c)
}

// publishedSums checks that the release still has the verified SHA256SUMS and takes over its signature files: the
// targets list the published bytes, and the signature may come from an earlier run or another machine. symbolon-tuf
// verifies them.
func (f *flow) publishedSums(ctx context.Context, hybrid bool) error {
	remote, err := f.remoteSums(ctx)
	if err != nil {
		return err
	}
	local, err := os.ReadFile(filepath.Join(f.assets, tuf.SumsName))
	if err != nil {
		return err
	}
	if !bytes.Equal(remote, local) {
		return fmt.Errorf("%w: SHA256SUMS of the release is not the verified one", ErrState)
	}
	names := []string{tuf.SigName}
	if hybrid {
		names = append(names, tuf.SigsName)
	}
	for _, name := range names {
		if err := f.download(ctx, name, filepath.Join(f.assets, name)); err != nil {
			return err
		}
	}
	return nil
}

// usable reports whether the signed targets old are what next (the unsigned targets of now) says, with enough of
// their lifetime left.
func usable(old, next *tuf.Signed) bool {
	exp, _ := time.Parse(tuf.ExpiresLayout, old.Expires) // parsed metadata has a valid expiry; zero is long past
	return time.Until(exp) > keepFor && old.Version == next.Version &&
		reflect.DeepEqual(old.Targets, next.Targets)
}

// signTargets signs the targets next in the file path with the targets key and checks the result.
func (f *flow) signTargets(ctx context.Context, dir, path string, root []byte, hybrid bool, next *tuf.Signed) ([]byte,
	error) {
	_, _ = fmt.Fprintf(f.Out, "   touch YubiKey and enter the PIN (targets key %s)\n", filepath.Base(f.TargetsKey))
	args := []string{"sign", "-dir", dir, "-key", f.TargetsKey}
	if hybrid {
		args = append(args, "-pq") // and the SLH-DSA half from the same YubiKey (one more touch)
	}
	if err := f.tufTool(ctx, true, append(args, path)...); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: below Root
	if err != nil {
		return nil, err
	}
	s, err := tuf.VerifyMetadata(root, b, tuf.RoleTargets)
	if err != nil {
		return nil, fmt.Errorf("%w: the signed targets do not verify: %w", ErrFailed, err)
	}
	if !bytes.Equal(s.Canonical(), next.Canonical()) {
		return nil, fmt.Errorf("%w: the signed targets are not the ones shown", ErrState)
	}
	return b, nil
}

// commit commits the signed targets and checks that the commit adds exactly this file to main.
func (f *flow) commit(ctx context.Context, wt string, c *change) error {
	if _, err := f.git(ctx, wt, "add", "--", c.file); err != nil {
		return err
	}
	if _, err := f.git(ctx, wt, "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "TUF: "+f.Tag); err != nil {
		return err
	}
	ids, err := f.git(ctx, wt, "rev-parse", "HEAD", "HEAD:"+c.file, "HEAD^")
	if err != nil {
		return err
	}
	main, err := f.git(ctx, wt, "rev-parse", mainRef)
	if err != nil {
		return err
	}
	id := strings.Fields(ids + " - - -")
	if id[2] != main {
		return fmt.Errorf("%w: the commit with the targets is not on top of main", ErrState)
	}
	c.sha, c.blob = id[0], id[1]
	diff, err := f.git(ctx, wt, "diff", "--no-ext-diff", "--no-renames", "--name-status", mainRef, c.sha)
	if err != nil {
		return err
	}
	got, err := f.out(ctx, wt, "git", "cat-file", "blob", c.blob)
	if err != nil {
		return err
	}
	if diff != "A\t"+c.file || !bytes.Equal(got, c.content) {
		return fmt.Errorf("%w: the commit with the targets does not just add %s as signed: %s", ErrState, c.file, diff)
	}
	return nil
}

// pullRequest returns the number of our pull request for the pushed commit, opened now or by an earlier run.
func (f *flow) pullRequest(ctx context.Context, branch string, c *change) (int, error) {
	// For the owner only: requests of others with this branch name. Nothing depends on the answer.
	var others []struct {
		Number int     `json:"number"`
		Cross  bool    `json:"isCrossRepository"`
		Author account `json:"author"`
	}
	b, err := f.out(ctx, f.Root, "gh", "pr", "list", "--repo", f.repo, "--head", branch, "--state", "open", "--json",
		"number,author,isCrossRepository")
	if err != nil || json.Unmarshal(b, &others) != nil {
		f.status("could not list the pull requests of others for the branch %s", branch)
	}
	for _, p := range others {
		if p.Cross {
			f.status("ignoring pull request #%d of %s: same branch name, but from a fork", p.Number, p.Author.Login)
		}
	}
	// The filter head=<owner>:<branch> leaves out forks at GitHub, so none can push ours out of the list.
	owner, _, _ := strings.Cut(f.repo, "/")
	var prs []pull
	if err := f.api(ctx, &prs, "repos/"+f.repo+"/pulls?state=open&per_page=100&head="+owner+":"+branch); err != nil {
		return 0, err
	}
	for _, p := range prs {
		if !p.Head.Repo.is(f.repo) || p.Base.Ref != "main" {
			continue
		}
		if p.User.Login != f.me.Login {
			return 0, fmt.Errorf("%w: pull request #%d for the branch %s is by %s, not by you; look at it and close it",
				ErrState, p.Number, branch, line(p.User.Login))
		}
		f.status("pull request #%d of an earlier run gets the new commit", p.Number)
		return p.Number, nil
	}
	var p pull
	err = f.post(ctx, &p, "repos/"+f.repo+"/pulls", map[string]string{"title": "TUF: " + f.Tag, "head": branch,
		"base": "main", "body": "Adds the release " + f.Tag + " to the update metadata (" + filepath.Base(c.file) +
			", signed with the targets key " + filepath.Base(f.TargetsKey) + "). The assets were checked against " +
			"SHA256SUMS and its offline signature; scripts/release-verify.sh rebuilt them before.\n\nOpened by " +
			"symbolon-release."})
	if err != nil {
		return 0, err
	}
	if p.Number == 0 {
		return 0, fmt.Errorf("%w: GitHub answered without a pull request", ErrState)
	}
	f.status("opened %s", p.URL)
	return p.Number, nil
}

// ours checks that the pull request is what this run pushed. It runs right before the merge too, and the merge names
// the commit, so a change in between makes GitHub refuse it.
func (f *flow) ours(ctx context.Context, p *pull, c *change) error {
	var files []struct {
		Name   string `json:"filename"`
		Status string `json:"status"`
		SHA    string `json:"sha"`
	}
	if err := f.api(ctx, &files, fmt.Sprintf("repos/%s/pulls/%d/files?per_page=100", f.repo, p.Number)); err != nil {
		return err
	}
	for _, wrong := range []struct {
		is   bool
		what string
	}{
		{!p.Head.Repo.is(f.repo), "it comes from another repository"},
		{p.User.Login != f.me.Login, "it is by " + p.User.Login},
		{p.Base.Ref != "main", "its base is " + p.Base.Ref},
		{p.Head.SHA != c.sha, "its head is " + p.Head.SHA + ", not the pushed " + c.sha},
		{p.Changed != 1 || len(files) != 1, "it does not change exactly one file"},
	} {
		if wrong.is {
			return fmt.Errorf("%w: pull request #%d is not the one of this run: %s", ErrState, p.Number, line(wrong.what))
		}
	}
	if x := files[0]; x.Name != c.file || x.Status != "added" || x.SHA != c.blob {
		return fmt.Errorf("%w: pull request #%d is not the one of this run: %s %s", ErrState, p.Number, line(x.Status),
			line(x.Name))
	}
	return nil
}

// requiredChecks returns the names of the checks main requires, all of GitHub Actions.
func (f *flow) requiredChecks(ctx context.Context) ([]string, error) {
	var rules []struct {
		Parameters struct {
			Checks []struct {
				Context string `json:"context"`
				App     int64  `json:"integration_id"`
			} `json:"required_status_checks"`
		} `json:"parameters"`
	}
	if err := f.api(ctx, &rules, "repos/"+f.repo+"/rules/branches/main"); err != nil {
		return nil, err
	}
	var required []string
	for _, r := range rules {
		for _, c := range r.Parameters.Checks {
			if c.App != actionsApp {
				return nil, fmt.Errorf("%w: the required check %s is not bound to GitHub Actions (scripts/github-ruleset.sh)",
					ErrState, line(c.Context))
			}
			required = append(required, c.Context)
		}
	}
	return required, nil
}

type job struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	App        struct {
		ID int64 `json:"id"`
	} `json:"app"`
}

// jobs returns the jobs of the newest run of each workflow for our pull request: runs of this repository that the
// owner's account started. Runs of forks and checks of other apps carry the same commit but do not count.
func (f *flow) jobs(ctx context.Context, sha string) ([]job, error) {
	rs, err := f.listRuns(ctx, "repos/"+f.repo+"/actions/runs?per_page=100&event=pull_request&head_sha="+sha+"&actor="+
		f.me.Login)
	if err != nil {
		return nil, err
	}
	var out []job
	seen := map[int64]bool{}
	for _, r := range rs {
		if r.SHA != sha || seen[r.Workflow] {
			continue
		}
		seen[r.Workflow] = true
		var checks struct {
			Runs []job `json:"check_runs"`
		}
		if err := f.api(ctx, &checks, fmt.Sprintf("repos/%s/check-suites/%d/check-runs?per_page=100", f.repo,
			r.Suite)); err != nil {
			return nil, err
		}
		out = append(out, slices.DeleteFunc(checks.Runs, func(c job) bool { return c.App.ID != actionsApp })...)
	}
	return out, nil
}

// merge waits until every required check of main passed on the pushed commit, merges exactly this commit (squash; the
// owner's bypass of the review, like every merge of the owner), checks the result on main and returns the merge commit.
func (f *flow) merge(ctx context.Context, pr int, c *change) (string, error) {
	required, err := f.requiredChecks(ctx)
	if err != nil {
		return "", err
	}
	path := fmt.Sprintf("repos/%s/pulls/%d", f.repo, pr)
	seen, looks := false, 0
	var p pull
	err = f.until(ctx, fmt.Sprintf("the checks of pull request #%d", pr), func() (bool, error) {
		p = pull{}
		if err := f.api(ctx, &p, path); err != nil {
			return false, err
		}
		if p.Merged {
			return true, nil // by hand; what arrived on main is checked below
		}
		if p.State != "open" {
			return false, fmt.Errorf("%w: pull request #%d is %s", ErrState, pr, line(p.State))
		}
		if looks++; !seen && p.Head.SHA != c.sha && looks <= headLag {
			f.status("waiting for GitHub to show the pushed commit")
			return false, nil
		}
		seen = true
		if err := f.ours(ctx, &p, c); err != nil {
			return false, err
		}
		jobs, err := f.jobs(ctx, c.sha)
		if err != nil {
			return false, err
		}
		pending := 0
		for _, j := range jobs {
			switch {
			case j.Status != "completed":
				pending++
			case !slices.Contains([]string{"success", "skipped", "neutral"}, j.Conclusion):
				return false, fmt.Errorf("%w: check %s of pull request #%d: %s", ErrFailed, line(j.Name), pr, line(j.Conclusion))
			}
		}
		for _, want := range required {
			if !slices.ContainsFunc(jobs, func(j job) bool { return j.Name == want }) {
				pending++
			}
		}
		if pending == 0 && len(jobs) > 0 {
			return true, nil
		}
		f.status("waiting for the checks of pull request #%d (%d pending)", pr, pending)
		return false, nil
	})
	if err != nil {
		return "", err
	}
	if !p.Merged {
		if _, err := f.out(ctx, f.Root, "gh", "pr", "merge", strconv.Itoa(pr), "--repo", f.repo, "--squash", "--admin",
			"--match-head-commit", c.sha); err != nil {
			return "", fmt.Errorf("%w (if main has moved, run the command again: the signed targets are kept)", err)
		}
		err := f.until(ctx, fmt.Sprintf("the merge of pull request #%d", pr), func() (bool, error) {
			err := f.api(ctx, &p, path)
			return p.Merged, err
		})
		if err != nil {
			return "", err
		}
	}
	if err := f.fetchMain(ctx); err != nil {
		return "", err
	}
	got, err := f.out(ctx, f.Root, "git", "show", mainRef+":"+c.file)
	if err != nil {
		return "", err
	}
	if p.Merge == "" || !bytes.Equal(got, c.content) {
		return "", fmt.Errorf("%w: main does not hold %s as signed after the merge of pull request #%d; clients refuse "+
			"other targets, look at main", ErrState, c.file, pr)
	}
	f.status("merged pull request #%d", pr)
	return p.Merge, nil
}

// newestRoot returns the newest root file of repo, verified from the built-in root, and whether its keys are hybrid
// (spec/16 §10).
func newestRoot(repo tufrepo.Repo) (file []byte, hybrid bool, err error) {
	s, err := repo.LatestRoot()
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrState, err)
	}
	file, err = os.ReadFile(repo.Path(s.Version, tuf.RoleRoot))
	return file, tufrepo.HybridRoot(s), err
}
