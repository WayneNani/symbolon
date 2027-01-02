package releaseflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
	"github.com/WayneNani/symbolon/internal/tuftest"
)

const (
	cred = "git -c credential.helper= -c credential.helper=!gh auth git-credential "
	view = "git --no-replace-objects -c log.showSignature=false -c core.quotePath=true "
	repo = "o/r"
	tag  = "v0.2.0"
	sha  = "1111111111111111111111111111111111111111"
	// The commit of v0.1.1, its tag object, and the owner's login.
	baseSHA = "0000000000000000000000000000000000000a11"
	baseTag = "00000000000000000000000000000000000007a9"
	me      = "me"

	binary = "binary of the release"
)

var sums = sum([]byte(binary)) + "  symbolon_linux_amd64\n"

func chk(name, status, conclusion string) job {
	j := job{Name: name, Status: status, Conclusion: conclusion}
	j.App.ID = actionsApp
	return j
}

// world is GitHub, git and the owner's machine as the flow sees them. Sleep advances it (tick).
type world struct {
	t     *testing.T
	root  string
	calls []string
	// fail makes the first command containing the key fail.
	fail map[string]bool

	tagged      bool
	otherTags   []string
	ci, nightly []run
	mac         []run // runs of macos.yml
	dispatchOK  bool  // a started full run succeeds
	rel         *release
	relRuns     []run
	draftAfter  int // ticks until the release workflow has made the draft
	pending     bool
	publishFail bool // the job publish fails once
	uploadedSig string
	tuf         *tuftest.Repo // the repository in release/tuf on main (Dir)
	verifyOK    bool
	signOK      bool
	sigValid    func(path string) bool
	checks      []job
	required    []string
	tufRun      *run
	published   tuf.Version
	pubErr      error
	confirm     bool
	mergeOID    string
	ticks       int
	// failAfter makes the first command containing the key fail once a command containing the value ran.
	failAfter map[string]string
	// hideAfter answers an empty list for a command containing the key once a command containing the value ran.
	hideAfter     map[string]string
	dispatchLag   int   // a started full run shows up this many polls later
	relRunLag     bool  // the release run shows up one poll after the tag
	approvalLag   int   // the approval takes this many polls
	tufLag        bool  // the run of tuf shows up one poll after the merge
	prChecks      []job // checks of the pull request when it is opened (nil: keep checks)
	noSums        bool  // release-verify.sh leaves no SHA256SUMS
	dirtyWorktree bool

	// GitHub's pull requests: ours is the one with the pushed commit.
	pulls    []*fakePull
	foreign  string // what gh pr list says about pull requests of others (JSON objects)
	headLag  int    // looks until GitHub shows a pushed commit
	mergeLag int    // looks until a merge shows
	prRuns   []run  // workflow runs for the commit of the pull request (nil: one of this repository)
	onMerge  func() // before GitHub merges
	appID    int64  // the app a required check is bound to
	// The commit in the TUF worktree, and what git says about it instead of the truth.
	commit   string
	pushed   string
	diff     string
	parent   string
	blob     string
	signTool func(args []string) // runs after symbolon-tuf sign

	// The review: tags here and on GitHub, commits (hash, author, address, subject) and changed files.
	localTags  map[string]string
	remoteBase string
	log        []string
	names      []string
	stat       string
	notOnMain  bool
	notSince   bool
	answer     string
	askErr     error
	asked      []string

	// A hybrid root (spec/16 §10) on main and in the tag, its release and targets keys and SHA256SUMS.sigs.
	hybrid       *tuftest.HybridKey
	hybridTarget *tuftest.HybridKey
	pqSignOK     bool   // sign-release -pq writes a SHA256SUMS.sigs that meets the release role
	uploadedSigs string // SHA256SUMS.sigs of the draft
}

type fakePull struct {
	pull
	files []map[string]string
}

// setHybrid makes the root of the tag and of main hybrid.
func (w *world) setHybrid() {
	w.hybrid, w.pqSignOK = tuftest.NewHybridKey(), true
	w.tuf.Dir = w.t.TempDir()
	w.hybridTarget = tuftest.HybridRepo(w.t, time.Now(), w.tuf.Dir, w.hybrid)
}

// good is the valid SHA256SUMS.sig.
func (w *world) good() string {
	k := w.tuf.Release
	if w.hybrid != nil {
		k = w.hybrid.SSH
	}
	return string(k.Armored(tuf.NamespaceRelease, []byte(sums)))
}

// sig writes "good" for the valid signature in the tables.
func (w *world) sig(s string) string { return yes(s == "good", w.good(), s) }

// onMain puts the release into the targets on main.
func (w *world) onMain() {
	if w.hybrid == nil {
		w.tuf.AddRelease("0.2.0", map[string][]byte{"symbolon_linux_amd64": []byte(binary)})
		return
	}
	s := tufrepo.Targets(2, time.Now().Add(time.Hour), map[string]tuf.TargetFile{tag + "/a": tufrepo.FileInfo([]byte("a"))})
	b, err := tufrepo.Sign(context.Background(), tufrepo.Unsigned(s), tuf.RoleTargets, w.hybridTarget.Signer(w.t),
		[]tuf.Key{w.hybridTarget.Key})
	if err != nil {
		w.t.Fatal(err)
	}
	w.write(filepath.Join(w.tuf.Dir, "2.targets.json"), string(b))
}

// noTargets removes the targets from main.
func (w *world) noTargets() {
	files, _ := filepath.Glob(filepath.Join(w.tuf.Dir, "*.targets.json"))
	for _, f := range files {
		_ = os.Remove(f)
	}
}

// writeSrc writes the worktree of the tag.
func (w *world) writeSrc() {
	src := filepath.Join(w.root, "out", "release", tag, "src")
	w.write(filepath.Join(src, "go.mod"), "module x\n\ngo 1.27.5\n")
	w.write(filepath.Join(src, "release", "allowed_signers"), "x")
	w.copyTUF(src)
}

// copyTUF copies release/tuf of main to a worktree.
func (w *world) copyTUF(wt string) {
	files, _ := os.ReadDir(w.tuf.Dir)
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(w.tuf.Dir, f.Name()))
		if err != nil {
			w.t.Fatal(err)
		}
		w.write(filepath.Join(wt, "release", "tuf", f.Name()), string(b))
	}
}

// signSigs is SHA256SUMS.sigs over sums: valid, or with the SLH half broken.
func (w *world) signSigs(sig []byte, ok bool) []byte {
	file, err := os.ReadFile(filepath.Join(w.tuf.Dir, "1.root.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	root, _, err := tuf.ParseUnverified(file, tuf.RoleRoot)
	if err != nil {
		w.t.Fatal(err)
	}
	slh := tufrepo.SLHKeyFile(w.hybrid.WriteSLH(w.t, w.t.TempDir(), "slh"))
	sigFile := filepath.Join(w.t.TempDir(), "sig")
	w.write(sigFile, string(sig))
	b, err := tufrepo.SignRelease(context.Background(), root, []byte(sums), nil,
		tufrepo.Hybrid{SSH: tufrepo.SignatureFile(sigFile), SLH: slh})
	if err != nil {
		w.t.Fatal(err)
	}
	if !ok {
		b = bytes.Replace(b, []byte(`"slh":"`), []byte(`"slh":"00`), 1)
	}
	return b
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, root: t.TempDir(), fail: map[string]bool{}, dispatchOK: true, tuf: tuftest.New(t, time.Now()),
		draftAfter: 1, pending: true, verifyOK: true, signOK: true, confirm: true, answer: tag, appID: actionsApp,
		mergeOID: "2222", published: tuf.Version{Minor: 2}, uploadedSig: "good",
		otherTags: []string{"refs/tags/v0.1.1", "refs/tags/x", "refs/tags/x9.0.0", "refs/tags/v0.1.9"},
		required:  []string{"go", "lint"}, checks: []job{chk("go", "completed", "success"),
			chk("lint", "completed", "skipped")},
		// Oldest first, unlike GitHub: the flow sorts.
		ci: []run{{ID: 1, Event: "push", Status: "completed", Conclusion: "failure"},
			{ID: 5, Event: "push", Status: "completed", Conclusion: "success"}},
		mac:       []run{{ID: 3, Event: "workflow_dispatch", Status: "completed", Conclusion: "success"}},
		localTags: map[string]string{"v0.1.1": baseTag}, remoteBase: baseTag,
		log:   []string{sha, "Me", "Owner@example.org", "a feature"},
		names: []string{"docs/a.md"}, stat: " docs/a.md | 2 +-\n 1 file changed\n",
	}
	w.tuf.AddRelease("0.1.0", map[string][]byte{"a": []byte("0")})
	w.tuf.AddRelease("0.1.1", map[string][]byte{"a": []byte("1")})
	w.sigValid = func(p string) bool {
		b, err := os.ReadFile(p)
		return err == nil && string(b) == w.good()
	}
	return w
}

func (w *world) tick() {
	w.ticks++
	if w.dispatchLag > 0 && w.ci[len(w.ci)-1].ID == 9 {
		w.dispatchLag--
		return
	}
	if w.relRunLag && w.tagged && len(w.relRuns) == 0 {
		w.relRuns = []run{{ID: 70, Event: "push", Status: "in_progress"}}
		return
	}
	if w.approvalLag > 0 && w.called("--method POST") {
		if w.approvalLag--; w.approvalLag == 0 {
			w.rel.Draft, w.pending = false, false
		}
	}
	if w.tufLag && w.tufRun == nil && w.called("gh pr merge") {
		w.tufRun = &run{ID: 80, Event: "push", Status: "queued"}
		return
	}
	for _, rs := range [][]run{w.ci, w.mac} {
		for i := range rs {
			if rs[i].Status != "completed" {
				rs[i].Status, rs[i].Conclusion = "completed", yes(w.dispatchOK, "success", "failure")
			}
		}
	}
	if w.draftAfter > 0 && len(w.relRuns) > 0 {
		w.draftAfter--
		if w.draftAfter == 0 && w.rel == nil {
			w.rel = &release{Tag: tag, Draft: true, Assets: []struct {
				Name string `json:"name"`
			}{{"A"}, {"x"}}}
			w.relRuns[0].Status = "waiting"
		}
	}
	if w.tufRun != nil && w.tufRun.Status != "completed" {
		w.tufRun.Status, w.tufRun.Conclusion = "completed", "success"
	}
	for i := range w.checks {
		if w.checks[i].Status != "completed" {
			w.checks[i].Status, w.checks[i].Conclusion = "completed", "success"
		}
	}
}

func (w *world) write(p, s string) {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func js(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// runsJSON is GitHub's list of runs; what a run leaves empty is filled with an honest one's repository, ref and commit.
func runsJSON(rs []run, ref, commit string) []byte {
	out := []run{}
	for _, r := range rs {
		if r.Repo == nil {
			r.Repo = &repoName{repo}
		}
		r.Branch, r.SHA = cmpOr(r.Branch, ref), cmpOr(r.SHA, commit)
		out = append(out, r)
	}
	return js(map[string]any{"workflow_runs": out})
}

func (w *world) tufWT() string { return filepath.Join(w.root, "out", "release", tag, "tuf") }

// newTargets returns the name of the file the TUF worktree adds to main and its content ("" if none).
func (w *world) newTargets() (string, string) {
	files, _ := filepath.Glob(filepath.Join(w.tufWT(), "release", "tuf", "*.targets.json"))
	for _, f := range files {
		if _, err := os.Stat(filepath.Join(w.tuf.Dir, filepath.Base(f))); err != nil {
			b, _ := os.ReadFile(f)
			return "release/tuf/" + filepath.Base(f), string(b)
		}
	}
	return "", ""
}

// tool runs symbolon-tuf in this process.
func (w *world) tool(c Cmd) ([]byte, error) {
	args := c.Args[2:]
	if c.Dir != filepath.Join(w.root, "out", "release", tag, "tool") {
		w.t.Errorf("symbolon-tuf %s outside the checkout of the release commit: %s", args[0], c.Dir)
	}
	if !slices.Contains(c.Env, "SSH_AUTH_SOCK=") || c.Terminal != (args[0] != "release") {
		w.t.Error("symbolon-tuf with the agent or with the wrong terminal", args)
	}
	i := slices.Index(args, "-pq")
	if args[0] != "release" && (i >= 0) != (w.hybrid != nil) {
		w.t.Error("symbolon-tuf: -pq only under a hybrid root", args)
	}
	var out, errb bytes.Buffer
	env := tufrepo.Env{Stdout: &out, Stderr: &errb, Now: time.Now, Trusted: w.tuf.RootFile(1),
		Signer: func(string) tufrepo.Signer { return w.tuf.Targets[0] }}
	switch {
	case args[0] == "sign-release":
		assets := args[slices.Index(args, "-assets")+1]
		sig, err := os.ReadFile(args[slices.Index(args, "-sig")+1])
		if err != nil {
			return nil, err
		}
		w.write(filepath.Join(assets, tuf.SigsName), string(w.signSigs(sig, w.pqSignOK)))
		return nil, nil
	case args[0] == "sign" && w.hybrid != nil:
		p := args[len(args)-1]
		b, err := os.ReadFile(p)
		if err == nil {
			b, err = tufrepo.Sign(context.Background(), b, tuf.RoleTargets, w.hybridTarget.Signer(w.t), []tuf.Key{w.hybridTarget.Key})
		}
		if err != nil {
			return nil, err
		}
		w.write(p, string(b))
		return nil, nil
	}
	if code := tufrepo.Run(context.Background(), args, env); code != 0 {
		return nil, errors.New(errb.String())
	}
	if args[0] == "sign" && w.signTool != nil {
		w.signTool(args)
	}
	return out.Bytes(), nil
}

// tufCommands are the git and GitHub commands of the pull request with the targets.
func (w *world) tufCommands(line string, c Cmd) ([]byte, error, bool) { //nolint:revive // the error is an answer
	file, content := w.newTargets()
	api := strings.TrimPrefix(line, "gh api ")
	const push = cred + "push --quiet --force https://github.com/o/r.git "
	switch {
	case line == "git worktree add --force --quiet --detach "+w.tufWT()+" refs/remotes/origin/main":
		w.copyTUF(w.tufWT())
	case line == "git worktree add --force --quiet --detach "+filepath.Join(w.root, "out", "release", tag, "tool")+" "+sha:
		w.write(filepath.Join(c.Args[len(c.Args)-2], "go.mod"), "module x\n")
	case line == "git add -- "+file:
	case line == "git -c commit.gpgsign=false commit --quiet -m TUF: "+tag:
		w.commit = "c" + sum([]byte(content))[:39]
	case line == "git rev-parse HEAD HEAD:"+file+" HEAD^":
		return []byte(w.commit + "\n" + "b10b\n" + cmpOr(w.parent, sha) + "\n"), nil, true
	case line == "git diff --no-ext-diff --no-renames --name-status refs/remotes/origin/main "+w.commit:
		return []byte(cmpOr(w.diff, "A\t"+file) + "\n"), nil, true
	case line == "git cat-file blob b10b":
		return []byte(cmpOr(w.blob, content)), nil, true
	case strings.HasPrefix(line, push) && line == push+w.commit+":refs/heads/tuf-"+tag:
		w.pushed = w.commit
		for _, p := range w.pulls {
			if p.Head.Repo.is(repo) {
				p.Head.SHA = w.pushed
				p.files = []map[string]string{{"filename": file, "status": "added", "sha": "b10b"}}
			}
		}
	case line == "gh pr list --repo o/r --head tuf-"+tag+" --state open --json number,author,isCrossRepository":
		return []byte("[" + w.foreign + "]"), nil, true
	case api == "repos/o/r/pulls?state=open&per_page=100&head=o:tuf-"+tag:
		return js(w.pulls), nil, true
	case line == "gh api --method POST repos/o/r/pulls --input -":
		var body struct{ Title, Head, Base, Body string }
		if err := json.Unmarshal(c.Stdin, &body); err != nil || body.Title != "TUF: "+tag || body.Head != "tuf-"+tag ||
			body.Base != "main" || !strings.Contains(body.Body, "Opened by symbolon-release.") {
			w.t.Errorf("pull request %s", c.Stdin)
		}
		p := w.addPull(12)
		if w.prChecks != nil {
			w.checks = w.prChecks
		}
		return js(p), nil, true
	case api == "repos/o/r/rules/branches/main":
		var checks []map[string]any
		for _, r := range w.required {
			checks = append(checks, map[string]any{"context": r, "integration_id": w.appID})
		}
		return js([]map[string]any{{"type": "deletion"},
			{"type": "required_status_checks", "parameters": map[string]any{"required_status_checks": checks}}}), nil, true
	case api == "repos/o/r/actions/runs?per_page=100&event=pull_request&head_sha="+w.commit+"&actor="+me:
		rs := w.prRuns
		if rs == nil {
			rs = []run{{ID: 90, Workflow: 1, Suite: 500}}
		}
		return runsJSON(rs, "tuf-"+tag, w.commit), nil, true
	case api == "repos/o/r/check-suites/500/check-runs?per_page=100":
		return js(map[string]any{"check_runs": w.checks}), nil, true
	case strings.HasPrefix(line, "gh pr merge "):
		for _, c := range w.checks {
			if c.Status != "completed" {
				w.t.Errorf("merged with the check %s %s", c.Name, c.Status)
			}
		}
		for _, r := range w.required {
			if !slices.ContainsFunc(w.checks, func(c job) bool { return c.Name == r }) {
				w.t.Errorf("merged without the required check %s", r)
			}
		}
		if w.onMerge != nil {
			w.onMerge()
		}
		for _, p := range w.pulls {
			if line != fmt.Sprintf("gh pr merge %d --repo o/r --squash --admin --match-head-commit %s", p.Number, w.commit) {
				continue
			}
			if p.Head.SHA != w.commit {
				return nil, errors.New("head branch was modified"), true
			}
			w.mergePull(p)
			return nil, nil, true
		}
		w.t.Errorf("merged %s", line)
	default:
		for _, p := range w.pulls {
			switch api {
			case fmt.Sprintf("repos/o/r/pulls/%d", p.Number):
				q := p.pull
				if w.headLag > 0 {
					w.headLag--
					q.Head.SHA = "01d"
				}
				if q.Merged && w.mergeLag > 0 {
					w.mergeLag--
					q.Merged, q.State, q.Merge = false, "open", ""
				}
				return js(q), nil, true
			case fmt.Sprintf("repos/o/r/pulls/%d/files?per_page=100", p.Number):
				return js(p.files), nil, true
			}
		}
		return nil, nil, false
	}
	return nil, nil, true
}

// addPull opens our pull request for the pushed commit.
func (w *world) addPull(n int) *fakePull {
	file, _ := w.newTargets()
	p := &fakePull{files: []map[string]string{{"filename": file, "status": "added", "sha": "b10b"}}}
	p.Number, p.State, p.URL, p.Changed, p.Base.Ref, p.User.Login = n, "open", fmt.Sprintf("https://x/pull/%d", n), 1, "main", me
	p.Head.SHA, p.Head.Repo = w.pushed, &repoName{repo}
	w.pulls = append(w.pulls, p)
	return p
}

func (w *world) mergePull(p *fakePull) {
	file, content := w.newTargets()
	w.write(filepath.Join(w.tuf.Dir, filepath.Base(file)), content)
	p.Merged, p.State, p.Merge = true, "closed", w.mergeOID
	if !w.tufLag {
		w.tufRun = &run{ID: 80, Event: "push", Status: "queued"}
	}
}

func (w *world) Run(_ context.Context, c Cmd) ([]byte, error) {
	line := c.Name + " " + strings.Join(c.Args, " ")
	w.calls = append(w.calls, line)
	where := strings.ReplaceAll(line, w.root, "ROOT") + " " // the path of the test has its name in it
	for k := range w.fail {
		if strings.Contains(where, k) {
			delete(w.fail, k)
			return nil, errors.New("boom: " + k)
		}
	}
	for k, after := range w.failAfter {
		if strings.Contains(where, k) && w.called(after) {
			delete(w.failAfter, k)
			return nil, errors.New("boom: " + k)
		}
	}
	for k, after := range w.hideAfter {
		if strings.Contains(line, k) && w.called(after) {
			if strings.Contains(line, "/runs?") {
				return runsJSON(nil, "", ""), nil
			}
			return []byte("[]"), nil
		}
	}
	src := filepath.Join(w.root, "out", "release", tag, "src")
	assets := filepath.Join(src, "out", "release-verify", tag, "assets")
	api := strings.TrimPrefix(line, "gh api ")
	if b, err, ok := w.tufCommands(line, c); ok {
		return b, err
	}
	switch {
	case line == "gh api user":
		return js(account{me, 7}), nil
	case line == "gh repo view --json nameWithOwner --jq .nameWithOwner":
		return []byte(repo + "\n"), nil
	case strings.HasPrefix(line, cred+"fetch --quiet --no-tags https://github.com/o/r.git +refs/"):
		return nil, nil
	case line == cred+"fetch --quiet --no-tags https://github.com/o/r.git refs/tags/v0.1.1:refs/tags/v0.1.1":
		w.localTags["v0.1.1"] = w.remoteBase
		return nil, nil
	case strings.HasPrefix(line, "git for-each-ref --format=%(objectname) refs/tags/"):
		return []byte(w.localTags[strings.TrimPrefix(c.Args[2], "refs/tags/")] + "\n"), nil
	case api == "repos/o/r/git/matching-refs/tags/v0.1.1":
		refs := []map[string]any{{"ref": "refs/tags/v0.1.10", "object": map[string]string{"sha": "f"}}}
		if w.remoteBase != "" {
			refs = append(refs, map[string]any{"ref": "refs/tags/v0.1.1", "object": map[string]string{"sha": w.remoteBase}})
		}
		return js(refs), nil
	case line == "git rev-parse refs/tags/v0.1.1^{commit}":
		return []byte(baseSHA + "\n"), nil
	case line == "git merge-base --is-ancestor "+sha+" refs/remotes/origin/main" && !w.notOnMain,
		line == "git merge-base --is-ancestor "+baseSHA+" "+sha && !w.notSince:
		return nil, nil
	case strings.HasPrefix(line, "git merge-base --is-ancestor "):
		return nil, errors.New("exit status 1")
	case line == "git config user.email":
		return []byte("owner@example.org\n"), nil
	case strings.HasPrefix(line, view+"log "):
		return []byte(yes(len(w.log) > 0, strings.Join(w.log, "\x00")+"\x00", "")), nil
	case strings.HasPrefix(line, view+"diff ") && strings.Contains(line, " --name-only -z "):
		return []byte(strings.Join(w.names, "\x00") + "\x00"), nil
	case strings.HasPrefix(line, view+"diff ") && strings.Contains(line, " --stat=120 "):
		return []byte(w.stat), nil
	case api == "repos/o/r/git/matching-refs/tags/"+tag:
		if w.tagged {
			return js([]map[string]string{{"ref": "refs/tags/" + tag}}), nil
		}
		return js([]map[string]string{{"ref": "refs/tags/" + tag + "0"}}), nil
	case api == "repos/o/r/git/matching-refs/tags/v":
		var refs []map[string]string
		for _, r := range append(w.otherTags, yes(w.tagged, "refs/tags/"+tag, "refs/tags/v0.0.1")) {
			refs = append(refs, map[string]string{"ref": r})
		}
		return js(refs), nil
	case line == "git rev-parse refs/tags/"+tag+"^{commit}":
		return []byte(yes(w.tagged || w.localTags[tag] == "", sha, w.localTags[tag]) + "\n"), nil
	case line == "git rev-parse refs/remotes/origin/main":
		return []byte(sha + "\n"), nil
	case api == "repos/o/r/releases?per_page=100":
		rs := []release{{Tag: "v1.0.0"}, {Tag: "v0.1.1"}}
		if w.rel != nil {
			rs = append(rs, *w.rel)
		}
		return js(rs), nil
	case line == "git ls-tree -z --name-only refs/remotes/origin/main release/tuf/":
		files, _ := os.ReadDir(w.tuf.Dir)
		names := []string{"release/tuf/pq-credentials.json", "release/tuf/x.targets.json"}
		for _, f := range files {
			names = append(names, "release/tuf/"+f.Name())
		}
		return []byte(strings.Join(names, "\x00") + "\x00"), nil
	case strings.HasPrefix(line, "git show refs/remotes/origin/main:release/tuf/"):
		return os.ReadFile(filepath.Join(w.tuf.Dir, filepath.Base(line)))
	case api == "repos/o/r/actions/workflows/nightly.yml/runs?per_page=100&branch=main&head_sha="+sha:
		return runsJSON(w.nightly, "main", sha), nil
	case strings.HasPrefix(line, "gh run rerun "):
		for _, rs := range [][]run{w.ci, w.mac, w.relRuns} {
			for i := range rs {
				if strings.HasPrefix(line, fmt.Sprintf("gh run rerun %d ", rs[i].ID)) {
					rs[i].Status, rs[i].Conclusion = "in_progress", ""
				}
			}
		}
		if w.rel != nil {
			w.relRuns[0].Status = "waiting"
		}
		return nil, nil
	case line == "gh workflow run ci.yml --ref main --repo o/r":
		w.ci = append(w.ci, run{ID: 9, Event: "workflow_dispatch", Status: "queued"})
		return nil, nil
	case line == "gh workflow run macos.yml --ref main --repo o/r":
		w.mac = append(w.mac, run{ID: 10, Event: "workflow_dispatch", Status: "queued"})
		return nil, nil
	case api == "repos/o/r/actions/workflows/macos.yml/runs?per_page=100&branch=main&head_sha="+sha:
		return runsJSON(w.mac, "main", sha), nil
	case api == "repos/o/r/actions/workflows/ci.yml/runs?per_page=100&branch=main&head_sha="+sha && w.dispatchLag > 0:
		return runsJSON(slices.DeleteFunc(slices.Clone(w.ci), func(r run) bool { return r.ID == 9 }), "main", sha), nil
	case api == "repos/o/r/actions/workflows/ci.yml/runs?per_page=100&branch=main&head_sha="+sha:
		return runsJSON(w.ci, "main", sha), nil
	case strings.HasPrefix(line, "git -c tag.gpgSign=false tag -a "+tag+" -m Symbolon 0.2.0 "+sha):
		return nil, nil
	case line == cred+"push --quiet https://github.com/o/r.git refs/tags/"+tag:
		w.tagged = true
		if !w.relRunLag {
			w.relRuns = []run{{ID: 70, Event: "push", Status: "in_progress"}}
		}
		return nil, nil
	case api == "repos/o/r/actions/workflows/release.yml/runs?per_page=100&branch="+tag+"&event=push&head_sha="+sha:
		return runsJSON(w.relRuns, tag, sha), nil
	case line == "git worktree add --force --quiet --detach "+src+" "+sha:
		w.writeSrc()
		return nil, nil
	case line == "git rev-parse --show-toplevel HEAD":
		top, _ := filepath.EvalSymlinks(c.Dir)
		return []byte(top + "\n" + sha + "\n"), nil
	case line == "git status --porcelain --untracked-files=no":
		if w.dirtyWorktree {
			return []byte(" M go.mod\n"), nil
		}
		return nil, nil
	case line == "gh release download "+tag+" --repo o/r --pattern SHA256SUMS --output -":
		return []byte(sums), nil
	case c.Name == "scripts/release-verify.sh":
		if !slices.Contains(c.Env, "TZ=UTC") || !slices.Contains(c.Env, "GOTOOLCHAIN=go1.27.5") || c.Log == "" {
			w.t.Errorf("release-verify: env %v, log %q", c.Env, c.Log)
		}
		if !w.noSums {
			w.write(filepath.Join(assets, "SHA256SUMS"), sums)
			w.write(filepath.Join(assets, "symbolon_linux_amd64"), binary)
		}
		if !w.verifyOK {
			return nil, errors.New("mismatch")
		}
		return nil, nil
	case strings.HasPrefix(line, "gh release download "+tag+" --repo o/r --pattern SHA256SUMS.sig --output "):
		w.write(c.Args[len(c.Args)-2], w.sig(w.uploadedSig))
		return nil, nil
	case strings.HasPrefix(line, "ssh-keygen -Y verify -f "+filepath.Join(src, "release", "allowed_signers")+
		" -I release@symbolon.space -n symbolon-release -s "):
		if string(c.Stdin) != sums || !w.sigValid(c.Args[len(c.Args)-1]) {
			return nil, errors.New("bad signature")
		}
		return nil, nil
	case strings.HasPrefix(line, "ssh-keygen -Y sign "):
		if !c.Terminal || !slices.Contains(c.Env, "SSH_AUTH_SOCK=") {
			w.t.Error("ssh-keygen sign without the terminal or with the agent")
		}
		if _, err := os.Stat(c.Args[len(c.Args)-1] + ".sig"); err == nil {
			return nil, errors.New("the signature exists")
		}
		w.write(c.Args[len(c.Args)-1]+".sig", yes(w.signOK, w.good(), "bad"))
		return nil, nil
	case strings.HasPrefix(line, "go run ./cmd/symbolon-tuf "):
		return w.tool(c)
	case line == "gh release upload "+tag+" "+filepath.Join(assets, tuf.SigsName)+" --repo o/r":
		w.rel.Assets = append(w.rel.Assets, struct {
			Name string `json:"name"`
		}{tuf.SigsName})
		b, err := os.ReadFile(filepath.Join(assets, tuf.SigsName))
		w.uploadedSigs = string(b)
		return nil, err
	case strings.HasPrefix(line, "gh release download "+tag+" --repo o/r --pattern "+tuf.SigsName+" --output "):
		w.write(c.Args[len(c.Args)-2], w.uploadedSigs)
		return nil, nil
	case line == "gh release upload "+tag+" "+filepath.Join(assets, "SHA256SUMS.sig")+" --repo o/r":
		w.rel.Assets = append(w.rel.Assets, struct {
			Name string `json:"name"`
		}{"x"}, struct {
			Name string `json:"name"`
		}{"SHA256SUMS.sig"})
		return nil, nil
	case api == "repos/o/r/actions/runs/70/pending_deployments":
		if !w.pending {
			return js([]any{}), nil
		}
		return js([]map[string]any{{"environment": map[string]any{"id": 3, "name": "zzz"}},
			{"environment": map[string]any{"id": 2, "name": "aaa"}},
			{"environment": map[string]any{"id": 4, "name": "release"}}}), nil
	case line == "gh api --method POST repos/o/r/actions/runs/70/pending_deployments --input -":
		var body struct {
			IDs   []int64 `json:"environment_ids"`
			State string  `json:"state"`
		}
		if err := json.Unmarshal(c.Stdin, &body); err != nil || body.State != "approved" || body.IDs[0] != 4 {
			w.t.Errorf("approval %s", c.Stdin)
		}
		if !w.rel.has("SHA256SUMS.sig") || w.hybrid != nil && !w.rel.has(tuf.SigsName) {
			w.t.Error("approved without the offline signature")
		}
		if w.approvalLag > 0 {
			return nil, nil
		}
		w.pending = false
		if w.publishFail {
			w.publishFail = false
			w.relRuns[0].Status, w.relRuns[0].Conclusion = "completed", "failure"
			w.pending = true
			return nil, nil
		}
		w.rel.Draft = false
		return nil, nil
	case line == "gh api --method DELETE repos/o/r/git/refs/heads/tuf-"+tag:
		return nil, nil
	case api == "repos/o/r/actions/workflows/tuf.yml/runs?per_page=100&branch=main&head_sha="+w.mergeOID:
		if w.tufRun == nil {
			return runsJSON(nil, "", ""), nil
		}
		return runsJSON([]run{*w.tufRun}, "main", w.mergeOID), nil
	case strings.HasPrefix(line, "git worktree remove --force "):
		if _, err := os.Stat(c.Args[len(c.Args)-1]); err != nil {
			return nil, err
		}
		return nil, os.RemoveAll(c.Args[len(c.Args)-1])
	}
	w.t.Fatalf("unexpected command: %s", line)
	return nil, nil
}

func (w *world) config() (Config, *bytes.Buffer) {
	var out bytes.Buffer
	key := filepath.Join(w.root, "key")
	w.write(key, "handle")
	return Config{Tag: tag, Root: w.root, ReleaseKey: key, TargetsKey: key, Runner: w, Out: &out,
		Poll: time.Second, Wait: 20 * time.Second,
		Trusted:  w.tuf.RootFile(1),
		Confirm:  func(string) bool { return w.confirm },
		Ask:      func(q string) (string, error) { w.asked = append(w.asked, q); return w.answer + "\n", w.askErr },
		Sleep:    func(context.Context, time.Duration) error { w.tick(); return nil },
		LookPath: func(p string) (string, error) { return "/usr/bin/" + p, nil },
		Published: func(context.Context) (tuf.Version, error) {
			if w.pubErr != nil {
				err := w.pubErr
				w.pubErr = nil
				return tuf.Version{}, err
			}
			return w.published, nil
		},
	}, &out
}

func (w *world) called(sub string) bool {
	return slices.ContainsFunc(w.calls, func(c string) bool { return strings.Contains(c, sub) })
}

func TestFullRelease(t *testing.T) {
	w := newWorld(t)
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"gh workflow run ci.yml", "tag -a " + tag, "scripts/release-verify.sh",
		"ssh-keygen -Y sign", "gh release upload", "--method POST", "symbolon-tuf release", "symbolon-tuf sign",
		"gh pr merge 12", "--method DELETE"} {
		if !w.called(want) {
			t.Errorf("not called: %s", want)
		}
	}
	if _, err := os.Stat(filepath.Join(w.root, "out", "release", tag)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the release directory is left", err)
	}
	want := strings.ReplaceAll(`== preflight
   v0.2.0 at 111111111111 (tag new, release not published, update metadata missing)
== changes since the last signed release
   changes since v0.1.1 (0000000000000000000000000000000000000a11), the last release signed offline:

     111111111111 Me <Owner@example.org>: a feature

    docs/a.md | 2 +-
    1 file changed

   1 commits, 0 of them not by you (marked !; the author of a commit is only a claim)
   read the changes: git diff 0000000000000000000000000000000000000a11 1111111111111111111111111111111111111111
== ci of the commit
   started a full ci run
   waiting for ci (full ci run missing, macos run success)
== tag
   pushed v0.2.0
== draft release
   waiting for the release workflow (in_progress)
== rebuild and compare (scripts/release-verify.sh)
   rebuilding v0.2.0 and comparing (5-30 minutes; log: ROOT/out/release/v0.2.0/verify.log)
   all assets and the server image match the local build
== offline signature of SHA256SUMS
   touch YubiKey and enter the PIN (release key key)
   uploaded SHA256SUMS.sig
== publish
   approved the job publish
   waiting for the job publish
   v0.2.0 is published
== update metadata (TUF targets)
   touch YubiKey and enter the PIN (targets key key)
   opened https://x/pull/12
   merged pull request #12
   waiting for the workflow tuf (queued)
== client check of the published metadata
   client check: newest release 0.2.0
== clean up
release v0.2.0 is published and in the update metadata
`, "ROOT", w.root)
	if out.String() != want {
		t.Errorf("output:\n%s\nwant:\n%s", out, want)
	}
}

// TestResume: everything done before, a second run changes nothing and checks the client.
func TestResume(t *testing.T) {
	w := newWorld(t)
	w.tagged, w.rel = true, &release{Tag: tag}
	w.onMain()
	cfg, out := w.config()
	cfg.Sleep, cfg.Podman, cfg.Poll, cfg.Wait = nil, "", 0, 0 // the defaults; nothing waits
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, not := range []string{"gh workflow", "tag -a", "scripts/release-verify.sh " + tag, "ssh-keygen", "gh pr",
		"worktree add"} {
		if w.called(not) {
			t.Errorf("called: %s", not)
		}
	}
	for _, want := range []string{"the tag exists; the release workflow checked ci",
		"published and in the update metadata: nothing to verify"} {
		if !strings.Contains(out.String(), want) {
			t.Error(out)
		}
	}
}

// TestResumeDraft: the tag and a signed draft exist, the verification is recorded; the run approves and goes on.
func TestResumeDraft(t *testing.T) {
	w := newWorld(t)
	w.tagged, w.draftAfter = true, 0
	w.rel = &release{Tag: tag, Draft: true}
	w.rel.Assets = append(w.rel.Assets, struct {
		Name string `json:"name"`
	}{"x"}, struct {
		Name string `json:"name"`
	}{"SHA256SUMS.sig"})
	w.uploadedSig = "good"
	w.relRuns = []run{{ID: 70, Event: "push", Status: "waiting"}}
	w.addPull(12) // of the earlier run, with another commit
	src := filepath.Join(w.root, "out", "release", tag, "src")
	w.writeSrc()
	dir := filepath.Join(src, "out", "release-verify", tag)
	w.write(filepath.Join(dir, "assets", "SHA256SUMS"), sums)
	w.write(filepath.Join(dir, "assets", "symbolon_linux_amd64"), binary)
	w.write(filepath.Join(dir, "verified"), sum([]byte(sums)))
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, not := range []string{"scripts/release-verify.sh " + tag, "ssh-keygen -Y sign", "gh release upload",
		"POST repos/o/r/pulls"} {
		if w.called(not) {
			t.Errorf("called: %s", not)
		}
	}
	if !w.called("--method POST") || !w.called("gh pr merge 12") {
		t.Error("not approved or not merged")
	}
	for _, want := range []string{"already verified (SHA256SUMS ", "the draft has a valid signature"} {
		if !strings.Contains(out.String(), want) {
			t.Error(out)
		}
	}
}

// TestResumeLocalSig: a valid signature from an earlier run is uploaded without a new touch; an invalid one is
// replaced. A marker of another SHA256SUMS does not skip the check.
func TestResumeLocalSig(t *testing.T) {
	for _, tc := range []struct{ marker, sig string }{{"0", "good"}, {"z", "good"}, {"0", "bad"}} {
		testResumeLocalSig(t, tc.marker, tc.sig)
	}
}

func testResumeLocalSig(t *testing.T, marker, sig string) {
	w := newWorld(t)
	w.tagged, w.draftAfter, w.relRuns = true, 0, []run{{ID: 70, Event: "push", Status: "waiting"}}
	w.rel = &release{Tag: tag, Draft: true}
	assets := filepath.Join(w.root, "out", "release", tag, "src", "out", "release-verify", tag, "assets")
	w.write(filepath.Join(assets, "SHA256SUMS.sig"), w.sig(sig))
	w.onMain()
	w.write(filepath.Join(filepath.Dir(assets), "verified"), marker) // "0" sorts before every sum, "z" after
	cfg, out := w.config()
	cfg.Out = out
	// The worktree exists from the earlier run.
	w.writeSrc()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("ssh-keygen -Y sign") != (sig == "bad") || !w.called("gh release upload") ||
		!w.called("scripts/release-verify.sh "+tag) {
		t.Error(w.calls)
	}
}

// TestNightly: a successful nightly run has ci and macos; neither is started.
func TestNightly(t *testing.T) {
	w := newWorld(t)
	w.nightly = []run{{ID: 6, Event: "schedule", Status: "completed", Conclusion: "success"}}
	w.ci = append(w.ci, run{ID: 4, Event: "workflow_dispatch", Status: "completed", Conclusion: "failure"})
	w.mac = nil
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("gh workflow run") {
		t.Error("started a run although nightly passed")
	}
}

// TestRerun: a failed ci run, a failed release run and a failed publish are rerun after confirmation.
func TestRerun(t *testing.T) {
	w := newWorld(t)
	w.mac[0].Conclusion = "cancelled" // GitHub had no Mac
	w.publishFail = true
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(strings.Join(w.calls, "\n"), "gh run rerun"); n != 2 {
		t.Errorf("%d reruns", n)
	}
	if n := strings.Count(strings.Join(w.calls, "\n"), "pending_deployments --input"); n != 2 {
		t.Errorf("%d approvals", n)
	}
	if !strings.Contains(out.String(), "rerunning the failed jobs of macos run") {
		t.Error(out)
	}
}

// TestReleaseRunRerun: a failed release workflow before the draft is rerun.
func TestReleaseRunRerun(t *testing.T) {
	w := newWorld(t)
	w.tagged, w.draftAfter = true, 0
	w.relRuns = []run{{ID: 70, Event: "push", Status: "completed", Conclusion: "failure"}}
	w.onMain()
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.rel == nil && w.relRuns[0].Status == "in_progress" {
			w.rel = &release{Tag: tag, Draft: true}
			w.relRuns[0].Status = "waiting"
		}
		w.tick()
		return nil
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !w.called("gh run rerun 70") {
		t.Error("not rerun")
	}
}

// TestDraftUploading: GitHub shows the draft while the workflow still uploads its files (v0.2.0); the check waits.
func TestDraftUploading(t *testing.T) {
	w := newWorld(t)
	w.tagged, w.draftAfter = true, 0
	w.rel = &release{Tag: tag, Draft: true}
	w.relRuns = []run{{ID: 70, Event: "push", Status: "in_progress"}}
	w.onMain()
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.relRuns[0].Status == "in_progress" {
			if w.called("scripts/release-verify.sh") {
				t.Error("checked an unfinished draft")
			}
			w.relRuns[0].Status = "waiting"
		}
		w.tick()
		return nil
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "waiting for the release workflow (in_progress)") {
		t.Error(out)
	}
}

func TestErrors(t *testing.T) {
	cases := map[string]struct {
		set  func(*world, *Config)
		want error
		msg  string
	}{
		"tag":             {func(_ *world, c *Config) { c.Tag = "v1.02.0" }, ErrUsage, "not vMAJOR"},
		"podman":          {func(_ *world, c *Config) { c.Podman = " " }, ErrUsage, "empty podman"},
		"tool":            {func(_ *world, c *Config) { c.LookPath = func(string) (string, error) { return "", os.ErrNotExist } }, ErrUsage, "git is not installed"},
		"key":             {func(_ *world, c *Config) { c.TargetsKey = "/nonexistent" }, ErrUsage, "key handle"},
		"old tag":         {func(w *world, _ *Config) { w.otherTags = append(w.otherTags, "refs/tags/v0.2.0") }, ErrUsage, "not newer"},
		"ci declined":     {func(w *world, _ *Config) { w.mac[0].Conclusion = "failure"; w.confirm = false }, ErrFailed, "macos run"},
		"full run failed": {func(w *world, _ *Config) { w.dispatchOK = false; w.confirm = false }, ErrFailed, "full ci run"},
		"ci timeout":      {func(w *world, _ *Config) { w.dispatchLag = 1 << 30 }, ErrTimeout, "ci of"},
		"no draft":        {func(w *world, _ *Config) { w.draftAfter = 0 }, ErrTimeout, "draft release"},
		"release ok, no draft": {func(w *world, _ *Config) {
			w.tagged, w.draftAfter = true, 0
			w.relRuns = []run{{ID: 70, Event: "push", Status: "completed", Conclusion: "success"}}
		}, ErrState, "without a release"},
		"not reproducible": {func(w *world, _ *Config) { w.verifyOK = false }, ErrFailed, "do not sign"},
		"bad new sig":      {func(w *world, _ *Config) { w.signOK = false }, ErrFailed, "does not verify"},
		"macos timed out": {func(w *world, _ *Config) {
			w.mac[0].Conclusion, w.confirm = "timed_out", false
		}, ErrFailed, "macos run"},
		"required check missing": {func(w *world, _ *Config) {
			w.required = []string{"m"}
			w.checks = []job{chk("go", "completed", "success"), chk("z", "completed", "success")}
		}, ErrTimeout, "checks of pull request"},
		"no checks": {func(w *world, _ *Config) { w.required, w.checks = nil, nil }, ErrTimeout,
			"checks of pull request"},
		"bad uploaded sig": {func(w *world, _ *Config) {
			w.tagged, w.draftAfter, w.uploadedSig = true, 0, "bad"
			w.relRuns = []run{{ID: 70, Event: "push", Status: "waiting"}}
			w.rel = &release{Tag: tag, Draft: true, Assets: []struct {
				Name string `json:"name"`
			}{{"SHA256SUMS.sig"}}}
		}, ErrState, "delete-asset"},
		"check failed": {func(w *world, _ *Config) {
			w.checks = append(w.checks, chk("lint2", "completed", "failure"))
		}, ErrFailed, "check lint2"},
		"no merge commit": {func(w *world, _ *Config) { w.mergeOID = "" }, ErrState, "after the merge"},
		"tuf failed": {func(w *world, c *Config) {
			c.Sleep = func(context.Context, time.Duration) error {
				w.tick()
				if w.tufRun != nil {
					w.tufRun.Status, w.tufRun.Conclusion = "completed", "failure"
				}
				return nil
			}
		}, ErrFailed, "the workflow tuf"},
		"old metadata": {func(w *world, _ *Config) { w.published = tuf.Version{Minor: 1} }, ErrTimeout, "published update"},
		"sleep": {func(_ *world, c *Config) {
			c.Sleep = func(context.Context, time.Duration) error { return context.Canceled }
		}, context.Canceled, "ci of"},
		"bad targets": {func(w *world, _ *Config) { w.write(filepath.Join(w.tuf.Dir, "4.targets.json"), "{") }, ErrState,
			"release/tuf on main"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			cfg, _ := w.config()
			tc.set(w, &cfg)
			err := Run(context.Background(), cfg)
			if !errors.Is(err, tc.want) || !strings.Contains(fmt.Sprint(err), tc.msg) {
				t.Fatalf("got %v, want %v with %q", err, tc.want, tc.msg)
			}
			marker := filepath.Join(w.root, "out", "release", tag, "src", "out", "release-verify", tag, "verified")
			if b, _ := os.ReadFile(marker); name == "bad new sig" && string(b) != sum([]byte(sums)) {
				t.Errorf("marker %q", b)
			}
		})
	}
}

// TestCommandErrors: every external command's failure ends the run with that failure.
func TestCommandErrors(t *testing.T) {
	for _, k := range []string{"gh repo view", "gh api user", "+refs/heads", "matching-refs/tags/" + tag,
		"matching-refs/tags/v ", "rev-parse refs/remotes", "releases?per_page", "ls-tree", "git show refs/remotes",
		"matching-refs/tags/v0.1.1", "for-each-ref --format=%(objectname) refs/tags/v0.1.1",
		"rev-parse refs/tags/v0.1.1", "config user.email", view + "log", " --name-only -z " + baseSHA, "--stat",
		"for-each-ref --format=%(objectname) refs/tags/" + tag,
		"ci.yml/runs", "macos.yml/runs", "nightly.yml/runs", "gh workflow run", "tag -a", "o/r.git refs/tags/" + tag + " ",
		"release.yml/runs", "/src " + sha, "--pattern SHA256SUMS --output -", "gh release upload",
		"pending_deployments", "actions/runs/70/pending_deployments --input", "/tuf refs/remotes", "/tool " + sha,
		"--pattern SHA256SUMS.sig --output", "symbolon-tuf release", "symbolon-tuf sign", "git add", "commit --quiet",
		"rev-parse HEAD", "--name-status", "cat-file", ":refs/heads/tuf", "state=open&per_page", "POST repos/o/r/pulls",
		"rules/branches", "repos/o/r/pulls/12 ", "pulls/12/files", "actions/runs?", "check-suites/500", "gh pr merge",
		"tuf.yml/runs", "worktree remove",
		"ssh-keygen -Y sign"} {
		t.Run(k, func(t *testing.T) {
			w := newWorld(t)
			w.fail[k] = true
			cfg, _ := w.config()
			if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
				t.Fatalf("%v", err)
			}
		})
	}
}

// TestTaggedCommandErrors covers the commands of an existing tag and of a rerun.
func TestTaggedCommandErrors(t *testing.T) {
	for _, k := range []string{"+refs/tags/" + tag, "rev-parse refs/tags", "gh run rerun",
		"--pattern SHA256SUMS.sig", "rev-parse --show-toplevel", "status --porcelain --untracked-files=no",
		"rev-parse --show-toplevel HEAD"} {
		t.Run(k, func(t *testing.T) {
			w := newWorld(t)
			w.tagged, w.draftAfter = true, 0
			w.relRuns = []run{{ID: 70, Event: "push", Status: "completed", Conclusion: "failure"}}
			w.writeSrc()
			cfg, _ := w.config()
			cfg.Sleep = func(context.Context, time.Duration) error {
				if w.rel == nil {
					w.rel = &release{Tag: tag, Draft: true, Assets: []struct {
						Name string `json:"name"`
					}{{"SHA256SUMS.sig"}}}
					w.relRuns[0].Status = "waiting"
				}
				w.tick()
				return nil
			}
			w.fail[k] = true
			if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
				t.Fatalf("%v", err)
			}
		})
	}
}

// TestWorktreeState: a leftover worktree that is not a clean checkout of the tag stops the run.
func TestWorktreeState(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(w *world, src string)
		want string
	}{
		"no go version": {func(w *world, src string) { w.write(filepath.Join(src, "go.mod"), "module x\n") },
			"no go version"},
		"no go.mod": {func(*world, string) {}, "go.mod: no such file"},
		"other commit": {func(w *world, src string) {
			w.write(filepath.Join(src, "go.mod"), "go 1.27.5\n")
		}, "not a clean checkout"},
		"other commit after": {func(w *world, src string) {
			w.write(filepath.Join(src, "go.mod"), "go 1.27.5\n")
		}, "not a clean checkout"},
		"other commit, changes": {func(w *world, src string) {
			w.write(filepath.Join(src, "go.mod"), "go 1.27.5\n")
			w.dirtyWorktree = true
		}, "not a clean checkout"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.tagged, w.draftAfter = true, 0
			w.rel = &release{Tag: tag, Draft: true}
			w.relRuns = []run{{ID: 70, Event: "push", Status: "waiting"}}
			src := filepath.Join(w.root, "out", "release", tag, "src")
			if err := os.MkdirAll(src, 0o750); err != nil {
				t.Fatal(err)
			}
			tc.set(w, src)
			cfg, _ := w.config()
			if strings.HasPrefix(name, "other commit") {
				cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
					if strings.Join(c.Args, " ") == "rev-parse --show-toplevel HEAD" {
						top, _ := filepath.EvalSymlinks(src)
						return []byte(top + "\n" + yes(name == "other commit after", "ffff", "0000")), nil
					}
					return w.Run(ctx, c)
				})
			}
			if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
		})
	}
}

type runnerFunc func(context.Context, Cmd) ([]byte, error)

func (r runnerFunc) Run(ctx context.Context, c Cmd) ([]byte, error) { return r(ctx, c) }

// TestDraftChanged: SHA256SUMS of the draft differs from the verified one.
func TestDraftChanged(t *testing.T) {
	for _, after := range []int{1, 2} {
		w := newWorld(t)
		cfg, _ := w.config()
		n := 0
		cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
			b, err := w.Run(ctx, c)
			if strings.Contains(strings.Join(c.Args, " "), "--pattern SHA256SUMS --output -") {
				if n++; n == after {
					return []byte("other"), nil
				}
			}
			return b, err
		})
		if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) {
			t.Fatalf("%d: %v", after, err)
		}
	}
}

// TestCheckWait: pending checks and a missing required check are waited for; a lagging site too.
func TestCheckWait(t *testing.T) {
	w := newWorld(t)
	w.prChecks = []job{chk("go", "in_progress", "")}
	w.pubErr = errors.New("site lags")
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.called("POST repos/o/r/pulls") && len(w.checks) == 1 && w.checks[0].Status == "completed" {
			w.checks = append(w.checks, chk("lint", "completed", "neutral"))
		}
		w.tick()
		return nil
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "client check: site lags") || strings.Contains(out.String(), "0.0.0") {
		t.Error(out)
	}
}

// TestDeleteBranchFails: a branch that cannot be deleted is reported, not fatal.
func TestDeleteBranchFails(t *testing.T) {
	w := newWorld(t)
	w.fail["--method DELETE"] = true
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "could not delete the branch") {
		t.Error(out)
	}
}

// TestNoTargetsYet: main has no targets metadata: the review covers the whole history, the release makes version 1.
func TestNoTargetsYet(t *testing.T) {
	w := newWorld(t)
	w.noTargets()
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "changes since the beginning (no release in the signed update metadata):") ||
		!w.called("log -z --no-color --no-mailmap --no-notes --format=%H%x00%an%x00%ae%x00%s "+sha+" --") {
		t.Error(out)
	}
	if _, err := os.Stat(filepath.Join(w.tuf.Dir, "1.targets.json")); err != nil {
		t.Error(err)
	}
}

// TestBadJSON: an answer that is not JSON is an error.
func TestBadJSON(t *testing.T) {
	for k, msg := range map[string]string{"matching-refs/tags/" + tag: "gh api repos/", "gh api user": "gh api user:",
		"POST repos/o/r/pulls": "gh api repos/o/r/pulls:", "pulls/12/files": "gh api repos/"} {
		t.Run(k, func(t *testing.T) {
			w := newWorld(t)
			cfg, _ := w.config()
			cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
				b, err := w.Run(ctx, c)
				if strings.Contains(c.Name+" "+strings.Join(c.Args, " "), k) {
					return []byte("{"), err
				}
				return b, err
			})
			if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), msg) {
				t.Fatal(err)
			}
		})
	}
}

func TestSleep(t *testing.T) {
	if err := sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// TestLags: runs and the approval show up a poll late; the run of macos is still running.
func TestLags(t *testing.T) {
	w := newWorld(t)
	w.dispatchLag, w.relRunLag, w.approvalLag, w.tufLag = 2, true, 2, true
	w.mac[0].Status, w.mac[0].Conclusion = "in_progress", ""
	w.prChecks = []job{}
	w.required = nil
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.called("POST repos/o/r/pulls") && len(w.checks) == 0 {
			w.checks = []job{chk("go", "completed", "success")}
		}
		w.tick()
		return nil
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(strings.Join(w.calls, "\n"), "gh workflow run"); n != 1 {
		t.Errorf("%d full runs started", n)
	}
	if n := strings.Count(strings.Join(w.calls, "\n"), "pending_deployments --input"); n != 1 {
		t.Errorf("%d approvals", n)
	}
}

// TestPublishedWithoutTargets: the release is published, the targets are missing (the run stopped there).
func TestPublishedWithoutTargets(t *testing.T) {
	w := newWorld(t)
	w.tagged, w.draftAfter, w.rel = true, 0, &release{Tag: tag}
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !w.called("scripts/release-verify.sh "+tag) || w.called("ssh-keygen") || !w.called("symbolon-tuf sign") {
		t.Error(w.calls)
	}
}

// TestMidRunFailures: commands that fail or answer differently in a later step than in an earlier one.
func TestMidRunFailures(t *testing.T) {
	cases := map[string]struct {
		fail, hide map[string]string
		set        func(*world)
		want       error
		prefix     string
	}{
		"release list in draft":   {fail: map[string]string{"releases?per_page": "o/r.git refs/tags"}},
		"release list in sign":    {fail: map[string]string{"releases?per_page": "scripts/release-verify.sh " + tag}},
		"release list in publish": {fail: map[string]string{"releases?per_page": "gh release upload"}},
		"sums in sign":            {fail: map[string]string{"--pattern SHA256SUMS --output -": "ssh-keygen -Y sign"}},
		"runs in publish":         {fail: map[string]string{"release.yml/runs": "gh release upload"}},
		"pending in publish":      {fail: map[string]string{"pending_deployments": "gh release upload"}},
		"check runs":              {fail: map[string]string{"check-suites": "POST repos/o/r/pulls"}},
		"release gone in sign": {hide: map[string]string{"releases?per_page": "scripts/release-verify.sh " + tag},
			want: ErrState},
		"release gone in publish": {hide: map[string]string{"releases?per_page": "gh release upload"},
			want: ErrTimeout},
		"run gone in publish": {hide: map[string]string{"release.yml/runs": "gh release upload"}, want: ErrState},
		"no sums": {set: func(w *world) { w.noSums = true }, want: os.ErrNotExist,
			prefix: "rebuild and compare"},
		"dirty worktree": {set: func(w *world) {
			w.dirtyWorktree, w.tagged, w.draftAfter = true, true, 0
			w.rel = &release{Tag: tag, Draft: true}
			w.relRuns = []run{{ID: 70, Event: "push", Status: "waiting"}}
			w.write(filepath.Join(w.root, "out", "release", tag, "src", "go.mod"), "go 1.27.5\n")
		}, want: ErrState},
		"sums missing after marker": {set: func(w *world) {
			w.tagged, w.draftAfter = true, 0
			w.rel = &release{Tag: tag, Draft: true}
			w.relRuns = []run{{ID: 70, Event: "push", Status: "waiting"}}
			dir := filepath.Join(w.root, "out", "release", tag, "src", "out", "release-verify", tag)
			w.write(filepath.Join(dir, "verified"), sum([]byte(sums)))
		}, want: os.ErrNotExist},
		"publish declined": {set: func(w *world) { w.publishFail, w.confirm = true, false }, want: ErrFailed,
			prefix: "publish: "},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.failAfter, w.hideAfter = tc.fail, tc.hide
			if tc.set != nil {
				tc.set(w)
			}
			cfg, _ := w.config()
			err := Run(context.Background(), cfg)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) ||
				(tc.want == nil && tc.fail != nil && !strings.Contains(err.Error(), "boom")) ||
				!strings.HasPrefix(err.Error(), tc.prefix) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestUntil(t *testing.T) {
	looks, sleeps := 0, 0
	f := &flow{Config: Config{Poll: time.Second, Wait: 3 * time.Second,
		Sleep: func(context.Context, time.Duration) error { sleeps++; return nil }}}
	err := f.until(context.Background(), "x", func() (bool, error) { looks++; return false, nil })
	if !errors.Is(err, ErrTimeout) || looks != 4 || sleeps != 4 {
		t.Fatal(err, looks, sleeps)
	}
}

// TestDefaults: Poll, Wait and Sleep default to 30 s, 3 h and a real timer that ends with the context.
func TestDefaults(t *testing.T) {
	w := newWorld(t)
	w.mac[0].Status, w.mac[0].Conclusion = "in_progress", ""
	cfg, out := w.config()
	cfg.Poll, cfg.Wait = 0, 0
	polls := 0
	cfg.Sleep = func(_ context.Context, d time.Duration) error {
		if d != 30*time.Second {
			t.Errorf("poll %v", d)
		}
		if polls++; polls > 3 {
			w.tick()
		}
		return nil
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "waiting for ci (full ci run queued, macos run in_progress)"); n != 1 {
		t.Errorf("printed %d times:\n%s", n, out)
	}
	w = newWorld(t)
	w.mac[0].Status, w.mac[0].Conclusion = "in_progress", ""
	cfg, _ = w.config()
	cfg.Sleep = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// TestCIStates: runs in other states than success and failure, and full runs that exist already.
func TestCIStates(t *testing.T) {
	cases := map[string]struct {
		set   func(*world)
		start string
	}{
		"push run only": {start: "ci.yml", set: func(*world) {}},
		"push run cancelled by the full run": {set: func(w *world) {
			w.ci[1].Conclusion = "cancelled"
			w.ci = append(w.ci, run{ID: 7, Event: "workflow_dispatch", Status: "in_progress"})
		}},
		"macos missing": {start: "macos.yml", set: func(w *world) {
			w.ci = append(w.ci, run{ID: 7, Event: "workflow_dispatch", Status: "completed", Conclusion: "success"})
			w.mac[0].Event = "pull_request"
		}},
		"macos action required": {start: "ci.yml", set: func(w *world) {
			w.mac[0].Status, w.mac[0].Conclusion = "action_required", ""
		}},
		"nightly timed out": {set: func(w *world) {
			w.nightly = []run{{ID: 6, Event: "schedule", Status: "completed", Conclusion: "timed_out"}}
		}, start: "ci.yml"},
		"full run and nightly": {set: func(w *world) {
			w.ci = append(w.ci, run{ID: 7, Event: "workflow_dispatch", Status: "completed", Conclusion: "success"})
			w.nightly = []run{{ID: 6, Event: "schedule", Status: "completed", Conclusion: "success"}}
		}},
		"full run running": {set: func(w *world) {
			w.ci = append(w.ci, run{ID: 7, Event: "workflow_dispatch", Status: "in_progress"})
		}},
		"full run done": {set: func(w *world) {
			w.ci = append(w.ci, run{ID: 7, Event: "workflow_dispatch", Status: "completed", Conclusion: "success"})
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.confirm = false
			tc.set(w)
			cfg, out := w.config()
			if err := Run(context.Background(), cfg); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, file := range []string{"ci.yml", "macos.yml"} {
				if w.called("gh workflow run "+file) != (tc.start == file) {
					t.Error(file, w.calls)
				}
			}
			if w.called("gh run rerun") {
				t.Error(w.calls)
			}
			if name == "full run running" && !strings.Contains(out.String(), "(full ci run in_progress, macos run success)") {
				t.Error(out)
			}
		})
	}
}

// TestMacosRunning: a running run of macos is waited for, also when the full run passed.
func TestMacosRunning(t *testing.T) {
	w := newWorld(t)
	w.mac[0].Status, w.mac[0].Conclusion = "in_progress", ""
	w.ci = append(w.ci, run{ID: 7, Event: "workflow_dispatch", Status: "completed", Conclusion: "success"})
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "waiting for ci (full ci run success, macos run in_progress)") {
		t.Error(out)
	}
}

// TestExtraCheck: a check that is not required is waited for too.
func TestExtraCheck(t *testing.T) {
	w := newWorld(t)
	w.prChecks = []job{chk("go", "completed", "success"), chk("lint", "completed", "success"), chk("extra", "queued", "")}
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "waiting for the checks of pull request #12 (1 pending)") {
		t.Error(out)
	}
}

// TestChecksLater: the pull request has no checks yet; the required ones are waited for.
func TestChecksLater(t *testing.T) {
	w := newWorld(t)
	w.prChecks = []job{}
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.called("POST repos/o/r/pulls") && len(w.checks) == 0 {
			w.checks = []job{chk("go", "completed", "success"), chk("lint", "completed", "success")}
		}
		w.tick()
		return nil
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestHybridRelease: under a hybrid root the flow adds SHA256SUMS.sigs (the SSHSIG of SHA256SUMS.sig and the SLH-DSA
// half, one more touch) before publishing and signs the targets with -pq.
func TestHybridRelease(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	w := newWorld(t)
	w.setHybrid()
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"   touch YubiKey and enter the PIN (release key key)\n   uploaded SHA256SUMS.sig\n" +
		"   touch YubiKey and enter the PIN (SLH-DSA half of release key key)\n   uploaded SHA256SUMS.sigs\n",
		"touch YubiKey and enter the PIN (targets key key)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

var errBoom = errors.New("boom")

// TestHybridDraft: SHA256SUMS.sig and SHA256SUMS.sigs on the draft or in the assets from an earlier run.
func TestHybridDraft(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	for name, tc := range map[string]struct {
		draftSig, draftSigs, localSigs bool
		sigsOK, pqSignOK, fail         bool
		signs                          bool // sign-release runs
		want                           error
	}{
		"both on the draft":          {draftSig: true, draftSigs: true, sigsOK: true},
		"bad sigs on the draft":      {draftSig: true, draftSigs: true, want: ErrState},
		"sig on the draft":           {draftSig: true, pqSignOK: true, signs: true},
		"sigs of an earlier run":     {localSigs: true, sigsOK: true},
		"bad sigs of an earlier run": {localSigs: true, pqSignOK: true, signs: true},
		"sign-release signs badly":   {pqSignOK: false, signs: true, want: ErrFailed},
		"sign-release fails":         {fail: true, signs: true, want: errBoom},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.setHybrid()
			w.pqSignOK = tc.pqSignOK
			w.tagged, w.draftAfter, w.relRuns = true, 0, []run{{ID: 70, Event: "push", Status: "waiting"}}
			w.rel = &release{Tag: tag, Draft: true}
			w.onMain()
			good := []byte(w.good())
			if tc.draftSig {
				w.rel.Assets = append(w.rel.Assets, struct {
					Name string `json:"name"`
				}{"SHA256SUMS.sig"})
				w.uploadedSig = string(good)
			}
			if tc.draftSigs {
				w.rel.Assets = append(w.rel.Assets, struct {
					Name string `json:"name"`
				}{tuf.SigsName})
				w.uploadedSigs = string(w.signSigs(good, tc.sigsOK))
			}
			assets := filepath.Join(w.root, "out", "release", tag, "src", "out", "release-verify", tag, "assets")
			if tc.localSigs { // the worktree of the tag from an earlier run
				w.writeSrc()
				w.write(filepath.Join(assets, tuf.SigsName), string(w.signSigs(good, tc.sigsOK)))
			}
			if tc.fail {
				w.fail["sign-release"] = true
			}
			cfg, out := w.config()
			err := Run(context.Background(), cfg)
			if tc.want == errBoom {
				if err == nil || !strings.Contains(err.Error(), "boom: sign-release") {
					t.Fatalf("%v\n%s", err, out)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("%v\n%s", err, out)
			}
			if w.called("sign-release") != tc.signs {
				t.Error(w.calls)
			}
		})
	}
}
