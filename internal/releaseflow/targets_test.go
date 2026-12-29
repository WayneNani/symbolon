package releaseflow

import (
	"context"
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

// afterReview prepares a world whose release is published: only the targets are missing.
func afterReview(t *testing.T) *world {
	w := newWorld(t)
	w.tagged, w.draftAfter, w.rel = true, 0, &release{Tag: tag}
	return w
}

// foreignPull is a pull request from a fork with our branch name.
func (w *world) foreignPull(n int, repo *repoName) *fakePull {
	p := &fakePull{files: []map[string]string{{"filename": "release/tuf/4.targets.json", "status": "added", "sha": "e711"}}}
	p.Number, p.State, p.Changed, p.Base.Ref, p.User.Login = n, "open", 1, "main", "mallory"
	p.Head.SHA, p.Head.Repo = "e711", repo
	w.pulls = append(w.pulls, p)
	w.foreign = fmt.Sprintf(`{"number":%d,"author":{"login":"mal\u001blory"},"isCrossRepository":true}`, n)
	return p
}

// TestForeignPullRequest (spec/16 UP-18): a pull request from a fork with the branch name of the release is neither
// taken over nor in the way.
func TestForeignPullRequest(t *testing.T) {
	for name, repo := range map[string]*repoName{"fork": {"mallory/r"}, "deleted fork": nil, "same owner": {"o/r2"}} {
		t.Run(name, func(t *testing.T) {
			w := afterReview(t)
			w.foreignPull(5, repo)
			cfg, out := w.config()
			if err := Run(context.Background(), cfg); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if w.called("gh pr merge 5 ") || !w.called("gh pr merge 12 --repo o/r --squash --admin --match-head-commit "+w.commit) ||
				!w.called("symbolon-tuf sign") {
				t.Error(w.calls)
			}
			if !strings.Contains(out.String(), `ignoring pull request #5 of mal\x1blory: same branch name, but from a fork`) {
				t.Error(out)
			}
		})
	}
}

// TestOtherPullRequests: what else can stand under our branch name.
func TestOtherPullRequests(t *testing.T) {
	// By another account in our repository: the owner decides.
	w := afterReview(t)
	w.foreignPull(5, &repoName{"O/r"})
	cfg, _ := w.config()
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "by mallory, not by you") {
		t.Fatal(err)
	}
	if w.called("gh pr merge") {
		t.Error("merged")
	}
	// To another base: not ours. The list of others is only information.
	w = afterReview(t)
	w.addPull(6).Base.Ref = "dev"
	w.foreign = `{"number":6,"isCrossRepository":false}`
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil || !w.called("gh pr merge 12 ") || strings.Contains(out.String(), "ignoring") {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, broken := range []bool{false, true} {
		w = afterReview(t)
		if broken {
			w.foreign = "{"
		} else {
			w.fail["gh pr list"] = true
		}
		cfg, out = w.config()
		if err := Run(context.Background(), cfg); err != nil || !strings.Contains(out.String(), "could not list the pull requests of others") {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	// GitHub answers without a number.
	w = afterReview(t)
	cfg, _ = w.config()
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		b, err := w.Run(ctx, c)
		if strings.Contains(strings.Join(c.Args, " "), "POST repos/o/r/pulls") {
			return []byte("{}"), err
		}
		return b, err
	})
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "without a pull request") {
		t.Fatal(err)
	}
}

// TestPullRequestChanged: the pull request is changed after it was opened, before or during the checks or right before
// the merge: nothing but the signed commit is merged.
func TestPullRequestChanged(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(p *fakePull)
		msg    string
	}{
		"head":          {func(p *fakePull) { p.Head.SHA = "e711" }, "its head is e711"},
		"repository":    {func(p *fakePull) { p.Head.Repo = &repoName{"mallory/r"} }, "another repository"},
		"no repository": {func(p *fakePull) { p.Head.Repo = nil }, "another repository"},
		"author":        {func(p *fakePull) { p.User.Login = "mallory" }, "it is by mallory"},
		"base":          {func(p *fakePull) { p.Base.Ref = "dev" }, "its base is dev"},
		"more files": {func(p *fakePull) {
			p.Changed = 2
			p.files = append(p.files, map[string]string{"filename": "go.mod"})
		}, "exactly one file"},
		"more files than listed": {func(p *fakePull) { p.Changed = 2 }, "exactly one file"},
		"no file":                {func(p *fakePull) { p.files = nil }, "exactly one file"},
		"another file":           {func(p *fakePull) { p.files[0]["filename"] = "release/tuf/9.targets.json" }, "added release/tuf/9"},
		"changed, not added":     {func(p *fakePull) { p.files[0]["status"] = "modified" }, "modified release/tuf/4"},
		"other content":          {func(p *fakePull) { p.files[0]["sha"] = "e711" }, "added release/tuf/4"},
		"closed":                 {func(p *fakePull) { p.State = "closed" }, "is closed"},
	} {
		t.Run(name, func(t *testing.T) {
			w := afterReview(t)
			w.prChecks = []job{chk("go", "in_progress", ""), chk("lint", "completed", "success")}
			cfg, out := w.config()
			cfg.Sleep = func(context.Context, time.Duration) error {
				if w.called("check-suites/500") {
					tc.change(w.pulls[0])
				}
				w.tick()
				return nil
			}
			if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("%v\n%s", err, out)
			}
			if w.called("gh pr merge") {
				t.Error("merged")
			}
		})
	}
	// Between the last look and the merge: GitHub compares the head.
	w := afterReview(t)
	w.onMerge = func() { w.pulls[0].Head.SHA = "e711" }
	cfg, _ := w.config()
	if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "head branch was modified") {
		t.Fatal(err)
	}
	// What arrives on main is compared too.
	for _, content := range []string{"{}", ""} {
		w = afterReview(t)
		cfg, _ = w.config()
		cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
			b, err := w.Run(ctx, c)
			if c.Args[0] == "show" && strings.HasSuffix(c.Args[1], "/4.targets.json") {
				return []byte(content), err
			}
			return b, err
		})
		if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "main does not hold") {
			t.Fatal(err)
		}
	}
}

// TestHeadLag: GitHub shows the pushed commit and the merge late; a head that never becomes ours ends the run.
func TestHeadLag(t *testing.T) {
	w := afterReview(t)
	w.headLag, w.mergeLag = headLag, 2
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Count(out.String(), "waiting for GitHub to show the pushed commit\n") != 1 {
		t.Error(out)
	}
	w = afterReview(t)
	w.headLag = headLag + 1
	cfg, _ = w.config()
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "its head is 01d") {
		t.Fatal(err)
	}
	w = afterReview(t)
	w.failAfter = map[string]string{"repos/o/r/pulls/12": "gh pr merge"}
	cfg, _ = w.config()
	if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatal(err)
	}
	for _, k := range []string{"+refs/heads/main", "git show"} {
		w = afterReview(t)
		w.failAfter = map[string]string{k: "gh pr merge"}
		cfg, _ = w.config()
		if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatal(k, err)
		}
	}
}

// TestMergedByHand: the owner merges the pull request in the browser while the flow waits.
func TestMergedByHand(t *testing.T) {
	w := afterReview(t)
	w.prChecks = []job{chk("go", "completed", "success")} // lint is missing
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.called("check-suites/500") && !w.pulls[0].Merged {
			w.mergePull(w.pulls[0])
		}
		w.tick()
		return nil
	}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("gh pr merge") || !strings.Contains(out.String(), "merged pull request #12") {
		t.Error(out)
	}
}

// TestForeignChecks: runs of a fork and checks of another app carry the same commit; they neither count as passed nor
// as failed.
func TestForeignChecks(t *testing.T) {
	fork := &repoName{"mallory/r"}
	other := func(name, conclusion string) job {
		j := chk(name, "completed", conclusion)
		j.App.ID = 4711
		return j
	}
	// The required check lint exists only from another app, or only in the fork's run.
	for name, set := range map[string]func(w *world){
		"another app": func(w *world) { w.checks = []job{chk("go", "completed", "success"), other("lint", "success")} },
		"a fork":      func(w *world) { w.prRuns = []run{{ID: 91, Workflow: 1, Suite: 500, Repo: fork}} },
		"deleted":     func(w *world) { w.prRuns = []run{{ID: 91, Workflow: 1, Suite: 500, Repo: &repoName{}}} },
		"old commit":  func(w *world) { w.prRuns = []run{{ID: 91, Workflow: 1, Suite: 500, SHA: "01d"}} },
	} {
		w := afterReview(t)
		set(w)
		cfg, _ := w.config()
		if err := Run(context.Background(), cfg); !errors.Is(err, ErrTimeout) || w.called("gh pr merge") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Failures of others do not stop the release; of a workflow only the newest run counts.
	w := afterReview(t)
	w.checks = append(w.checks, other("spam", "failure"))
	w.prRuns = []run{{ID: 91, Workflow: 1, Suite: 501, Repo: fork}, {ID: 88, Workflow: 1, Suite: 502}, {ID: 90, Workflow: 1, Suite: 500}}
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// A required check that is not bound to GitHub Actions could come from any app.
	for _, id := range []int64{0, 4711} {
		w = afterReview(t)
		w.appID = id
		cfg, _ = w.config()
		if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "not bound to GitHub Actions") {
			t.Fatal(err)
		}
	}
}

// TestForeignRuns: workflow runs of forks, of other branches and of other commits are not the ones the flow waits for.
func TestForeignRuns(t *testing.T) {
	fork := &repoName{"mallory/r"}
	ok := func(r run) run { r.Status, r.Conclusion = "completed", "success"; return r }
	w := newWorld(t)
	w.mac[0].Status, w.mac[0].Conclusion = "in_progress", ""
	w.mac = append(w.mac, ok(run{ID: 20, Event: "push", Repo: fork}), ok(run{ID: 21, Event: "push", Branch: "dev"}))
	w.ci = append(w.ci, ok(run{ID: 23, Event: "workflow_dispatch", Repo: fork}))
	w.nightly = []run{ok(run{ID: 22, Event: "schedule", Repo: fork})}
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !w.called("gh workflow run ci.yml") || !strings.Contains(out.String(), "waiting for ci (full ci run missing, macos run in_progress)") {
		t.Error(out)
	}
	// Runs of release.yml in a fork.
	w = newWorld(t)
	w.tagged, w.draftAfter = true, 0
	w.relRuns = []run{{ID: 71, Event: "push", Status: "completed", Conclusion: "failure", Repo: fork},
		{ID: 72, Event: "push", Status: "completed", Conclusion: "failure", Branch: "main"}}
	cfg, out = w.config()
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrTimeout) || !strings.Contains(out.String(), "waiting for the release workflow (missing)") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestTwoReleases: a second release with the tag (a draft made by hand) is not guessed about.
func TestTwoReleases(t *testing.T) {
	w := newWorld(t)
	w.tagged, w.rel = true, &release{Tag: tag, Draft: true}
	cfg, _ := w.config()
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		if strings.HasSuffix(strings.Join(c.Args, " "), "/releases?per_page=100") {
			return js([]release{{Tag: tag, Draft: true}, {Tag: "v0.1.1"}, {Tag: tag}}), nil
		}
		return w.Run(ctx, c)
	})
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "2 releases") {
		t.Fatal(err)
	}
}

// TestResumeTargets: the run stops at any step after the signature of the targets; the next one goes on without a
// second touch, also when the worktrees are gone, and signs again only if something else has to be signed.
func TestResumeTargets(t *testing.T) {
	base := func(w *world) string { return filepath.Join(w.root, "out", "release", tag) }
	kept := func(w *world) string { return filepath.Join(base(w), "4.targets.json") }
	replace := func(t *testing.T, w *world, change func(*tuf.Signed), k *tuftest.Key) {
		b, err := os.ReadFile(kept(w))
		if err != nil {
			t.Fatal(err)
		}
		s, _, err := tuf.ParseUnverified(b, tuf.RoleTargets)
		if err != nil {
			t.Fatal(err)
		}
		change(s)
		b, err = tufrepo.Sign(context.Background(), tufrepo.Unsigned(s), tuf.RoleTargets, k, []tuf.Key{k.TUFKey()})
		if err != nil {
			t.Fatal(err)
		}
		w.write(kept(w), string(b))
	}
	for name, tc := range map[string]struct {
		stop  string
		set   func(t *testing.T, w *world)
		signs bool
	}{
		"before the commit":  {stop: "git add"},
		"before the push":    {stop: ":refs/heads/tuf"},
		"after the push":     {stop: "state=open&per_page"},
		"opened, not merged": {stop: "rules/branches"},
		"merge refused":      {stop: "gh pr merge"},
		"no worktrees": {stop: "gh pr merge", set: func(t *testing.T, w *world) {
			for _, d := range []string{"tuf", "tool"} {
				if err := os.RemoveAll(filepath.Join(base(w), d)); err != nil {
					t.Fatal(err)
				}
			}
		}},
		"nothing left": {stop: "gh pr merge", signs: true, set: func(t *testing.T, w *world) {
			if err := os.RemoveAll(base(w)); err != nil {
				t.Fatal(err)
			}
		}},
		"main has other targets now": {stop: "gh pr merge", signs: true, set: func(_ *testing.T, w *world) {
			w.tuf.AddRelease("0.1.1", map[string][]byte{"a": []byte("1")}) // a renewal
		}},
		"other entries": {stop: "git add", signs: true, set: func(t *testing.T, w *world) {
			replace(t, w, func(s *tuf.Signed) { s.Targets["v9.0.0/a"] = tufrepo.FileInfo([]byte("x")) }, w.tuf.Targets[0])
		}},
		"another version": {stop: "git add", signs: true, set: func(t *testing.T, w *world) {
			replace(t, w, func(s *tuf.Signed) { s.Version = 5 }, w.tuf.Targets[0])
		}},
		"another key": {stop: "git add", signs: true, set: func(t *testing.T, w *world) {
			replace(t, w, func(*tuf.Signed) {}, tuftest.NewKey())
		}},
		"expires too soon": {stop: "git add", signs: true, set: func(t *testing.T, w *world) {
			replace(t, w, func(s *tuf.Signed) { s.Expires = time.Now().Add(keepFor - time.Hour).UTC().Format(tuf.ExpiresLayout) },
				w.tuf.Targets[0])
		}},
		"expires later": {stop: "git add", set: func(t *testing.T, w *world) {
			replace(t, w, func(s *tuf.Signed) { s.Expires = time.Now().Add(keepFor + time.Hour).UTC().Format(tuf.ExpiresLayout) },
				w.tuf.Targets[0])
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := afterReview(t)
			w.fail[tc.stop] = true
			cfg, out := w.config()
			if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
				t.Fatal(err)
			}
			if tc.set != nil {
				tc.set(t, w)
			}
			w.calls = nil
			out.Reset()
			if err := Run(context.Background(), cfg); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if w.called("symbolon-tuf sign ") != tc.signs || strings.Contains(out.String(), "signed in an earlier run") == tc.signs {
				t.Errorf("signed again: %v\n%s", !tc.signs, out)
			}
			if n := len(w.pulls); n != 1 || !w.pulls[0].Merged {
				t.Errorf("%d pull requests", n)
			}
		})
	}
}

// TestTargetsMeanwhile: another run finished the targets while this one rebuilt the release.
func TestTargetsMeanwhile(t *testing.T) {
	w := afterReview(t)
	cfg, out := w.config()
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		if c.Name == "scripts/release-verify.sh" {
			w.onMain()
		}
		return w.Run(ctx, c)
	})
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("symbolon-tuf") || !strings.Contains(out.String(), "name the release already") {
		t.Error(out)
	}
	for _, k := range []string{"+refs/heads/main", "ls-tree"} {
		w = afterReview(t)
		w.failAfter = map[string]string{k: "release-verify.sh " + tag}
		cfg, _ = w.config()
		if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatal(k, err)
		}
	}
}

// TestTargetsFiles: what is signed, committed and published must be the same bytes.
func TestTargetsFiles(t *testing.T) {
	last := func(args []string) string { return args[len(args)-1] }
	for name, tc := range map[string]struct {
		set func(t *testing.T, w *world)
		msg string
	}{
		"commit on another base": {func(_ *testing.T, w *world) { w.parent = "9999" }, "not on top of main"},
		"commit with more":       {func(_ *testing.T, w *world) { w.diff = "A\trelease/tuf/4.targets.json\nM\tgo.mod" }, "go.mod"},
		"commit changed bytes":   {func(_ *testing.T, w *world) { w.blob = "x" }, "as signed"},
		"signed something else": {func(t *testing.T, w *world) {
			w.signTool = func(args []string) {
				edit := tufrepo.Targets(4, time.Now().Add(time.Hour), map[string]tuf.TargetFile{tag + "/x": tufrepo.FileInfo([]byte("x"))})
				k := w.tuf.Targets[0]
				b, err := tufrepo.Sign(context.Background(), tufrepo.Unsigned(edit), tuf.RoleTargets, k, []tuf.Key{k.TUFKey()})
				if err != nil {
					t.Fatal(err)
				}
				w.write(last(args), string(b))
			}
		}, "not the ones shown"},
		"not signed": {func(t *testing.T, w *world) {
			w.signTool = func(args []string) {
				w.write(last(args), string(tufrepo.Unsigned(tufrepo.Targets(4, time.Now(), nil))))
			}
		}, "do not verify"},
		"nothing written": {func(t *testing.T, w *world) {
			w.signTool = func(args []string) { _ = os.Remove(last(args)) }
		}, "no such file"},
	} {
		w := afterReview(t)
		tc.set(t, w)
		cfg, _ := w.config()
		if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: %v", name, err)
		}
		if w.called("push --quiet") {
			t.Errorf("%s: pushed", name)
		}
	}
	// The release has another SHA256SUMS than the verified one when the targets are made.
	w := afterReview(t)
	cfg, _ := w.config()
	n := 0
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		if strings.HasSuffix(strings.Join(c.Args, " "), "--pattern SHA256SUMS --output -") {
			if n++; n == 2 {
				return []byte("other"), nil
			}
		}
		return w.Run(ctx, c)
	})
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "not the verified one") {
		t.Fatal(err)
	}
	// A root on main that does not follow from the built-in one.
	w = newWorld(t)
	cfg, _ = w.config()
	cfg.Trusted = tuftest.New(t, time.Now()).RootFile(1)
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || w.signs() {
		t.Fatal(err)
	}
	// ... and of the tag (its checkout is changed).
	w = newWorld(t)
	cfg, _ = w.config()
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		b, err := w.Run(ctx, c)
		if slices.Contains(c.Args, "upload") {
			w.write(filepath.Join(w.root, "out", "release", tag, "src", "release", "tuf", "1.root.json"), "{}")
		}
		return b, err
	})
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || w.called("symbolon-tuf") {
		t.Fatal(err)
	}
}
