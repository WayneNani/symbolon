package releaseflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain ä €":               "plain ä €",
		"a\nb":                    "a\nb",
		"\x1b[2K\rhidden\x07":     `\x1b[2K\rhidden\a`,
		"x\u202eetc\u200b\u2028":  `x\u202eetc\u200b\u2028`,
		"\xff\u009b31m\U000e0041": `\xff\u009b31m\U000e0041`,
		"\ufffd":                  "\ufffd",
		"tab\there '":             `tab\there '`,
	} {
		if got := Clean(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := line("a\nb"); got != `a\nb` {
		t.Error(got)
	}
}

// signs reports whether the flow used a key, made the tag or changed something on GitHub.
func (w *world) signs() bool {
	return w.called("ssh-keygen -Y sign") || w.called("symbolon-tuf") || w.called("tag -a") || w.called("push --quiet") ||
		w.called("--method") || w.called("gh workflow run") || w.called("release-verify.sh "+tag)
}

// TestReview: the owner sees every commit and every sensitive file since the last release that was signed offline, made
// safe for the terminal, and approves them before the tag; for an existing tag before the first signature.
func TestReview(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		w := newWorld(t)
		w.tagged = tagged
		if tagged {
			w.relRuns = []run{{ID: 70, Event: "push", Status: "in_progress"}}
		}
		w.log = append(w.log,
			"2222222222222222222222222222222222222222", "Mal\x1b[2Klory", "mallory@example.org", "tidy\u202e up\rx",
			"3333333333333333333333333333333333333333", "Me", "7+ME@users.noreply.github.com", "merged in the browser",
			"4444444444444444444444444444444444444444", "Me", "me@users.noreply.github.com", "older address")
		w.names = []string{"docs/a.md", ".github/workflows/release.yml", "scripts/x\x1b.sh", "go.mod", "extension/package-lock.json",
			"internal/releaseflow/review.go", "internal/updates/x.go", "server/deploy/Containerfile", "docs/Makefile.md"}
		w.stat = " a | 1 +\n b\x1b[31m | 1 -\n"
		w.answer = "yes"
		cfg, out := w.config()
		if err := Run(context.Background(), cfg); !errors.Is(err, ErrFailed) || !strings.Contains(err.Error(), "not approved") {
			t.Fatal(err)
		}
		if w.signs() {
			t.Error("went on without the approval", w.calls)
		}
		for _, want := range []string{
			"   changes since v0.1.1 (" + baseSHA + "), the last release signed offline:\n",
			"     111111111111 Me <Owner@example.org>: a feature\n",
			`   ! 222222222222 Mal\x1b[2Klory <mallory@example.org>: tidy\u202e up\rx` + "\n",
			"     333333333333 Me <7+ME@users.noreply.github.com>: merged in the browser\n",
			"     444444444444 Me <me@users.noreply.github.com>: older address\n",
			`    b\x1b[31m | 1 -` + "\n", "   4 commits, 1 of them not by you (marked !;",
			"   ! 6 changed files decide what is built,", "   ! .github/workflows/release.yml\n", `   ! scripts/x\x1b.sh` + "\n",
			"   ! go.mod\n   ! extension/package-lock.json\n   ! internal/releaseflow/review.go\n   ! server/deploy/Containerfile\n   read",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		if strings.ContainsAny(out.String(), "\x1b\r\u202e") {
			t.Error("control characters reach the terminal")
		}
		if len(w.asked) != 1 || !strings.Contains(w.asked[0], "Type "+tag+" ") {
			t.Error(w.asked)
		}

		// Approved, but stopped after it: the next run does not ask again for the same state.
		w.answer, w.calls = " "+tag, nil
		w.failAfter = map[string]string{"releases?per_page": "--stat"}
		if tagged {
			w.failAfter = map[string]string{"worktree add": "--stat"}
		}
		if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatal(err)
		}
		w.askErr = errors.New("asked again")
		out.Reset()
		if err := Run(context.Background(), cfg); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if !strings.Contains(out.String(), "   already reviewed ("+baseSHA+".."+sha+")\n") {
			t.Error(out)
		}
	}
}

// TestReviewAgain: an approval counts only for the commits it was given for.
func TestReviewAgain(t *testing.T) {
	marker := func(w *world) string { return filepath.Join(w.root, "out", "release", tag, "reviewed") }
	for _, old := range []string{baseSHA + " " + strings.Repeat("9", 40) + "\n", emptyTree + " " + sha + "\n", "\n"} {
		w := newWorld(t)
		w.askErr = errors.New("stdin is no terminal")
		w.write(marker(w), old)
		cfg, _ := w.config()
		if err := Run(context.Background(), cfg); !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "no terminal") {
			t.Fatal(old, err)
		}
		if w.signs() {
			t.Error(w.calls)
		}
	}
	// The record cannot be written.
	w := newWorld(t)
	if err := os.MkdirAll(marker(w), 0o750); err != nil {
		t.Fatal(err)
	}
	cfg, _ := w.config()
	if err := Run(context.Background(), cfg); err == nil || w.signs() {
		t.Fatal(err)
	}
	w = newWorld(t)
	w.write(filepath.Join(w.root, "out"), "a file")
	cfg, _ = w.config()
	if err := Run(context.Background(), cfg); err == nil || w.signs() {
		t.Fatal(err)
	}
}

// TestReviewBase: what the review starts from cannot be moved by whoever controls GitHub.
func TestReviewBase(t *testing.T) {
	for name, tc := range map[string]struct {
		set func(w *world)
		msg string
	}{
		"tag moved on GitHub":   {func(w *world) { w.remoteBase = strings.Repeat("e", 40) }, "it was moved"},
		"tag gone on GitHub":    {func(w *world) { w.remoteBase = "" }, "GitHub has no tag v0.1.1"},
		"base not an ancestor":  {func(w *world) { w.notSince = true }, "not an ancestor"},
		"tag not on main":       {func(w *world) { w.tagged, w.notOnMain = true, true }, "is not on main"},
		"unreadable log":        {func(w *world) { w.log = w.log[:3] }, "git log: 3 fields"},
		"unsigned targets main": {func(w *world) { unsignNewest(t, w.tuf.Dir) }, "release/tuf on main"},
	} {
		w := newWorld(t)
		tc.set(w)
		cfg, _ := w.config()
		if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: %v", name, err)
		}
		if w.signs() || len(w.asked) > 0 {
			t.Errorf("%s: went on: %v", name, w.calls)
		}
	}
	// The tag of the last release is missing here: fetched, and the owner is told where it comes from.
	w := newWorld(t)
	delete(w.localTags, "v0.1.1")
	w.log = nil // no commit since
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "the tag v0.1.1 was not here, it comes from GitHub") ||
		!strings.Contains(out.String(), "   0 commits, 0 of them") {
		t.Error(out)
	}
	for _, k := range []string{"refs/tags/v0.1.1:refs/tags/v0.1.1", "for-each-ref"} {
		w = newWorld(t)
		delete(w.localTags, "v0.1.1")
		w.failAfter = map[string]string{k: "for-each-ref"}
		cfg, _ = w.config()
		if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatal(k, err)
		}
	}
}

func unsignNewest(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, "3.targets.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := tuf.ParseUnverified(b, tuf.RoleTargets)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, tufrepo.Unsigned(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSignedBefore(t *testing.T) {
	targets := map[string]tuf.TargetFile{}
	for _, p := range []string{"v0.9.0/a", "v0.10.0/a", "v0.2.0/a", "v1.0.0/a", "x/v0.11.0", "v0.12/a", "v0.0.0/a"} {
		targets[p] = tuf.TargetFile{}
	}
	s := &tuf.Signed{Targets: targets}
	for v, want := range map[string]string{"1.0.0": "v0.10.0", "0.10.0": "v0.9.0", "0.2.0": "v0.0.0", "0.0.0": "", "2.0.0": "v1.0.0"} {
		ver, err := tuf.ParseVersion(v)
		if err != nil {
			t.Fatal(err)
		}
		if got := signedBefore(s, ver); got != want {
			t.Errorf("%s: %q, want %q", v, got, want)
		}
	}
	if got := signedBefore(nil, tuf.Version{Major: 1}); got != "" {
		t.Error(got)
	}
}

// TestLocalTag: a run that stopped between tag and push goes on with the same commit only.
func TestLocalTag(t *testing.T) {
	w := newWorld(t)
	w.localTags[tag] = sha
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("tag -a") {
		t.Error("made the tag again")
	}
	w = newWorld(t)
	w.localTags[tag] = baseSHA
	cfg, _ = w.config()
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "git tag -d "+tag) {
		t.Fatal(err)
	}
	w = newWorld(t)
	w.localTags[tag] = sha
	w.fail["rev-parse refs/tags/"+tag] = true
	cfg, _ = w.config()
	if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatal(err)
	}
}

// TestNoLogin: without a login of gh nothing can be told apart as ours.
func TestNoLogin(t *testing.T) {
	w := newWorld(t)
	cfg, _ := w.config()
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		if strings.Join(c.Args, " ") == "api user" {
			return []byte("{}"), nil
		}
		return w.Run(ctx, c)
	})
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
}
