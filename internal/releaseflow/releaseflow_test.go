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
	repo = "o/r"
	tag  = "v0.2.0"
	sha  = "1111111111111111111111111111111111111111"
	sums = "abc  symbolon_linux_amd64\n"
)

// world is GitHub, git and the owner's machine as the flow sees them. Sleep advances it (tick).
type world struct {
	t     *testing.T
	root  string
	calls []string
	// fail makes the first command containing the key fail.
	fail map[string]bool

	tagged      bool
	otherTags   []string
	node        string
	ci, nightly []run
	dispatchOK  bool // a started full run succeeds
	rel         *release
	relRuns     []run
	draftAfter  int // ticks until the release workflow has made the draft
	pending     bool
	publishFail bool // the job publish fails once
	uploadedSig string
	mainTargets string // newest targets on main ("" none)
	verifyOK    bool
	signOK      bool
	sigValid    func(path string) bool
	prs         []int
	checks      []job
	required    []string
	tufRun      *run
	published   tuf.Version
	pubErr      error
	confirm     bool
	prURL       string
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

	// A hybrid root (spec/16 §10): the root files of the tag and of main, its release key and SHA256SUMS.sigs.
	hybrid       *tuftest.HybridKey
	hybridRoot   []byte
	pqSignOK     bool   // sign-release -pq writes a SHA256SUMS.sigs that meets the release role
	uploadedSigs string // SHA256SUMS.sigs of the draft
}

// setHybrid makes the root of the tag and of main hybrid; signatures of SHA256SUMS are real.
func (w *world) setHybrid() {
	w.hybrid, w.pqSignOK = tuftest.NewHybridKey(), true
	w.hybridRoot = tuftest.HybridRoot(w.t, time.Now(), w.hybrid)
	w.sigValid = func(p string) bool {
		b, err := os.ReadFile(p)
		return err == nil && bytes.Equal(b, w.hybrid.SSH.Armored(tuf.NamespaceRelease, []byte(sums)))
	}
}

// signSigs is SHA256SUMS.sigs over sums: valid, or with the SLH half broken.
func (w *world) signSigs(sig []byte, ok bool) []byte {
	root, _, err := tuf.ParseUnverified(w.hybridRoot, tuf.RoleRoot)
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
	w := &world{t: t, root: t.TempDir(), fail: map[string]bool{}, node: "v24.22.2", dispatchOK: true,
		draftAfter: 1, pending: true, verifyOK: true, signOK: true, confirm: true, prURL: "https://x/pull/12",
		mergeOID: "2222", published: tuf.Version{Minor: 2},
		otherTags: []string{"refs/tags/v0.1.1", "refs/tags/x", "refs/tags/x9.0.0", "refs/tags/v0.1.9"},
		required:  []string{"go", "lint"}, checks: []job{{"go", "completed", "success"},
			{"lint", "completed", "skipped"}},
		// Oldest first, unlike GitHub: the flow sorts.
		ci: []run{{ID: 1, Event: "push", Status: "completed", Conclusion: "failure"},
			{ID: 5, Event: "push", Status: "completed", Conclusion: "success"}},
		mainTargets: targetsJSON(false, "v0.1.1/a"),
	}
	w.sigValid = func(p string) bool {
		b, err := os.ReadFile(p)
		return err == nil && string(b) == "good"
	}
	return w
}

func targetsJSON(signed bool, names ...string) string {
	m := map[string]any{}
	for _, n := range names {
		m[n] = map[string]any{"length": 1}
	}
	sigs := []any{}
	if signed {
		sigs = append(sigs, map[string]string{"keyid": "k"})
	}
	b, _ := json.Marshal(map[string]any{"signed": map[string]any{"targets": m}, "signatures": sigs})
	return string(b)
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
	if w.tufLag && w.tufRun == nil && w.called("--json mergeCommit") {
		w.tufRun = &run{ID: 80, Event: "push", Status: "queued"}
		return
	}
	for i := range w.ci {
		if w.ci[i].Status != "completed" {
			w.ci[i].Status, w.ci[i].Conclusion = "completed", yes(w.dispatchOK, "success", "failure")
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

func runsJSON(rs []run) []byte { return js(map[string]any{"workflow_runs": rs}) }

func (w *world) Run(_ context.Context, c Cmd) ([]byte, error) {
	line := c.Name + " " + strings.Join(c.Args, " ")
	w.calls = append(w.calls, line)
	for k := range w.fail {
		if strings.Contains(line+" ", k) {
			delete(w.fail, k)
			return nil, errors.New("boom: " + k)
		}
	}
	for k, after := range w.failAfter {
		if strings.Contains(line, k) && w.called(after) {
			delete(w.failAfter, k)
			return nil, errors.New("boom: " + k)
		}
	}
	for k, after := range w.hideAfter {
		if strings.Contains(line, k) && w.called(after) {
			if strings.Contains(line, "/runs?") {
				return runsJSON(nil), nil
			}
			return []byte("[]"), nil
		}
	}
	src := filepath.Join(w.root, "out", "release", tag, "src")
	assets := filepath.Join(src, "out", "release-verify", tag, "assets")
	tufWT := filepath.Join(w.root, "out", "release", tag, "tuf")
	api := strings.TrimPrefix(line, "gh api ")
	switch {
	case line == "gh repo view --json nameWithOwner --jq .nameWithOwner":
		return []byte(repo + "\n"), nil
	case strings.HasPrefix(line, cred+"fetch --quiet https://github.com/o/r.git +refs/"):
		return nil, nil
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
	case line == "git rev-parse refs/tags/"+tag+"^{commit}", line == "git rev-parse refs/remotes/origin/main":
		return []byte(sha + "\n"), nil
	case line == "git show "+sha+":extension/.nvmrc":
		return []byte("24.22.2\n"), nil
	case line == "node --version":
		return []byte(w.node + "\n"), nil
	case api == "repos/o/r/releases?per_page=100":
		rs := []release{{Tag: "v1.0.0"}, {Tag: "v0.1.1"}}
		if w.rel != nil {
			rs = append(rs, *w.rel)
		}
		return js(rs), nil
	case line == "git ls-tree --name-only refs/remotes/origin/main release/tuf/":
		if w.mainTargets == "" {
			return []byte("release/tuf/1.root.json\n"), nil
		}
		return []byte("release/tuf/1.root.json\nrelease/tuf/1.targets.json\nrelease/tuf/x.targets.json\n"), nil
	case line == "git show refs/remotes/origin/main:release/tuf/1.targets.json":
		return []byte(w.mainTargets), nil
	case api == "repos/o/r/actions/workflows/nightly.yml/runs?per_page=100&head_sha="+sha:
		return runsJSON(w.nightly), nil
	case strings.HasPrefix(line, "gh run rerun "):
		for _, rs := range [][]run{w.ci, w.relRuns} {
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
	case api == "repos/o/r/actions/workflows/ci.yml/runs?per_page=100&head_sha="+sha && w.dispatchLag > 0:
		return runsJSON(slices.DeleteFunc(slices.Clone(w.ci), func(r run) bool { return r.ID == 9 })), nil
	case api == "repos/o/r/actions/workflows/ci.yml/runs?per_page=100&head_sha="+sha:
		return runsJSON(w.ci), nil
	case strings.HasPrefix(line, "git -c tag.gpgSign=false tag -a "+tag+" -m Symbolon 0.2.0 "+sha):
		return nil, nil
	case line == cred+"push --quiet https://github.com/o/r.git refs/tags/"+tag:
		w.tagged = true
		if !w.relRunLag {
			w.relRuns = []run{{ID: 70, Event: "push", Status: "in_progress"}}
		}
		return nil, nil
	case api == "repos/o/r/actions/workflows/release.yml/runs?per_page=100&event=push&branch="+tag:
		return runsJSON(w.relRuns), nil
	case line == "git worktree add --quiet --detach "+src+" refs/tags/"+tag:
		w.write(filepath.Join(src, "go.mod"), "module x\n\ngo 1.27.5\n")
		w.write(filepath.Join(src, "release", "allowed_signers"), "x")
		if w.hybrid != nil {
			w.write(filepath.Join(src, "release", "tuf", "1.root.json"), string(w.hybridRoot))
		}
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
		}
		if !w.verifyOK {
			return nil, errors.New("mismatch")
		}
		return nil, nil
	case strings.HasPrefix(line, "gh release download "+tag+" --repo o/r --pattern SHA256SUMS.sig --output "):
		w.write(c.Args[len(c.Args)-2], w.uploadedSig)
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
		good := "good"
		if w.hybrid != nil {
			good = string(w.hybrid.SSH.Armored(tuf.NamespaceRelease, []byte(sums)))
		}
		w.write(c.Args[len(c.Args)-1]+".sig", yes(w.signOK, good, "bad"))
		return nil, nil
	case line == "go run ./cmd/symbolon-tuf sign-release -dir release/tuf -assets "+assets+" -sig "+
		filepath.Join(assets, "SHA256SUMS.sig")+" -pq",
		line == "go run ./cmd/symbolon-tuf sign-release -dir release/tuf -assets "+assets+" -sig "+
			filepath.Join(filepath.Dir(assets), "uploaded.sig")+" -pq":
		if !c.Terminal || !slices.Contains(c.Env, "SSH_AUTH_SOCK=") || c.Dir != src {
			w.t.Error("sign-release without the terminal, with the agent or outside the tag")
		}
		sig, err := os.ReadFile(c.Args[len(c.Args)-2])
		if err != nil {
			return nil, err
		}
		w.write(filepath.Join(assets, tuf.SigsName), string(w.signSigs(sig, w.pqSignOK)))
		return nil, nil
	case line == "gh release upload "+tag+" "+filepath.Join(assets, tuf.SigsName)+" --repo o/r":
		w.rel.Assets = append(w.rel.Assets, struct {
			Name string `json:"name"`
		}{tuf.SigsName})
		return nil, nil
	case line == "gh release download "+tag+" --repo o/r --pattern "+tuf.SigsName+" --output "+
		filepath.Join(filepath.Dir(assets), "uploaded.sigs")+" --clobber":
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
	case line == "gh pr list --repo o/r --head tuf-"+tag+" --state open --json number":
		var prs []map[string]int
		for _, n := range w.prs {
			prs = append(prs, map[string]int{"number": n})
		}
		return js(prs), nil
	case line == "git worktree add --quiet -B tuf-"+tag+" "+tufWT+" refs/remotes/origin/main":
		w.write(filepath.Join(tufWT, "release", "tuf", "1.targets.json"), targetsJSON(true, "v0.1.1/a"))
		if w.hybrid != nil {
			w.write(filepath.Join(tufWT, "release", "tuf", "1.root.json"), string(w.hybridRoot))
		}
		return nil, nil
	case strings.HasPrefix(line, "go run ./cmd/symbolon-tuf release -dir release/tuf -tag "+tag+" -assets "+assets):
		if slices.Contains(c.Args, "-sha3") != (w.hybrid != nil) {
			w.t.Error("symbolon-tuf release: -sha3 only under a hybrid root", c.Args)
		}
		w.write(filepath.Join(tufWT, "release", "tuf", "2.targets.json"), targetsJSON(false, tag+"/a"))
		return []byte("release/tuf/2.targets.json written with 1 targets of " + tag + "; sign it\n"), nil
	case strings.HasPrefix(line, "go run ./cmd/symbolon-tuf sign -dir release/tuf -key "):
		if !c.Terminal || !slices.Contains(c.Env, "SSH_AUTH_SOCK=") {
			w.t.Error("symbolon-tuf sign without the terminal or with the agent")
		}
		if slices.Contains(c.Args, "-pq") != (w.hybrid != nil) {
			w.t.Error("symbolon-tuf sign: -pq only under a hybrid root", c.Args)
		}
		w.write(filepath.Join(c.Dir, c.Args[len(c.Args)-1]), targetsJSON(true, tag+"/a"))
		return nil, nil
	case line == "git status --porcelain":
		return []byte("?? release/tuf/2.targets.json\n"), nil
	case line == "git add release/tuf/2.targets.json",
		line == "git -c commit.gpgsign=false commit --quiet -m TUF: "+tag,
		line == cred+"push --quiet --force https://github.com/o/r.git HEAD:refs/heads/tuf-"+tag:
		return nil, nil
	case strings.HasPrefix(line, "gh pr create --repo o/r --base main --head tuf-"+tag+" --title TUF: "+tag):
		if w.prChecks != nil {
			w.checks = w.prChecks
		}
		return []byte(w.prURL + "\n"), nil
	case api == "repos/o/r/rules/branches/main":
		var checks []map[string]string
		for _, r := range w.required {
			checks = append(checks, map[string]string{"context": r})
		}
		return js([]map[string]any{{"type": "deletion"},
			{"type": "required_status_checks", "parameters": map[string]any{"required_status_checks": checks}}}), nil
	case line == "gh pr view 12 --repo o/r --json headRefOid":
		return []byte(`{"headRefOid":"3333"}`), nil
	case api == "repos/o/r/commits/3333/check-runs?per_page=100":
		return js(map[string]any{"check_runs": w.checks}), nil
	case line == "gh pr merge 12 --repo o/r --squash --admin":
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
		return nil, nil
	case line == "gh pr view 12 --repo o/r --json mergeCommit":
		if !w.tufLag {
			w.tufRun = &run{ID: 80, Event: "push", Status: "queued"}
		}
		return js(map[string]any{"mergeCommit": map[string]string{"oid": w.mergeOID}}), nil
	case line == "gh api --method DELETE repos/o/r/git/refs/heads/tuf-"+tag:
		return nil, nil
	case api == "repos/o/r/actions/workflows/tuf.yml/runs?per_page=100&head_sha="+w.mergeOID:
		if w.tufRun == nil {
			return runsJSON(nil), nil
		}
		return runsJSON([]run{*w.tufRun}), nil
	case strings.HasPrefix(line, "git worktree remove --force "):
		if _, err := os.Stat(c.Args[len(c.Args)-1]); err != nil {
			return nil, err
		}
		return nil, os.RemoveAll(c.Args[len(c.Args)-1])
	case line == "git branch --list tuf-"+tag:
		return []byte("  tuf-" + tag + "\n"), nil
	case line == "git branch --quiet -D tuf-"+tag:
		return nil, nil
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
		Confirm:  func(string) bool { return w.confirm },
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
		"gh pr merge 12", "--method DELETE", "git branch --quiet -D"} {
		if !w.called(want) {
			t.Errorf("not called: %s", want)
		}
	}
	if _, err := os.Stat(filepath.Join(w.root, "out", "release", tag)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the release directory is left", err)
	}
	want := strings.ReplaceAll(`== preflight
   v0.2.0 at 111111111111 (tag new, release not published, update metadata missing)
== ci of the commit
   started a full ci run
   waiting for ci (push success, full run missing)
== tag
   pushed v0.2.0
== draft release
   waiting for the release workflow (in_progress)
== rebuild and compare (scripts/release-verify.sh)
   rebuilding v0.2.0 and comparing (20-40 minutes; log: ROOT/out/release/v0.2.0/verify.log)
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
	w.tagged, w.rel, w.mainTargets = true, &release{Tag: tag}, targetsJSON(true, tag+"/a")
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
	w.prs = []int{12}
	src := filepath.Join(w.root, "out", "release", tag, "src")
	w.write(filepath.Join(src, "go.mod"), "go 1.27.5\n")
	dir := filepath.Join(src, "out", "release-verify", tag)
	w.write(filepath.Join(dir, "assets", "SHA256SUMS"), sums)
	w.write(filepath.Join(dir, "verified"), sum([]byte(sums)))
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, not := range []string{"scripts/release-verify.sh " + tag, "ssh-keygen -Y sign", "gh release upload",
		"gh pr create"} {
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
	w.write(filepath.Join(assets, "SHA256SUMS.sig"), sig)
	w.mainTargets = targetsJSON(true, tag+"/a")
	w.write(filepath.Join(filepath.Dir(assets), "verified"), marker) // "0" sorts before every sum, "z" after
	cfg, out := w.config()
	cfg.Out = out
	// The worktree exists from the earlier run.
	src := filepath.Join(w.root, "out", "release", tag, "src")
	w.write(filepath.Join(src, "go.mod"), "go 1.27.5\n")
	w.write(filepath.Join(src, "release", "allowed_signers"), "x")
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("ssh-keygen -Y sign") != (sig == "bad") || !w.called("gh release upload") ||
		!w.called("scripts/release-verify.sh "+tag) {
		t.Error(w.calls)
	}
}

// TestNightly: a successful nightly run is the full run; ci is not started.
func TestNightly(t *testing.T) {
	w := newWorld(t)
	w.nightly = []run{{ID: 6, Event: "schedule", Status: "completed", Conclusion: "success"}}
	w.ci = append(w.ci, run{ID: 4, Event: "workflow_dispatch", Status: "completed", Conclusion: "failure"})
	w.ci[2].Event = "pull_request"
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("gh workflow run") {
		t.Error("started ci although nightly passed")
	}
}

// TestRerun: a failed ci run, a failed release run and a failed publish are rerun after confirmation.
func TestRerun(t *testing.T) {
	w := newWorld(t)
	w.ci[1].Status, w.ci[1].Conclusion = "completed", "failure"
	w.publishFail = true
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(strings.Join(w.calls, "\n"), "gh run rerun"); n != 2 {
		t.Errorf("%d reruns", n)
	}
	if n := strings.Count(strings.Join(w.calls, "\n"), "--method POST"); n != 2 {
		t.Errorf("%d approvals", n)
	}
	if !strings.Contains(out.String(), "rerunning the failed jobs of ci (push)") {
		t.Error(out)
	}
}

// TestReleaseRunRerun: a failed release workflow before the draft is rerun.
func TestReleaseRunRerun(t *testing.T) {
	w := newWorld(t)
	w.tagged, w.draftAfter = true, 0
	w.relRuns = []run{{ID: 70, Event: "push", Status: "completed", Conclusion: "failure"}}
	w.mainTargets = targetsJSON(true, tag+"/a")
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
		"node":            {func(w *world, _ *Config) { w.node = "v26.0.0" }, ErrUsage, "nvm install 24.22.2"},
		"ci declined":     {func(w *world, _ *Config) { w.ci[1].Conclusion = "failure"; w.confirm = false }, ErrFailed, "ci (push)"},
		"full run failed": {func(w *world, _ *Config) { w.dispatchOK = false; w.confirm = false }, ErrFailed, "ci (full run)"},
		"ci timeout":      {func(w *world, _ *Config) { w.ci = nil }, ErrTimeout, "ci of"},
		"no draft":        {func(w *world, _ *Config) { w.draftAfter = 0 }, ErrTimeout, "draft release"},
		"release ok, no draft": {func(w *world, _ *Config) {
			w.tagged, w.draftAfter = true, 0
			w.relRuns = []run{{ID: 70, Event: "push", Status: "completed", Conclusion: "success"}}
		}, ErrState, "without a release"},
		"not reproducible": {func(w *world, _ *Config) { w.verifyOK = false }, ErrFailed, "do not sign"},
		"bad new sig":      {func(w *world, _ *Config) { w.signOK = false }, ErrFailed, "does not verify"},
		"node older":       {func(w *world, _ *Config) { w.node = "v10.0.0" }, ErrUsage, "node v10.0.0"},
		"push timed out": {func(w *world, _ *Config) {
			w.ci[1].Conclusion, w.confirm = "timed_out", false
		}, ErrFailed, "ci (push)"},
		"required check missing": {func(w *world, _ *Config) {
			w.required = []string{"m"}
			w.checks = []job{{"go", "completed", "success"}, {"z", "completed", "success"}}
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
			w.checks = append(w.checks, job{"lint2", "completed", "failure"})
		}, ErrFailed, "check lint2"},
		"no merge commit": {func(w *world, _ *Config) { w.mergeOID = "" }, ErrState, "no merge commit"},
		"bad pr url":      {func(w *world, _ *Config) { w.prURL = "https://x/pull/abc" }, ErrState, "gh pr create"},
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
		"bad targets": {func(w *world, _ *Config) { w.mainTargets = "{" }, ErrState, "targets metadata"},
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
	for _, k := range []string{"gh repo view", "fetch --quiet https://github.com/o/r.git +refs/heads",
		"matching-refs/tags/" + tag, "matching-refs/tags/v ", "rev-parse refs/remotes", ".nvmrc", "node --version",
		"releases?per_page", "ls-tree", "git show refs/remotes", "ci.yml/runs", "nightly.yml/runs", "gh workflow run",
		"tag -a", "o/r.git refs/tags/" + tag + " ", "release.yml/runs", "worktree add --quiet --detach",
		"--pattern SHA256SUMS --output -", "gh release upload", "pending_deployments", "--method POST",
		"gh pr list", "worktree add --quiet -B", "symbolon-tuf release", "symbolon-tuf sign", "git status --porcelain",
		"git add", "commit --quiet", "HEAD:refs/heads", "gh pr create", "rules/branches", "--json headRefOid",
		"check-runs", "gh pr merge", "--json mergeCommit", "tuf.yml/runs", "worktree remove", "branch --list", "branch --quiet -D",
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
		"--pattern SHA256SUMS.sig", "rev-parse --show-toplevel", "status --porcelain --untracked-files=no"} {
		t.Run(k, func(t *testing.T) {
			w := newWorld(t)
			w.tagged, w.draftAfter = true, 0
			w.relRuns = []run{{ID: 70, Event: "push", Status: "completed", Conclusion: "failure"}}
			w.uploadedSig = "good"
			src := filepath.Join(w.root, "out", "release", tag, "src")
			w.write(filepath.Join(src, "go.mod"), "go 1.27.5\n")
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
	w.prChecks = []job{{"go", "in_progress", ""}}
	w.pubErr = errors.New("site lags")
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.called("gh pr create") && len(w.checks) == 1 && w.checks[0].Status == "completed" {
			w.checks = append(w.checks, job{"lint", "completed", "neutral"})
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

// TestDeleteBranchFails: a branch that cannot be deleted is reported, not fatal; no branch to delete locally.
func TestDeleteBranchFails(t *testing.T) {
	w := newWorld(t)
	w.fail["--method DELETE"] = true
	cfg, out := w.config()
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		if strings.Join(c.Args, " ") == "branch --list tuf-"+tag {
			return nil, nil
		}
		return w.Run(ctx, c)
	})
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "could not delete the branch") || w.called("branch --quiet -D") {
		t.Error(out)
	}
}

// TestNoTargetsYet: main has no targets metadata, the TUF worktree exists from an earlier run with a signed file.
func TestNoTargetsYet(t *testing.T) {
	w := newWorld(t)
	w.mainTargets = ""
	tufWT := filepath.Join(w.root, "out", "release", tag, "tuf")
	w.write(filepath.Join(tufWT, "release", "tuf", "2.targets.json"), targetsJSON(true, tag+"/a"))
	cfg, out := w.config()
	cfg.Runner = runnerFunc(func(ctx context.Context, c Cmd) ([]byte, error) {
		if strings.Join(c.Args, " ") == "status --porcelain" {
			return nil, nil
		}
		return w.Run(ctx, c)
	})
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("symbolon-tuf") || w.called("commit --quiet") {
		t.Error(w.calls)
	}
}

// TestBadJSON: an answer that is not JSON is an error.
func TestBadJSON(t *testing.T) {
	for k, msg := range map[string]string{"matching-refs/tags/" + tag: "gh api repos/", "gh pr list": "gh pr list:",
		"--json headRefOid": "gh pr view:", "--json mergeCommit": "gh pr view:"} {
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

func TestBadTUFTargets(t *testing.T) {
	w := newWorld(t)
	w.mainTargets = ""
	tufWT := filepath.Join(w.root, "out", "release", tag, "tuf")
	w.write(filepath.Join(tufWT, "release", "tuf", "1.targets.json"), "{")
	cfg, _ := w.config()
	if err := Run(context.Background(), cfg); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	w = newWorld(t)
	w.mainTargets = ""
	if err := os.MkdirAll(filepath.Join(w.root, "out", "release", tag, "tuf"), 0o750); err != nil {
		t.Fatal(err)
	}
	cfg, _ = w.config()
	if err := Run(context.Background(), cfg); err == nil {
		t.Fatal("no error without release/tuf")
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

func TestNewestTargets(t *testing.T) {
	file, n := newestTargets([]string{"a/1.targets.json", "a/10.targets.json", "a/9.targets.json", "a/2.root.json",
		"a/x.targets.json"})
	if file != "a/10.targets.json" || n != 10 {
		t.Fatal(file, n)
	}
	if file, n := newestTargets(nil); file != "" || n != 0 {
		t.Fatal(file, n)
	}
	if file, n := newestTargets([]string{"7", "0.targets.json", "a/3.targets.json", "b/3.targets.json"}); file !=
		"a/3.targets.json" || n != 3 {
		t.Fatal(file, n)
	}
}

// TestLags: runs and the approval show up a poll late; the push run of ci is still running.
func TestLags(t *testing.T) {
	w := newWorld(t)
	w.dispatchLag, w.relRunLag, w.approvalLag, w.tufLag = 2, true, 2, true
	w.ci[1].Status, w.ci[1].Conclusion = "in_progress", ""
	w.prChecks = []job{}
	w.required = nil
	cfg, out := w.config()
	cfg.Sleep = func(context.Context, time.Duration) error {
		if w.called("gh pr create") && len(w.checks) == 0 {
			w.checks = []job{{"go", "completed", "success"}}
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
	if n := strings.Count(strings.Join(w.calls, "\n"), "--method POST"); n != 1 {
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
		"check runs":              {fail: map[string]string{"check-runs": "gh pr create"}},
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
		"no targets in the worktree": {set: func(w *world) {
			w.mainTargets = ""
			w.write(filepath.Join(w.root, "out", "release", tag, "tuf", "release", "tuf", "1.root.json"), "{}")
		}, prefix: "update metadata (TUF targets): read "},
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
	w.ci[1].Status, w.ci[1].Conclusion = "in_progress", ""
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
	if n := strings.Count(out.String(), "waiting for ci (push in_progress, full run queued)"); n != 1 {
		t.Errorf("printed %d times:\n%s", n, out)
	}
	w = newWorld(t)
	w.ci[1].Status, w.ci[1].Conclusion = "in_progress", ""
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
		start bool
	}{
		"action required": {set: func(w *world) { w.ci[1].Status, w.ci[1].Conclusion = "action_required", "" },
			start: true},
		"nightly timed out": {set: func(w *world) {
			w.nightly = []run{{ID: 6, Event: "schedule", Status: "completed", Conclusion: "timed_out"}}
		}, start: true},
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
			if w.called("gh workflow run") != tc.start || w.called("gh run rerun") {
				t.Error(w.calls)
			}
			if name == "full run running" && !strings.Contains(out.String(), "full run in_progress)") {
				t.Error(out)
			}
		})
	}
}

// TestPushRunning: a running push run is waited for, also when the full run passed.
func TestPushRunning(t *testing.T) {
	w := newWorld(t)
	w.ci[1].Status, w.ci[1].Conclusion = "in_progress", ""
	w.ci = append(w.ci, run{ID: 7, Event: "workflow_dispatch", Status: "completed", Conclusion: "success"})
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "waiting for ci (push in_progress, full run success)") {
		t.Error(out)
	}
}

// TestUnsignedTargets: the targets with the release exist unsigned in the TUF worktree (the touch was missed).
func TestUnsignedTargets(t *testing.T) {
	w := newWorld(t)
	w.write(filepath.Join(w.root, "out", "release", tag, "tuf", "release", "tuf", "2.targets.json"),
		targetsJSON(false, tag+"/a"))
	cfg, out := w.config()
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w.called("symbolon-tuf release") || !w.called("symbolon-tuf sign") {
		t.Error(w.calls)
	}
}

// TestExtraCheck: a check that is not required is waited for too.
func TestExtraCheck(t *testing.T) {
	w := newWorld(t)
	w.prChecks = []job{{"go", "completed", "success"}, {"lint", "completed", "success"}, {"extra", "queued", ""}}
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
		if w.called("gh pr create") && len(w.checks) == 0 {
			w.checks = []job{{"go", "completed", "success"}, {"lint", "completed", "success"}}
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
			w.mainTargets = targetsJSON(true, tag+"/a")
			good := w.hybrid.SSH.Armored(tuf.NamespaceRelease, []byte(sums))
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
				src := filepath.Join(w.root, "out", "release", tag, "src")
				w.write(filepath.Join(src, "go.mod"), "go 1.27.5\n")
				w.write(filepath.Join(src, "release", "allowed_signers"), "x")
				w.write(filepath.Join(src, "release", "tuf", "1.root.json"), string(w.hybridRoot))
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

func TestHybridRootFile(t *testing.T) {
	tuftest.SkipRealSLHUnderRace(t)
	dir := t.TempDir()
	if hybridRoot(dir) != nil || hybridRoot(filepath.Join(dir, "none")) != nil {
		t.Fatal("no root")
	}
	hybrid := tuftest.HybridRoot(t, time.Now(), tuftest.NewHybridKey())
	classical := tuftest.New(t, time.Now()).RootFile(1)
	for name, b := range map[string][]byte{"1.root.json": classical, "x.root.json": hybrid, "2.root.jsonx": hybrid,
		"-3.root.json": hybrid} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if hybridRoot(dir) != nil {
		t.Fatal("the newest root is classical")
	}
	if err := os.WriteFile(filepath.Join(dir, "2.root.json"), hybrid, 0o600); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hybridRoot(dir), hybrid) {
		t.Fatal("the newest root is hybrid")
	}
	if err := os.WriteFile(filepath.Join(dir, "3.root.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if hybridRoot(dir) != nil {
		t.Fatal("a malformed root")
	}
}
