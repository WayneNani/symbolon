package releaseflow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/WayneNani/symbolon/core/tuf"
	"github.com/WayneNani/symbolon/internal/tufrepo"
)

// Clean makes text from GitHub, git or a command safe for the terminal: control and format characters (escape
// sequences, bidirectional overrides, zero-width characters) and invalid UTF-8 are written as escapes. Line feeds stay.
func Clean(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case r == '\n' || unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
		s = s[n:]
	}
	return b.String()
}

// line is Clean for text that must stay on one line.
func line(s string) string { return strings.ReplaceAll(Clean(s), "\n", `\n`) }

// sensitive are the paths that decide what is built, checked, signed or run on this machine and by the update
// channel (release tools, workflows, containers, dependencies, trust anchors); see also the review rules of
// .github/CODEOWNERS.
var sensitive = regexp.MustCompile(`^(\.github|scripts|tools|packaging|release|core/tuf|core/tufpq|core/crypto|` +
	`internal/(releaseflow|tufrepo|update|ctap|version)|cmd/symbolon-(release|tuf)|server/deploy)/` +
	`|(^|/)(Makefile|Containerfile[^/]*|go\.(mod|sum|work)|package(-lock)?\.json|\.npmrc|\.nvmrc|\.gitattributes|\.gitmodules)$`)

var metadataFile = regexp.MustCompile(`^release/tuf/([1-9][0-9]*\.(root|targets)\.json)$`)

// mainRepo copies the TUF files of main to dir and returns them as a repository, and the newest root and targets:
// both verified from the built-in root (spec/16 UP-17). Without any targets on main they are nil.
func (f *flow) mainRepo(ctx context.Context, dir string) (repo tufrepo.Repo, targets *tuf.Signed, err error) {
	repo = tufrepo.Repo{Dir: dir, Trusted: f.Trusted}
	ls, err := f.out(ctx, f.Root, "git", "ls-tree", "-z", "--name-only", mainRef, "release/tuf/")
	if err != nil {
		return repo, nil, err
	}
	has := false
	for p := range strings.SplitSeq(string(ls), "\x00") {
		m := metadataFile.FindStringSubmatch(p)
		if m == nil {
			continue
		}
		b, err := f.out(ctx, f.Root, "git", "show", mainRef+":"+p)
		if err != nil {
			return repo, nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, m[1]), b, 0o600); err != nil {
			return repo, nil, err
		}
		has = has || m[2] == tuf.RoleTargets
	}
	if !has {
		return repo, nil, nil
	}
	if targets, err = repo.NewestSigned(); err != nil {
		return repo, nil, fmt.Errorf("%w: release/tuf on main: %w", ErrState, err)
	}
	return repo, targets, nil
}

// onMain returns the newest targets on main (nil if there are none) and sets tufDone if they name the release.
func (f *flow) onMain(ctx context.Context) (*tuf.Signed, error) {
	dir, err := os.MkdirTemp("", "symbolon-release-tuf-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir) //nolint:errcheck // temporary
	_, s, err := f.mainRepo(ctx, dir)
	if err != nil || s == nil {
		return nil, err
	}
	for p := range s.Targets {
		f.tufDone = f.tufDone || strings.HasPrefix(p, f.Tag+"/")
	}
	return s, nil
}

// signedBefore returns the newest release below version that targets name, "" if there is none.
func signedBefore(targets *tuf.Signed, version tuf.Version) string {
	best, tag := tuf.Version{}, ""
	if targets == nil {
		return ""
	}
	for p := range targets.Targets {
		t, _, _ := strings.Cut(p, "/")
		if !tagRE.MatchString(t) {
			continue
		}
		if v, _ := tuf.ParseVersion(t[1:]); v.Less(version) && (tag == "" || best.Less(v)) {
			best, tag = v, t
		}
	}
	return tag
}

// tagObject returns the object the local tag names, "" if there is no such tag.
func (f *flow) tagObject(ctx context.Context, tag string) (string, error) {
	return f.git(ctx, f.Root, "for-each-ref", "--format=%(objectname)", "refs/tags/"+tag)
}

// base returns the commit of the last release signed offline. Its tag here must be the one on GitHub: a tag moved
// there would hide commits from the review.
func (f *flow) base(ctx context.Context) (string, error) {
	refs, err := f.refs(ctx, f.baseTag)
	if err != nil {
		return "", err
	}
	remote := refs["refs/tags/"+f.baseTag]
	if remote == "" {
		return "", fmt.Errorf("%w: GitHub has no tag %s, the last release in the signed update metadata", ErrState, f.baseTag)
	}
	local, err := f.tagObject(ctx, f.baseTag)
	if err != nil {
		return "", err
	}
	if local == "" {
		if _, err := f.git(ctx, f.Root, append(f.https(), "fetch", "--quiet", "--no-tags", f.remote(),
			"refs/tags/"+f.baseTag+":refs/tags/"+f.baseTag)...); err != nil {
			return "", err
		}
		if local, err = f.tagObject(ctx, f.baseTag); err != nil {
			return "", err
		}
		f.status("the tag %s was not here, it comes from GitHub: compare its commit with your records", f.baseTag)
	}
	if local != remote {
		return "", fmt.Errorf("%w: the tag %s here (%s) is not the one on GitHub (%s): it was moved", ErrState, f.baseTag,
			local, line(remote))
	}
	return f.git(ctx, f.Root, "rev-parse", "refs/tags/"+f.baseTag+"^{commit}")
}

// emptyTree is git's object of a tree without files, the base of the first release.
const emptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// review shows what the release brings since the last one that was signed offline and lets the owner approve it by
// typing the tag: before the tag exists, and for a tag that exists before the first signature. A GitHub account or a
// merged pull request can put code on main; only the owner's look at it keeps that out of a signed release.
func (f *flow) review(ctx context.Context) error {
	if f.published && f.tufDone {
		return nil
	}
	if _, err := f.git(ctx, f.Root, "merge-base", "--is-ancestor", f.sha, mainRef); err != nil {
		return fmt.Errorf("%w: the commit %s of %s is not on main: %w", ErrState, f.sha, f.Tag, err)
	}
	from, since, commits := emptyTree, "the beginning (no release in the signed update metadata)", f.sha
	if f.baseTag != "" {
		base, err := f.base(ctx)
		if err != nil {
			return err
		}
		if _, err := f.git(ctx, f.Root, "merge-base", "--is-ancestor", base, f.sha); err != nil {
			return fmt.Errorf("%w: %s (%s) is not an ancestor of %s: %w", ErrState, f.baseTag, base, f.sha, err)
		}
		from, commits = base, base+".."+f.sha
		since = fmt.Sprintf("%s (%s), the last release signed offline", f.baseTag, base)
	}
	marker := filepath.Join(f.Root, "out", "release", f.Tag, "reviewed")
	if b, _ := os.ReadFile(marker); string(b) == from+" "+f.sha+"\n" { //nolint:gosec // G304: below Root; none: ""
		f.status("already reviewed (%s)", commits)
		return nil
	}
	if err := f.show(ctx, from, commits, since); err != nil {
		return err
	}
	answer, err := f.Ask(fmt.Sprintf("Type %s to release this state, anything else stops: ", f.Tag))
	if err != nil {
		return fmt.Errorf("%w: the review needs an answer at the terminal: %w", ErrUsage, err)
	}
	if strings.TrimSpace(answer) != f.Tag {
		return fmt.Errorf("%w: not approved, nothing was signed or pushed by this run", ErrFailed)
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0o750); err != nil {
		return err
	}
	return os.WriteFile(marker, []byte(from+" "+f.sha+"\n"), 0o600)
}

// gitView are the options of the commands whose output is reviewed: no replacement objects and nothing from the git
// configuration that changes what is shown.
var gitView = []string{"--no-replace-objects", "-c", "log.showSignature=false", "-c", "core.quotePath=true"}

// show prints the commits, the diffstat and the sensitive files between from and the release commit.
func (f *flow) show(ctx context.Context, from, commits, since string) error {
	mail, err := f.git(ctx, f.Root, "config", "user.email")
	if err != nil {
		return err
	}
	own := []string{strings.ToLower(mail), strings.ToLower(f.me.Login + "@users.noreply.github.com"),
		strings.ToLower(strconv.FormatInt(f.me.ID, 10) + "+" + f.me.Login + "@users.noreply.github.com")}
	logs, err := f.out(ctx, f.Root, "git", slices.Concat(gitView, []string{"log", "-z", "--no-color", "--no-mailmap",
		"--no-notes", "--format=%H%x00%an%x00%ae%x00%s", commits, "--"})...)
	if err != nil {
		return err
	}
	diff := func(args ...string) ([]byte, error) {
		return f.out(ctx, f.Root, "git", slices.Concat(gitView, []string{"diff", "--no-color", "--no-ext-diff",
			"--no-textconv", "--no-renames", "--ignore-submodules=none"}, args, []string{from, f.sha, "--"})...)
	}
	names, err := diff("--name-only", "-z")
	if err != nil {
		return err
	}
	stat, err := diff("--stat=120")
	if err != nil {
		return err
	}
	var fields []string
	if len(logs) > 0 {
		fields = strings.Split(strings.TrimSuffix(string(logs), "\x00"), "\x00")
	}
	if len(fields)%4 != 0 {
		return fmt.Errorf("%w: git log: %d fields", ErrState, len(fields))
	}
	var list bytes.Buffer
	foreign := 0
	for c := range slices.Chunk(fields, 4) {
		mark := " "
		if !slices.Contains(own, strings.ToLower(c[2])) {
			mark = "!"
			foreign++
		}
		fmt.Fprintf(&list, "   %s %.12s %s <%s>: %s\n", mark, line(c[0]), line(c[1]), line(c[2]), line(c[3]))
	}
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(f.Out, format, args...) }
	p("   changes since %s:\n\n%s\n", since, list.Bytes())
	for l := range strings.Lines(Clean(string(stat))) {
		p("   %s", l)
	}
	p("\n   %d commits, %d of them not by you (marked !; the author of a commit is only a claim)\n", len(fields)/4, foreign)
	var hot []string
	for n := range strings.SplitSeq(strings.TrimSuffix(string(names), "\x00"), "\x00") {
		if sensitive.MatchString(n) {
			hot = append(hot, line(n))
		}
	}
	if len(hot) > 0 {
		p("   ! %d changed files decide what is built, checked and signed or run on this machine:\n", len(hot))
		for _, n := range hot {
			p("   ! %s\n", n)
		}
	}
	p("   read the changes: git diff %s %s\n", from, f.sha)
	return nil
}

// account is the GitHub account of the owner's gh login.
type account struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
}

func (f *flow) post(ctx context.Context, v any, path string, body any) error {
	in, err := json.Marshal(body)
	if err != nil {
		return err
	}
	b, err := f.Runner.Run(ctx, Cmd{Dir: f.Root, Name: "gh", Args: []string{"api", "--method", "POST", path, "--input",
		"-"}, Stdin: in})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("gh api %s: %w", path, err)
	}
	return nil
}
