package releaseflow

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The nightly run splits its long jobs (docs/ci.md, nightly.yml). A part that no job runs would go unnoticed there, so
// these tests compare the jobs with everything there is.

// TestFuzzJobs: the jobs of scripts/fuzz.sh together run every Fuzz target of the root module once, and none has more
// than its share of fuzzing.
func TestFuzzJobs(t *testing.T) {
	root := repoRoot(t)
	var want []string
	target := regexp.MustCompile(`(?m)^func (Fuzz\w*)\(`)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			_, err := os.Stat(filepath.Join(p, "go.mod"))
			if p != root && (err == nil || slices.Contains([]string{".git", "node_modules", "testdata", "out"}, d.Name())) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		dir, err := filepath.Rel(root, filepath.Dir(p))
		for _, m := range target.FindAllStringSubmatch(string(b), -1) {
			want = append(want, "./"+filepath.ToSlash(dir)+" "+m[1])
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(want)
	for fuzztime, most := range map[string]int{"10m": 5, "1h": 1} {
		stdout, stderr, err := script(t, root, nil, "fuzz.sh", "jobs", fuzztime)
		if err != nil {
			t.Fatal(err, stderr)
		}
		var jobs []struct {
			Name, Package, Targets string
			Timeout                int
		}
		if err := json.Unmarshal([]byte(stdout), &jobs); err != nil {
			t.Fatal(err)
		}
		if len(jobs) > 256 {
			t.Errorf("%s: %d jobs, a matrix has at most 256", fuzztime, len(jobs))
		}
		var got, names []string
		for _, j := range jobs {
			targets := strings.Fields(j.Targets)
			if len(targets) == 0 || len(targets) > most || j.Timeout <= 30 || j.Timeout > 360 {
				t.Errorf("%s: %+v", fuzztime, j)
			}
			names = append(names, j.Name)
			for _, f := range targets {
				got = append(got, j.Package+" "+f)
			}
		}
		slices.Sort(got)
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: the jobs run\n%s\nwant\n%s", fuzztime, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		slices.Sort(names)
		if len(slices.Compact(names)) != len(jobs) {
			t.Errorf("%s: two jobs with one name", fuzztime) // they would overwrite each other's artifacts
		}
	}
	for _, bad := range []string{"", "0m", "10", "10m;id", "6h"} {
		if stdout, _, err := script(t, root, nil, "fuzz.sh", "jobs", bad); err == nil {
			t.Errorf("fuzz time %q: %s", bad, stdout)
		}
	}
}

// TestMutationDiffOperators: the jobs mutation-diff and mutation-diff-2 in ci.yml together have every operator of the
// nightly split, which scripts/mutonce-shard.sh compares with those of mutonce, once.
func TestMutationDiffOperators(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var got, want []string
	parts := regexp.MustCompile(`(?m)^      OPS: ([A-Z,]+)$`).FindAllSubmatch(b, -1)
	for _, m := range parts {
		got = append(got, strings.Split(string(m[1]), ",")...)
	}
	for _, u := range strings.Fields(command(t, root, "make", "-s", "mutonce-units")) {
		if pkg, ops, split := strings.Cut(u, ":"); split && pkg == "core/sync" {
			want = append(want, strings.Split(ops, ",")...)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if len(parts) != 2 || len(want) < 6 || !slices.Equal(got, want) {
		t.Errorf("%d jobs with the operators %q, want 2 with %q", len(parts), got, want)
	}
}

// TestMutonceShards: the shards of the job mutation in nightly.yml together test every strict package once, or once
// per operator where a package is split (scripts/mutonce-shard.sh compares the operators with those of mutonce).
func TestMutonceShards(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "nightly.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^        shard: \[(1(?:, \d+)*)\]$`).FindAllSubmatch(b, -1)
	if len(m) != 1 {
		t.Fatalf("%d lists of shards", len(m))
	}
	shards := strings.Split(string(m[0][1]), ", ")
	var got []string
	seen := map[string]bool{}
	for i, s := range shards {
		if s != strconv.Itoa(i+1) {
			t.Fatalf("shards %q", shards)
		}
		units := strings.Fields(command(t, root, "make", "-s", "mutonce-shard-list", "SHARD="+s, "SHARDS="+strconv.Itoa(len(shards))))
		if len(units) == 0 {
			t.Errorf("shard %s is empty", s)
		}
		for _, u := range units {
			pkg, ops, split := strings.Cut(u, ":")
			got = append(got, pkg)
			for _, op := range strings.Split(ops, ",") {
				if seen[pkg+op] || split == (op == "") {
					t.Errorf("%s: twice, or without an operator", u)
				}
				seen[pkg+op] = true
			}
		}
	}
	slices.Sort(got)
	want := strings.Fields(command(t, root, "make", "-s", "mutonce-strict-dirs"))
	slices.Sort(want)
	if len(want) < 20 || !slices.Equal(slices.Compact(got), want) {
		t.Errorf("the shards test\n%q\nwant\n%q", got, want)
	}
}
