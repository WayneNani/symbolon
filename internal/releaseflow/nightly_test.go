package releaseflow

import (
	"encoding/json"
	"io/fs"
	"maps"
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

// ciShards returns the shards of the only job with a list of them in a workflow, and that there are none missing.
func ciShards(t *testing.T, workflow string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", workflow))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^        shard: \[(1(?:, \d+)*)\]$`).FindAllSubmatch(b, -1)
	if len(m) != 1 {
		t.Fatalf("%d lists of shards", len(m))
	}
	shards := strings.Split(string(m[0][1]), ", ")
	for i, s := range shards {
		if s != strconv.Itoa(i+1) {
			t.Fatalf("shards %q", shards)
		}
	}
	return shards
}

// TestMutonceSum: the parts of the job mutation-diff-part in ci.yml count together, and only all of them.
func TestMutonceSum(t *testing.T) {
	ciShards(t, "ci.yml")
	dir := t.TempDir()
	report := func(shard string, killed, survived int) string {
		one := func(status string, n int) string { return strings.Repeat(`{"status":"`+status+`"},`, n) }
		return `{"shard":"` + shard + `","outcomes":[` + one("KILLED", killed-2) + one("TIMEOUT", 1) + one("MEMORY", 1) +
			one("SURVIVED", survived) + `{"status":"FLAKY"}]}`
	}
	writeFiles(t, dir, map[string]string{
		"one": report("1/2", 95, 0), "two": report("2/2", 95, 10), "low": report("2/2", 94, 11),
		"empty1": `{"shard":"1/2"}`, "empty2": `{"shard":"2/2","outcomes":null}`, "whole": `{"outcomes":[]}`, "bad": `{`,
	})
	for _, tc := range []struct {
		reports string
		want    string // "": refused
	}{
		{"one two", "score 95 % of 200 mutants"},
		{"two one", "score 95 % of 200 mutants"},
		{"empty1 empty2", "no mutants"},
		{"one empty2", "score 100 % of 95 mutants"},
		{"one low", ""}, // 94.5 %
		{"one", ""},     // a part is missing
		{"one one", ""},
		{"one two low", ""},
		{"whole", ""},
		{"one bad", ""},
		{"one gone", ""},
	} {
		out, _, err := script(t, dir, nil, "mutonce-sum.sh", append([]string{"95"}, strings.Fields(tc.reports)...)...)
		if (err == nil) != (tc.want != "") || !strings.Contains(out, tc.want) {
			t.Errorf("%s: %v\n%s", tc.reports, err, out)
		}
	}
}

// TestMutonceShards: the shards of the job mutation in nightly.yml together test every strict package once, or each of
// its parts once where a package is split.
func TestMutonceShards(t *testing.T) {
	root := repoRoot(t)
	shards := ciShards(t, "nightly.yml")
	got := map[string][]string{} // package -> its parts
	for _, s := range shards {
		units := strings.Fields(command(t, root, "make", "-s", "mutonce-shard-list", "SHARD="+s, "SHARDS="+strconv.Itoa(len(shards))))
		if len(units) == 0 {
			t.Errorf("shard %s is empty", s)
		}
		for _, u := range units {
			pkg, part, _ := strings.Cut(u, ":")
			got[pkg] = append(got[pkg], part)
		}
	}
	for pkg, parts := range got {
		slices.Sort(parts)
		for i, part := range parts {
			if want := strconv.Itoa(i+1) + "/" + strconv.Itoa(len(parts)); part != want && (part != "" || len(parts) > 1) {
				t.Errorf("%s: the parts are %q", pkg, parts)
				break
			}
		}
	}
	want := strings.Fields(command(t, root, "make", "-s", "mutonce-strict-dirs"))
	slices.Sort(want)
	if len(want) < 20 || !slices.Equal(slices.Sorted(maps.Keys(got)), want) {
		t.Errorf("the shards test\n%q\nwant\n%q", got, want)
	}
}
