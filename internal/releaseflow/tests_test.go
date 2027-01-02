package releaseflow

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// How the tests themselves run (Makefile, ci.yml): in parts, in RAM, and with an eye on the time.

// TestTestParts: the parts of a split package together run every test, fuzz seed and example of it once.
func TestTestParts(t *testing.T) {
	root := repoRoot(t)
	ci, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ci), "\n        part: [1, 2, 3, 4]\n") {
		t.Error("race-cli does not have the parts 1 to 4")
	}
	if n := strings.Count(string(ci), "\n        half: [1, 2]\n"); n != 2 {
		t.Errorf("%d jobs have both halves, race-vaultapp and android-emulator need them", n)
	}
	halves := ""
	for _, n := range []string{"1", "2"} {
		halves += command(t, root, "make", "-n", "race-vaultapp", "HALF="+n)
	}
	for _, n := range []string{"1", "2", "3", "4"} {
		if strings.Count(halves, "part-"+n+"-internal/vaultapp") != 1 {
			t.Errorf("the halves of race-vaultapp do not run part %s once", n)
		}
	}
	for _, pkg := range []string{"cmd/symbolon", "core/crypto", "core/sync", "internal/vaultapp"} {
		var got, want []string
		for _, n := range []string{"1", "2", "3", "4"} {
			part := strings.Fields(command(t, root, "make", "-s", "test-part-list", "PKG="+pkg, "SHARD="+n, "SHARDS=4"))
			if len(part) == 0 {
				t.Errorf("%s: part %s is empty", pkg, n)
			}
			got = append(got, part...)
		}
		files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pkg), "*_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range f.Decls {
				if f, ok := d.(*ast.FuncDecl); ok && f.Recv == nil && f.Name.Name != "TestMain" &&
					regexp.MustCompile(`^(Test|Fuzz|Example)($|[^a-z])`).MatchString(f.Name.Name) {
					want = append(want, f.Name.Name)
				}
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: the parts run %d tests, the package has %d", pkg, len(got), len(want))
		}
	}
}

// TestRuntimeJob: the job runtime of ci.yml waits for every other job, so that no slow one escapes it.
func TestRuntimeJob(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, jobs, _ := strings.Cut(string(b), "\njobs:\n")
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^  ([a-z0-9-]+):$`).FindAllStringSubmatch(jobs, -1) {
		names = append(names, m[1])
	}
	needs := regexp.MustCompile(`(?s)\n  runtime:\n    needs: \[(.*?)\]`).FindStringSubmatch(jobs)
	if needs == nil {
		t.Fatal("no job runtime")
	}
	got := append(strings.Fields(strings.ReplaceAll(needs[1], ",", " ")), "runtime")
	slices.Sort(got)
	slices.Sort(names)
	if !slices.Equal(got, names) {
		t.Errorf("runtime needs\n%q\nthe jobs are\n%q", got, names)
	}
}

// TestRAMTest: the command's exit code and its test files' place get through, too many files stop it, and nothing is
// left in RAM.
func TestRAMTest(t *testing.T) {
	dir := t.TempDir()
	run := func(limit, sh string) (string, string, error) {
		return script(t, dir, []string{"GOFLAGS=", "RAMTEST_FREE_MB=1", "RAMTEST_MAX_MB=" + limit}, "ramtest.sh", "sh", "-c", sh)
	}
	const place = `d="${GOFLAGS##*TMPDIR=}"; d="${d%\'}"; echo "$d"; `
	out, _, err := run("100", place+`test -d "$d" && exit 7`)
	got := strings.TrimSpace(out)
	if got == "" {
		t.Skip("no tmpfs for programs")
	}
	if err == nil || err.Error() != "exit status 7" || !strings.Contains(got, "/symbolon-test.") {
		t.Errorf("%q, %v", got, err)
	}
	out, stderr, err := run("1", place+`head -c 3000000 /dev/zero > "$d/big"; sleep 60`)
	if err == nil || !strings.Contains(stderr, "ramtest: stopped") {
		t.Errorf("too many files: %v, %s", err, stderr)
	}
	if _, err := os.Stat(strings.TrimSpace(out)); !os.IsNotExist(err) {
		t.Errorf("%s is left: %v", out, err)
	}
}
