package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

var errBoom = errors.New("boom")

// record replaces the seams: every step is noted, and the step named fail does not happen.
func record(t *testing.T, fail string) *[]string {
	t.Helper()
	sf, rn, sd := syncFile, rename, syncDir
	t.Cleanup(func() { syncFile, rename, syncDir = sf, rn, sd })
	var steps []string
	step := func(name string, do func() error) error {
		steps = append(steps, name)
		if name == fail {
			return errBoom
		}
		return do()
	}
	syncFile = func(f *os.File) error { return step("sync file", func() error { return sf(f) }) }
	rename = func(a, b string) error { return step("rename", func() error { return rn(a, b) }) }
	syncDir = func(d string) error { return step("sync directory", func() error { return sd(d) }) }
	return &steps
}

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestWriteOrder: the content is on the disk before the name points to it, and the name before Write returns. A step
// that fails is an error, nothing after it happens, and no temporary file stays.
func TestWriteOrder(t *testing.T) {
	all := []string{"sync file", "rename", "sync directory"}
	for i, fail := range append(slices.Clone(all), "") {
		t.Run("fails: "+fail, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "state")
			if err := Write(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			steps := record(t, fail)
			err := Write(path, []byte("new"), 0o640)
			if errors.Is(err, errBoom) != (fail != "") {
				t.Fatal(err)
			}
			if want := all[:min(i+1, len(all))]; !slices.Equal(*steps, want) {
				t.Fatalf("steps %q, want %q", *steps, want)
			}
			want := "old"
			if i >= 2 {
				want = "new" // renamed
			}
			if got := content(t, path); got != want {
				t.Fatalf("content %q, want %q", got, want)
			}
			if left, _ := os.ReadDir(dir); len(left) != 1 {
				t.Fatalf("%d files left", len(left))
			}
			if fi, _ := os.Stat(path); fail == "" && fi.Mode().Perm() != 0o640 {
				t.Fatalf("mode %v", fi.Mode())
			}
		})
	}
}

func TestWriteFailures(t *testing.T) {
	dir := t.TempDir()
	if err := Write(filepath.Join(dir, "none", "state"), nil, 0o600); err == nil {
		t.Fatal("written into a directory that does not exist")
	}
	if err := os.Mkdir(filepath.Join(dir, "taken"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(dir, "taken"), nil, 0o600); err == nil {
		t.Fatal("written over a directory")
	}
	if err := syncDirectory(filepath.Join(dir, "none")); err == nil {
		t.Fatal("synced a directory that does not exist")
	}
}
