package versions

import (
	"os"
	"path/filepath"
	"testing"
)

// state is an older state of Symbolon that these tests know, with its frozen data in testdata/<name> and its programs
// built from the tag or commit of that name (scripts/versions.sh). testdata/README.md says when to add one.
type state struct {
	name string
	// refused: the current clients do not read this state's data (spec/28 CM-5: before 1.0 a format may change in
	// place). They have to say so and to leave it alone. Its frozen world is small.
	refused bool
	// apart: its data is read, but its clients and servers cannot share the transparency log with those of this tree (the
	// C2SP switch, spec/20), and its clients do not read a directory that a current one wrote. Server and devices are
	// updated together.
	apart bool
}

var states = []state{
	// v0.1.0 has the same programs (the tags differ in release.yml and the Makefile only).
	{name: "v0.1.1", refused: true}, // before the generation byte of every ciphertext and key (spec/01 §1.1)
	{name: "37ec747", apart: true},
}

func (s state) frozen() string { return filepath.Join("testdata", s.name) }

// load restores the frozen database of s and copies its directories.
func (s state) load(t *testing.T) (w *world, dir string) {
	t.Helper()
	w = newWorld(t, newDatabase(t))
	w.db.restore(t, filepath.Join(s.frozen(), dumpFile))
	return w, s.homes(t)
}

// homes returns a copy of the frozen data directories of s.
func (s state) homes(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	entries, err := os.ReadDir(s.frozen())
	ok(t, err)
	for _, e := range entries {
		if e.IsDir() {
			copyTree(t, filepath.Join(s.frozen(), e.Name()), filepath.Join(dir, e.Name()))
		}
	}
	return dir
}
