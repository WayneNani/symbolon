package versions

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const envFreeze = "SYMBOLON_VERSIONS_FREEZE" // the state whose testdata TestFreeze writes from the programs in envOld

// old returns the programs built from an old state.
func (s state) old(t *testing.T) programs {
	t.Helper()
	p := programs{name: s.name, dir: filepath.Join(os.Getenv(envOld), s.name)}
	if _, err := os.Stat(p.path("symbolon")); err != nil {
		t.Fatalf("no programs of %s (scripts/versions.sh build): %v", s.name, err)
	}
	return p
}

// TestFreeze writes testdata/<state> with the programs of that state (scripts/versions.sh freeze); it is a generator, not
// a test. Keys, signatures and times differ in every run.
func TestFreeze(t *testing.T) {
	name := os.Getenv(envFreeze)
	if name == "" {
		t.Skip(envFreeze + " is not set; nothing to freeze")
	}
	i := slices.IndexFunc(states, func(s state) bool { return s.name == name })
	if i < 0 {
		t.Fatalf("%s is not in states (states_test.go)", name)
	}
	s := states[i]
	if _, err := os.Stat(s.frozen()); err == nil {
		t.Fatalf("%s exists: remove it first to replace it", s.frozen())
	}
	p := s.old(t)
	w := newWorld(t, newDatabase(t))
	w.serve(p)
	dir := t.TempDir()
	populate(w, p, p, dir, s.refused)
	w.stop()
	if s.refused { // never read (the device record already does not open), and half the size
		ok(t, os.Remove(filepath.Join(dir, homeApp, "sync", "offline")))
	}
	copyTree(t, dir, s.frozen())
	w.db.dump(t, filepath.Join(s.frozen(), dumpFile))
}
