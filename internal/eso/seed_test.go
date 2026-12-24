package eso

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

// seedDir writes a seed with the given contents.
func seedDir(t *testing.T, ps, id, st []byte) string {
	t.Helper()
	d := t.TempDir()
	for name, b := range map[string][]byte{SeedPlatform: ps, SeedIdentity: id, SeedState: st} {
		if b != nil {
			ok(t, os.WriteFile(filepath.Join(d, name), b, 0o600))
		}
	}
	return d
}

func load(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	ok(t, err)
	return b
}

// TestSeed: KE-3. The first start seeds; a restart with the same seed keeps the advanced state; a changed identity
// or state, or a lost machine file, reseeds and removes every other file (directories stay).
func TestSeed(t *testing.T) {
	id, st := []byte("identity-1"), []byte("state-1")
	seed := seedDir(t, machineworld.Platform, id, st)
	state := filepath.Join(t.TempDir(), "state")
	ps, store, reseeded, err := Seed(seed, state)
	ok(t, err)
	if !reseeded || !bytes.Equal(ps, machineworld.Platform) {
		t.Fatal("first start did not seed")
	}
	if b, _ := store.Load(SeedState); !bytes.Equal(b, st) {
		t.Fatal("state not written")
	}
	// The machine advanced its state and wrote a cache entry.
	ok(t, store.Save(SeedState, []byte("state-advanced")))
	ok(t, store.Save("cache-x", []byte("c")))
	_, _, reseeded, err = Seed(seed, state)
	ok(t, err)
	if reseeded || !bytes.Equal(load(t, state, SeedState), []byte("state-advanced")) {
		t.Fatal("advanced state not kept")
	}
	// New grants accepted by the operator: a new seed state.
	ok(t, os.MkdirAll(filepath.Join(state, "lost+found"), 0o700))
	ok(t, os.WriteFile(filepath.Join(seed, SeedState), []byte("state-2"), 0o600))
	_, _, reseeded, err = Seed(seed, state)
	ok(t, err)
	if !reseeded || !bytes.Equal(load(t, state, SeedState), []byte("state-2")) {
		t.Fatal("new seed state ignored")
	}
	if _, err := os.Stat(filepath.Join(state, "cache-x")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old cache kept")
	}
	if fi, err := os.Stat(filepath.Join(state, "lost+found")); err != nil || !fi.IsDir() {
		t.Fatal("directory removed")
	}
	// A new machine: a new identity.
	ok(t, os.WriteFile(filepath.Join(seed, SeedIdentity), []byte("identity-2"), 0o600))
	_, _, reseeded, err = Seed(seed, state)
	ok(t, err)
	if !reseeded || !bytes.Equal(load(t, state, SeedIdentity), []byte("identity-2")) {
		t.Fatal("new identity ignored")
	}
	// Lost files of the writable directory reseed.
	for _, lost := range []string{SeedIdentity, copyIdentity, copyState} {
		ok(t, os.Remove(filepath.Join(state, lost)))
		_, _, reseeded, err = Seed(seed, state)
		ok(t, err)
		if !reseeded {
			t.Fatalf("lost %s did not reseed", lost)
		}
	}
}

func TestSeedErrors(t *testing.T) {
	id, st := []byte("identity"), []byte("state")
	big := make([]byte, maxState+1)
	for name, seed := range map[string]string{
		"no platform":     seedDir(t, nil, id, st),
		"short platform":  seedDir(t, machineworld.Platform[:31], id, st),
		"long platform":   seedDir(t, append(bytes.Clone(machineworld.Platform), 0), id, st),
		"no identity":     seedDir(t, machineworld.Platform, nil, st),
		"empty identity":  seedDir(t, machineworld.Platform, []byte{}, st),
		"no state":        seedDir(t, machineworld.Platform, id, nil),
		"large state":     seedDir(t, machineworld.Platform, id, big),
		"missing seed":    filepath.Join(t.TempDir(), "none"),
		"state directory": seedDir(t, machineworld.Platform, id, nil),
	} {
		if name == "state directory" {
			ok(t, os.Mkdir(filepath.Join(seed, SeedState), 0o700)) // a directory opens but does not read
		}
		_, _, _, err := Seed(seed, t.TempDir())
		if !errors.Is(err, ErrSeed) {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "no platform" && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "state directory" && !errors.Is(err, syscall.EISDIR) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	seed := seedDir(t, machineworld.Platform, id, st)
	// The writable directory is a file.
	file := filepath.Join(t.TempDir(), "file")
	ok(t, os.WriteFile(file, nil, 0o600))
	if _, _, _, err := Seed(seed, file); err == nil {
		t.Fatal("state on a file")
	}
	// Not readable: the old files cannot be listed.
	noRead := t.TempDir()
	ok(t, os.Chmod(noRead, 0o300))
	defer func() { _ = os.Chmod(noRead, 0o700) }()
	if _, _, _, err := Seed(seed, noRead); err == nil {
		t.Fatal("unlistable directory")
	}
	// Not writable: an old file cannot be removed, or the seed cannot be written.
	noWrite := t.TempDir()
	ok(t, os.WriteFile(filepath.Join(noWrite, "old"), nil, 0o600))
	ok(t, os.Chmod(noWrite, 0o500))
	defer func() { _ = os.Chmod(noWrite, 0o700) }()
	if _, _, _, err := Seed(seed, noWrite); err == nil {
		t.Fatal("old file not removable")
	}
	empty := t.TempDir()
	ok(t, os.Chmod(empty, 0o500))
	defer func() { _ = os.Chmod(empty, 0o700) }()
	if _, _, _, err := Seed(seed, empty); err == nil {
		t.Fatal("seed not writable")
	}
}

// TestSeedOpensMachine: the seed of a real machine directory opens with core/machine in the writable directory.
func TestSeedOpensMachine(t *testing.T) {
	w, dir := newWorld(t)
	seed := filepath.Join(t.TempDir(), "seed")
	writeSeed(t, dir, seed)
	ps, store, _, err := Seed(seed, filepath.Join(t.TempDir(), "state"))
	ok(t, err)
	m, err := machine.Open(store, ps, w.Unix)
	ok(t, err)
	if m.Identity().ID() != w.Machine.Identity().ID() || len(m.State().Grants) != 1 {
		t.Fatal("another machine")
	}
}
