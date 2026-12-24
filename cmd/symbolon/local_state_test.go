package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// rewriteDevice decodes the device record of c, lets change modify it and writes it back.
func rewriteDevice(t *testing.T, c *cli, change func(h *home, f *deviceFile)) {
	t.Helper()
	h := &home{dir: c.home}
	f, err := h.loadDevice()
	noErr(t, err)
	change(h, f)
	noErr(t, h.saveDevice(f))
}

// TestCorruptLocalState: every unreadable or inconsistent local file stops the command with a message; nothing
// is sent to the server with keys or state that do not open.
func TestCorruptLocalState(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	dev := filepath.Join(a.home, fileDevice)
	orig, err := os.ReadFile(dev)
	noErr(t, err)
	restore := func() { noErr(t, os.WriteFile(dev, orig, 0o600)) }

	rewriteDevice(t, a, func(_ *home, f *deviceFile) { f.V = 1 })
	a.fail("outdated version", "", "status")
	restore()

	rewriteDevice(t, a, func(_ *home, f *deviceFile) { f.StateKey = []byte("not a wrapped key") })
	a.fail("state key", "", "status")
	restore()

	// The saved state opens, but the device keys inside it do not (a wrap for another key).
	rewriteDevice(t, a, func(h *home, f *deviceFile) {
		ps, err := h.platformSecret()
		noErr(t, err)
		k := kek(ps, f.Authority)
		s, err := devicelayer.OpenSaved(k, f.Authority, f.Saved)
		noErr(t, err)
		s.Local.AuthorityWrap[len(s.Local.AuthorityWrap)-1] ^= 1
		f.Saved = devicelayer.SealSaved(k, f.Authority, s.Encode())
	})
	a.fail("device keys do not open", "", "status")
	restore()

	// Files replaced by directories cannot be read: the error is reported, not taken for a missing file.
	for _, p := range []string{filepath.Join(a.home, filePlatform), filepath.Join(a.home, dirSync, sync.StateFile)} {
		saved, err := os.ReadFile(p)
		noErr(t, err)
		noErr(t, os.Remove(p))
		noErr(t, os.Mkdir(p, 0o700))
		if r := a.run("", "status"); r.code == 0 || r.err == "" {
			t.Errorf("%s as a directory: %+v", filepath.Base(p), r)
		}
		noErr(t, os.Remove(p))
		noErr(t, os.WriteFile(p, saved, 0o600))
	}
	noErr(t, os.Remove(dev))
	noErr(t, os.Mkdir(dev, 0o700))
	if r := a.run("", "status"); r.code == 0 || r.err == "" {
		t.Errorf("device record as a directory: %+v", r)
	}
	if r := a.run("", "init", "--server", origin, "--handle", "other"); r.code == 0 || r.err == "" {
		t.Errorf("init over an unreadable device record: %+v", r)
	}
	noErr(t, os.Remove(dev))
	restore()
	a.must("", "status")

	// A machine directory whose identity file cannot be read.
	m := w.cli()
	noErr(t, os.MkdirAll(filepath.Join(m.home, dirMachine, "machine-identity"), 0o700))
	if r := m.run("", "init", "--server", origin, "--handle", "x"); r.code == 0 || r.err == "" {
		t.Errorf("init over an unreadable machine directory: %+v", r)
	}

	// A data directory that cannot be created.
	file := filepath.Join(t.TempDir(), "file")
	noErr(t, os.WriteFile(file, nil, 0o600))
	blocked := &cli{w: w, home: filepath.Join(file, "symbolon")}
	if r := blocked.run("invite\n", "init", "--server", origin, "--handle", "bob"); r.code == 0 || r.err == "" {
		t.Errorf("init in an uncreatable directory: %+v", r)
	}
}

// TestServerLogGarbage: an account log entry that does not decode stops the device before anything is restored.
func TestServerLogGarbage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind != logs.KindAccount {
			return out
		}
		return append(out, []byte{0xff})
	}
	if r := a.run("", "status"); r.code == 0 || r.err == "" {
		t.Errorf("undecodable account log entry: %+v", r)
	}
	w.logTamper = nil
	a.must("", "status")
}

// TestAccountLogRollback: a server that serves an account log without the entries this device already validated
// is a rollback (FR-2), detected from the persisted mark before the device is restored.
func TestAccountLogRollback(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "status")
	before := w.srv.Writes()
	var id string
	for _, l := range strings.Split(a.must("", "devices"), "\n") {
		if strings.Contains(l, "recovery") && strings.Contains(l, "active") {
			id = strings.Fields(l)[0]
		}
	}
	a.must("y\n", "devices", "rm", id) // appends to the account log
	w.asOf = before
	a.fail("SECURITY", "", "status")
	w.asOf = 0
	a.must("", "status")
}
