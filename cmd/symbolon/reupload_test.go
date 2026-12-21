package main

import (
	"strings"
	"testing"
)

// TestReuploadCommand (28 W-B, RU-1…RU-6): the operator restores the server from a backup taken before the laptop
// paired a tablet. The laptop's commands stop with a rollback that names 'symbolon reupload'; the re-upload appends
// the lost entries and syncs, and the phone then sees the new device.
func TestReuploadCommand(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	b := pairWith(w, a, "alice")
	a.must("", "status")
	b.must("", "status")
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	pairWith(w, a, "alice")
	a.must("", "status")
	w.srv = snap
	r := a.fail("symbolon reupload", "", "status")
	if !strings.Contains(r.err, "SECURITY") {
		t.Fatalf("rollback: %s", r.err)
	}
	out := a.must("", "reupload")
	for _, want := range []string{"account log: ", "entries uploaded again from entry", "Done: "} {
		if !strings.Contains(out, want) {
			t.Fatalf("reupload lacks %q:\n%s", want, out)
		}
	}
	a.must("", "status")
	if out := b.must("", "devices"); strings.Count(out, "device") < 3 {
		t.Fatalf("phone does not list the tablet:\n%s", out)
	}
	if out := a.must("", "reupload"); !strings.Contains(out, "account log: complete on the server") ||
		!strings.Contains(out, "Done: 0 entries") {
		t.Fatalf("second reupload:\n%s", out)
	}
	a.fail("invalid usage", "", "reupload", "extra")
	a.fail("invalid usage", "", "reupload", "--bogus")
	w.cli().fail("no Symbolon device", "", "reupload")
}

// TestReuploadCommandLimits (RU-2, RU-6): an item change only the lost server held stops the sync after the
// re-upload with the reason; a fork is not re-uploaded and the command fails.
func TestReuploadCommandLimits(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	b := pairWith(w, a, "alice")
	b.must("", "status")
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	pairWith(w, a, "alice")
	a.must("pw\n", "item", "add", "--title", "mail", "--password")
	restored := snap.CloneWithClock(func() uint64 { return uint64(w.clock) })
	w.srv = snap
	a.fail("the sync still stops", "", "reupload")

	// Another device wrote at the lost position of the restored server: a fork, nothing is uploaded.
	w.srv = restored
	pairWith(w, b, "alice")
	r := a.fail("could not be re-uploaded", "", "reupload")
	if !strings.Contains(r.out, "account log: not re-uploaded at entry") || !strings.Contains(r.out, "fork") {
		t.Fatalf("fork:\n%s", r.out)
	}
}

// TestReuploadFaults: every failing save of a re-upload ends with an error message, never a panic.
func TestReuploadFaults(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "status")
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	pairWith(w, a, "alice")
	w.srv = snap
	w.onSleep = nil
	freshSweep(t, faultSave, w, func(w *world) result { return w.of(a).run("", "reupload") })
}
