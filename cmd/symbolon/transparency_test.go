package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
)

// cosign co-signs the server's current tree head with k.
func (w *world) cosign(t *testing.T, k *crypto.AuthorityKeys) {
	t.Helper()
	s := w.srv.Session(logs.ID{})
	h, err := s.GetTreeHead(context.Background())
	noErr(t, err)
	c := tlog.Cosign(k, tlog.NewHead(origin, h.Size, h.Root), uint64(w.clock))
	_, err = s.AddCosignature(context.Background(), tlog.ServedCosig{Size: h.Size, Root: h.Root, Cosig: c.Encode()})
	noErr(t, err)
}

// TestTransparencyCommands: status, witnesses, verify and accept (spec/20, docs/cli.md).
func TestTransparencyCommands(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	out := a.must("", "transparency", "status")
	for _, want := range []string{"Tree size:", "none required", "No alarm."} {
		if !strings.Contains(out, want) {
			t.Fatalf("status lacks %q:\n%s", want, out)
		}
	}
	a.fail("usage", "", "transparency")
	a.fail("usage", "", "transparency", "frob")
	a.fail("64 hex digits", "", "transparency", "witnesses", "zz")
	a.fail("64 hex digits", "", "transparency", "witnesses", "abcd")
	k := crypto.GenerateAuthorityKeys()
	kid := k.Kid().String()
	a.fail("threshold", "", "transparency", "witnesses", "--threshold", "2", kid)
	if out := a.must("", "transparency", "witnesses", kid); !strings.Contains(out, "required: 1") {
		t.Fatal(out)
	}
	w.srv.SetTransparency(origin, k.Kid())
	if r := a.fail("not confirmed", "", "transparency", "verify"); !strings.Contains(r.out, "STALE") {
		t.Fatalf("no stale witness:\n%s", r.out)
	}
	w.cosign(t, k)
	if out := a.must("", "transparency", "verify"); !strings.Contains(out, "1 fresh witness") {
		t.Fatal(out)
	}
	a.must("", "transparency", "witnesses", "--threshold", "0")
	if out := a.must("", "transparency", "verify"); !strings.Contains(out, "no witnesses configured") {
		t.Fatal(out)
	}
	a.must("", "transparency", "accept") // nothing to acknowledge
	// An unavailable log is reported, not fatal.
	w.tlogErr = errors.New("unavailable")
	if r := a.run("", "transparency", "status"); r.code != 0 || !strings.Contains(r.err, "transparency log:") {
		t.Fatalf("unavailable: %+v", r)
	}
	w.tlogErr = nil
	// A conflict of an account nobody here monitors is listed, without an alarm.
	stranger := logs.NewID()
	w.srv.LogLeaf(stranger, 0, logs.Hash{1})
	w.srv.LogLeaf(stranger, 0, logs.Hash{2})
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "Conflict: leaf") || strings.Contains(out, "acknowledged") {
		t.Fatalf("conflict:\n%s", out)
	}
	// A rolled-back tree: alarm on every run until acknowledged.
	before := w.srv.Writes()
	b := w.cli()
	b.initAccount("bob")
	a.must("", "transparency", "status")
	w.asOf = before
	r := a.run("", "transparency", "status")
	if !strings.Contains(r.err, "TRANSPARENCY ALARM") || !strings.Contains(r.out, "ALARM: rollback") {
		t.Fatalf("no alarm: %+v", r)
	}
	w.asOf = 0
	a.fail("declined", "n\n", "transparency", "accept")
	if out := a.must("y\n", "transparency", "accept"); !strings.Contains(out, "Acknowledged") {
		t.Fatal(out)
	}
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "(acknowledged)") {
		t.Fatalf("baseline not shown:\n%s", out)
	}
	// A conflict in alice's own tag: an alarm, and acknowledging it fails while the logged entry stays forged.
	w.srv.LogLeaf(w.handlesOf(t, a), 0, logs.Hash{9})
	if r := a.run("", "transparency", "status"); !strings.Contains(r.out, "ALARM: conflict") {
		t.Fatalf("no alarm: %+v", r)
	}
	a.fail("transparency alarm", "y\n", "transparency", "accept")
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "ALARM: unlogged") {
		t.Fatalf("after the failed acknowledgement:\n%s", out)
	}
}

// TestTransparencyRecovery: before a confirmation by history the device shows the transparency verdict (CF-7); a
// log the tree contradicts blocks it.
func TestTransparencyRecovery(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	k := crypto.GenerateAuthorityKeys()
	w.srv.SetTransparency(origin, k.Kid())
	recovered := func(i int) *cli {
		w.clock += 3600
		r := w.cli()
		r.must("y\n"+codes[i]+"\n", "recover", "--server", origin, "--account", "alice")
		return r
	}
	r := recovered(0)
	r.must("", "transparency", "witnesses", k.Kid().String())
	out := r.must("I recognise this history\n", "confirm", "--history")
	if !strings.Contains(out, "NOT covered by fresh co-signatures") {
		t.Fatalf("no witness warning:\n%s", out)
	}
	r2 := recovered(1)
	w.cosign(t, k)
	r2.must("", "transparency", "witnesses", k.Kid().String())
	if out := r2.must("I recognise this history\n", "confirm", "--history"); !strings.Contains(out, "exactly the logged one") {
		t.Fatal(out)
	}
	r3 := recovered(2)
	w.srv.LogLeaf(w.handlesOf(t, a), 0, logs.Hash{9})
	r3.fail("contradicts", "I recognise this history\n", "confirm", "--history")
}
