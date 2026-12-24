package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const treeOrigin = "vault.example.org/symbolon-tlog/1"

// cosign co-signs the server's current tree head with k.
func (w *world) cosign(t *testing.T, k *memserver.Cosigner) {
	t.Helper()
	noErr(t, k.Cosign(w.srv, uint64(w.clock)))
}

// addArgs are the arguments that configure k.
func addArgs(k *memserver.Cosigner) []string {
	return append([]string{"transparency", "witness", "add", k.Name()}, k.Keys()...)
}

// TestTransparencyCommands: status, witness, verify and accept (spec/20, docs/cli.md).
func TestTransparencyCommands(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	out := a.must("", "transparency", "status")
	for _, want := range []string{"Tree size:", "Tree root:", "none required", "No alarm."} {
		if !strings.Contains(out, want) {
			t.Fatalf("status lacks %q:\n%s", want, out)
		}
	}
	a.fail("usage", "", "transparency")
	a.fail("usage", "", "transparency", "frob")
	a.fail("usage", "", "transparency", "witness", "frob", "w1")
	a.fail("usage", "", "transparency", "witness", "add")
	a.fail("verifier keys", "", "transparency", "witness", "add", "w1")
	a.fail("is a number", "", "transparency", "witness", "require", "x")
	a.fail("is a number", "", "transparency", "witness", "require", "--", "-1")
	a.fail("no witness", "", "transparency", "witness", "remove", "w1")
	k, classical := memserver.NewCosigner("w1", false), memserver.NewCosigner("w2", true)
	a.fail("threshold", "", "transparency", "witness", "require", "1")
	if out := a.must("", addArgs(k)...); !strings.Contains(out, "1 of 1 witnesses required, 1 of them post-quantum.") {
		t.Fatal(out)
	}
	if out := a.must("", addArgs(k)...); !strings.Contains(out, "1 of 1 witnesses") {
		t.Fatalf("the same witness again: %s", out)
	}
	if out := a.must("", addArgs(classical)...); !strings.Contains(out, "2 of 2 witnesses") {
		t.Fatal(out)
	}
	a.fail("threshold", "", "transparency", "witness", "require", "2", "--pq-min", "2")
	if out := a.must("", "transparency", "witness", "require", "1", "--pq-min", "0"); !strings.Contains(out, "1 of 2") || !strings.Contains(out, "WARNING") {
		t.Fatal(out)
	}
	if out := a.must("", addArgs(k)...); !strings.Contains(out, "1 of 2") || !strings.Contains(out, "WARNING") {
		t.Fatalf("adding changed what is required: %s", out)
	}
	if out := a.must("", "transparency", "witness", "require", "2"); strings.Contains(out, "WARNING") {
		t.Fatal(out)
	}
	w.srv.SetTransparency(treeOrigin, k.Cosigner, classical.Cosigner)
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "witness w1  post-quantum") || !strings.Contains(out, "witness w2  classical only") {
		t.Fatal(out)
	}
	if out := a.must("", "transparency", "witness", "remove", "w2"); !strings.Contains(out, "1 of 1") {
		t.Fatal(out)
	}
	if r := a.fail("not confirmed", "", "transparency", "verify"); !strings.Contains(r.out, "STALE") {
		t.Fatalf("no stale witness:\n%s", r.out)
	}
	w.cosign(t, k)
	if out := a.must("", "transparency", "verify"); !strings.Contains(out, "1 fresh witness") {
		t.Fatal(out)
	}
	w.srv.SetTransparency(treeOrigin, memserver.NewCosigner("w1", true).Cosigner)
	w.clock++
	w.cosign(t, memserver.NewCosigner("w1", true)) // without the ML-DSA-44 line this device requires
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "does not count") {
		t.Fatal(out)
	}
	a.must("", "transparency", "witness", "remove", "w1")
	if out := a.must("", "transparency", "verify"); !strings.Contains(out, "no witnesses configured") {
		t.Fatal(out)
	}
	a.must("", "transparency", "accept") // nothing to acknowledge
	// An unavailable log is reported, not fatal.
	w.treeHead = func(tlog.Served) (tlog.Served, error) { return tlog.Served{}, errors.New("unavailable") }
	if r := a.run("", "transparency", "status"); r.code != 0 || !strings.Contains(r.err, "transparency log:") {
		t.Fatalf("unavailable: %+v", r)
	}
	w.treeHead = nil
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
	if !strings.Contains(r.err, "TRANSPARENCY ALARM") || !strings.Contains(r.out, "ALARM: rollback") ||
		strings.Contains(alarmLine(r.out), "account tag") {
		t.Fatalf("no alarm about the tree: %+v", r)
	}
	a.fail("no evidence", "", "transparency", "evidence") // nothing signed contradicts itself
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
	if r := a.run("", "transparency", "status"); !strings.Contains(r.out, "ALARM: conflict") ||
		!strings.Contains(alarmLine(r.out), "account tag") {
		t.Fatalf("no alarm naming the account: %+v", r)
	}
	a.fail("transparency alarm", "y\n", "transparency", "accept")
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "ALARM: mismatch") {
		t.Fatalf("after the failed acknowledgement:\n%s", out)
	}
}

// TestTransparencyGeneration: a new generation is reported on every run and taken after the user confirmed it (20 CL-1).
func TestTransparencyGeneration(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "transparency", "status")
	w.srv.SetTransparency("vault.example.org/symbolon-tlog/2")
	if r := a.run("", "transparency", "status"); r.code != 0 || !strings.Contains(r.err, "transparency generation N") {
		t.Fatalf("status: %+v", r)
	}
	a.fail("usage", "", "transparency", "generation")
	a.fail("is a number", "", "transparency", "generation", "x")
	a.fail("declined", "n\n", "transparency", "generation", "2")
	a.fail("another generation", "y\n", "transparency", "generation", "3")
	a.must("y\n", "transparency", "generation", "2")
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "(generation 2)") {
		t.Fatal(out)
	}
}

// TestTransparencyEvidence: the evidence of a split is printed as JSON (20 CL-5).
func TestTransparencyEvidence(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "transparency", "status")
	a.fail("no evidence", "", "transparency", "evidence")
	w.treeHead = func(h tlog.Served) (tlog.Served, error) {
		h.Root = tlog.Hash{1}
		h.Checkpoint = w.srv.LogNote(h.Size, h.Root).Encode()
		return h, nil
	}
	var got struct {
		LogKey, Small, Large string
		Root                 []byte `json:"root_in_large"`
	}
	noErr(t, json.Unmarshal([]byte(a.must("", "transparency", "evidence")), &got))
	small, err := tlog.ParseNote([]byte(got.Small), treeOrigin)
	noErr(t, err)
	large, err := tlog.ParseNote([]byte(got.Large), treeOrigin)
	noErr(t, err)
	if small.Size != large.Size || small.Root == large.Root || !bytes.Equal(got.Root, large.Root[:]) {
		t.Fatalf("%+v", got)
	}
}

// alarmLine returns the line of the status that reports the alarm.
func alarmLine(out string) string {
	for l := range strings.Lines(out) {
		if strings.HasPrefix(l, "ALARM:") {
			return l
		}
	}
	return ""
}

// TestTransparencyRecovery: before a confirmation by history the device shows the transparency verdict (CF-7); a
// log the tree contradicts blocks it.
func TestTransparencyRecovery(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	k := memserver.NewCosigner("w1", false)
	w.srv.SetTransparency(treeOrigin, k.Cosigner)
	recovered := func(i int) *cli {
		w.clock += 3600
		r := w.cli()
		r.must("y\n"+codes[i]+"\n", "recover", "--server", origin, "--account", "alice")
		return r
	}
	r := recovered(0)
	r.must("", addArgs(k)...)
	out := r.must("I recognise this history\n", "confirm", "--history")
	if !strings.Contains(out, "NOT covered by fresh co-signatures") {
		t.Fatalf("no witness warning:\n%s", out)
	}
	r2 := recovered(1)
	w.cosign(t, k)
	r2.must("", addArgs(k)...)
	if out := r2.must("I recognise this history\n", "confirm", "--history"); !strings.Contains(out, "exactly the logged one") {
		t.Fatal(out)
	}
	r3 := recovered(2)
	w.srv.LogLeaf(w.handlesOf(t, a), 0, logs.Hash{9})
	r3.fail("contradicts", "I recognise this history\n", "confirm", "--history")
}

// TestTransparencyForkSwitch (spec/20 TL-7a): the server logged both branches of a forked account log in its one
// tree. Both devices see the conflict as an alarm; after b accepts the resolution its alarm is reset and its own
// positions of the fork are waived, so later runs stay quiet.
func TestTransparencyForkSwitch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	b := pairWith(w, a, "alice")
	a.must("", "status")
	l := ownBranch(t, a)
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	pairWith(w, b, "alice") // b's branch: a third device
	old := w.srv
	w.srv = snap
	a.must("y\n", "devices", "rm", shortID(recoveryOf(t, l, codes[2]).ID))
	// The server logs b's branch in the same tree (it showed b that branch).
	ctx := context.Background()
	acct := w.handlesOf(t, a)
	served, err := old.Session(acct).GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, l.Len())
	noErr(t, err)
	for _, raw := range served {
		en, err := logs.Decode(raw)
		noErr(t, err)
		w.srv.LogLeaf(acct, en.Seq, en.Hash())
	}
	b.fail("'symbolon fork' compares both branches", "", "status")
	own := ownBranch(t, b)
	mine, _ := own.Entry(l.Len())
	resolveOn(t, a, mine.Ref(), codes[3], own.Entries())
	r := b.run("y\n", "fork", "accept")
	if r.code != 0 || strings.Contains(r.err, "transparency log after the switch") {
		t.Fatalf("accept: %+v", r)
	}
	r = b.run("", "transparency", "status")
	if r.code != 0 || !strings.Contains(r.out, "No alarm.") || strings.Contains(r.err, "ALARM") {
		t.Fatalf("after the switch: %+v", r)
	}
}
