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
	if !strings.Contains(r.err, "TRANSPARENCY ALARM") || !strings.Contains(r.out, "ALARM: rollback") ||
		strings.Contains(alarmLine(r.out), "account tag") {
		t.Fatalf("no alarm about the tree: %+v", r)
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
	if r := a.run("", "transparency", "status"); !strings.Contains(r.out, "ALARM: conflict") ||
		!strings.Contains(alarmLine(r.out), "account tag") {
		t.Fatalf("no alarm naming the account: %+v", r)
	}
	a.fail("transparency alarm", "y\n", "transparency", "accept")
	if out := a.must("", "transparency", "status"); !strings.Contains(out, "ALARM: mismatch") {
		t.Fatalf("after the failed acknowledgement:\n%s", out)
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
