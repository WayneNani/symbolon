package main

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// localState returns the persisted client state of a cli and its saved device state.
func localState(t *testing.T, c *cli) (*sync.ClientState, *account.Saved) {
	t.Helper()
	h := &home{dir: c.home}
	f, err := h.loadDevice()
	noErr(t, err)
	ps, err := h.platformSecret()
	noErr(t, err)
	k := kek(ps, f.Authority)
	saved, err := openSaved(k, f.Authority, f.Saved)
	noErr(t, err)
	sk, err := sync.OpenStateKey(k, f.Authority, f.StateKey)
	noErr(t, err)
	st, err := loadState(h, sk, f.Authority)
	noErr(t, err)
	return st, saved
}

// ownBranch returns the copy of a cli's own account-log branch from its client state (07 CS-13).
func ownBranch(t *testing.T, c *cli) *logs.AccountLog {
	t.Helper()
	st, _ := localState(t, c)
	l, err := st.AccountCopy()
	noErr(t, err)
	if l == nil {
		t.Fatal("no copy of the own branch")
	}
	return l
}

// recoveryOf returns the recovery authority of l that a code derives.
func recoveryOf(t *testing.T, l *logs.AccountLog, code string) *logs.Authority {
	t.Helper()
	secret, err := crypto.ParseCode(code)
	noErr(t, err)
	for _, a := range l.Authorities() {
		if a.Kind != logs.AuthorityRecovery {
			continue
		}
		k, err := crypto.DeriveAuthorityKeys(secret, a.ID[:])
		noErr(t, err)
		if k.Kid() == a.Kid() {
			return a
		}
	}
	t.Fatal("no recovery authority for the code")
	return nil
}

// forkWorld: alice's laptop a and phone b. The server forks the account log: on b's branch b removes the recovery
// authority of codes[1] and rotates (rotate) or pairs a third device (no rotation); the server then drops that and
// serves a's removal of codes[2] at the same position. b's commands stop with the fork.
func forkWorld(t *testing.T, rotate bool) (w *world, a, b *cli, codes []string, f uint64) {
	t.Helper()
	w = newWorld(t)
	a = w.cli()
	codes = a.initAccount("alice")
	b = pairWith(w, a, "alice")
	b.must("pw\n", "item", "add", "--title", "mail", "--password")
	a.must("", "status")
	l := ownBranch(t, a)
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	if rotate {
		b.must("y\n", "devices", "rm", shortID(recoveryOf(t, l, codes[1]).ID))
	} else {
		pairWith(w, b, "alice")
	}
	w.srv = snap
	a.must("y\n", "devices", "rm", shortID(recoveryOf(t, l, codes[2]).ID))
	r := b.fail("'symbolon fork' compares both branches", "", "status")
	if !strings.Contains(r.err, "SECURITY") {
		t.Fatalf("fork: %s", r.err)
	}
	return w, a, b, codes, l.Len()
}

// resolveOn lets a (whose branch the server serves) resolve the fork with a recovery code (05 §5): it keeps its
// branch, abandons the entry abandon and, when abandoned is given, carries the removals of that branch over.
func resolveOn(t *testing.T, a *cli, abandon logs.LogRef, code string, abandoned []*logs.Entry) {
	t.Helper()
	ctx := context.Background()
	x := openDeviceForTest(t, a)
	envs := account.Envelopes{}
	for _, au := range x.d.Log().Authorities() {
		kid := au.Kid()
		got, err := x.conn.GetEnvelopes(ctx, kid[:], 0)
		noErr(t, err)
		for _, env := range got {
			en, _ := x.d.Log().Entry(*env.LogSeq)
			envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: kid}] = env.Payload
		}
	}
	out, err := x.d.ResolveFork(account.ResolveParams{Keep: x.d.Log().Entries(), Abandon: abandon, Code: code,
		Envelopes: envs, Abandoned: abandoned, Personal: x.eng.VaultLog(x.personal())})
	noErr(t, err)
	noErr(t, x.rotatePublish(ctx, out))
	noErr(t, x.save())
}

// TestForkShowAccept (03 FR-4, FR-5, OI-40): after a restart the CLI compares the served branch with the copy of
// its own branch, shows both entries at the fork point with their signers and switches only after its user accepts
// a resolution that FR-5 allows; afterwards the device works on the accepted branch.
func TestForkShowAccept(t *testing.T) {
	t.Parallel()
	w, a, b, codes, f := forkWorld(t, false)
	own := ownBranch(t, b)
	mine, _ := own.Entry(f)

	out := b.must("", "fork")
	for _, want := range []string{"forked at entry " + itoa(f), "this device's branch: add-authority",
		"the server's branch:  remove-authority", `signed by device "laptop" (` + thisDevice(a) + ")",
		"(" + thisDeviceOf(t, b) + ")", "Writes are stopped"} {
		if !strings.Contains(out, want) {
			t.Fatalf("fork show lacks %q:\n%s", want, out)
		}
	}
	// No resolution on the served branch: accepting is refused, nothing changes.
	b.fail("does not resolve this fork", "y\n", "fork", "accept")
	b.fail("'symbolon fork' compares", "", "item", "list")

	// A valid resolution: a keeps its branch with another code (05 §5).
	resolveOn(t, a, mine.Ref(), codes[3], own.Entries())
	b.fail("cancelled", "n\n", "fork", "accept")
	b.fail("cancelled", "", "fork", "accept")
	r := b.run("y\n", "fork", "accept")
	if r.code != 0 || !strings.Contains(r.out, "Switched to the server's branch: entry "+itoa(f)) ||
		!strings.Contains(r.out, "0 removed authorities stay distrusted") {
		t.Fatalf("accept: %+v", r)
	}
	st, _ := localState(t, b)
	if len(st.Switches) != 1 || st.Switches[0].Abandoned != mine.Ref() {
		t.Fatalf("switch not recorded: %+v", st.Switches)
	}
	if l := ownBranch(t, b); l.Head() != st.Logs.Account {
		t.Fatal("the copy is not the accepted branch")
	}
	b.must("pw2\n", "item", "edit", "mail", "--password")
	if out := b.must("", "fork"); !strings.Contains(out, "No fork") || !strings.Contains(out, "Earlier switch: abandoned entry "+itoa(f)) {
		t.Fatalf("fork after the switch: %s", out)
	}
	b.fail("no fork", "", "fork", "accept")
	a.must("", "item", "list")
	w.cli().fail("no Symbolon device", "", "fork")
	b.fail("invalid usage", "", "fork", "bogus")
	b.fail("invalid usage", "", "fork", "show", "accept")
	b.fail("invalid usage", "", "fork", "--nope")
}

// TestForkAcceptAfterRotation (FR-5, F3, FR-9, OI-65): b's abandoned branch removed a recovery authority and
// rotated. A resolution that carries the removal over is accepted and the removed authority stays distrusted on b.
// The rotation had re-anchored b's personal vault with an identity of the abandoned branch; the switch drops that
// own entry (03 FR-9) and b continues on the accepted branch.
func TestForkAcceptAfterRotation(t *testing.T) {
	t.Parallel()
	_, a, b, codes, f := forkWorld(t, true)
	own := ownBranch(t, b)
	mine, _ := own.Entry(f)
	resolveOn(t, a, mine.Ref(), codes[3], own.Entries())
	r := b.run("y\n", "fork", "accept")
	if r.code != 0 || !strings.Contains(r.out, "1 removed authorities stay distrusted") {
		t.Fatalf("accept: %+v", r)
	}
	st, saved := localState(t, b)
	if len(st.Switches) != 1 || st.Switches[0].Abandoned != mine.Ref() {
		t.Fatalf("switch not recorded: %+v", st.Switches)
	}
	if !slices.Contains(saved.Distrust, recoveryOf(t, own, codes[1]).Kid()) {
		t.Fatal("the authority removed on the abandoned branch is not distrusted")
	}
	if !strings.Contains(r.out, "Dropped 1 entry of this device's abandoned branch from the log of vault") {
		t.Fatalf("drop not reported: %s", r.out)
	}
	b.must("pw2\n", "item", "edit", "mail", "--password")
	if out := a.must("", "item", "get", "mail", "--reveal"); !strings.Contains(out, "pw2") {
		t.Fatalf("a does not see b's edit after the switch: %s", out)
	}
	b.must("", "status")
}

// TestRule_FR5_ForgedResolutionCLI (03 FR-5, F3; 06 rows "Fork resolution by a removed authority" and "Fork
// resolution must carry removals"): a malicious server, together with a recovery code it holds, serves the CLI
// resolutions that FR-5 refuses. The CLI keeps its branch and stays stopped, even when the user says yes.
func TestRule_FR5_ForgedResolutionCLI(t *testing.T) {
	t.Parallel()
	base, a0, b0, codes, f := forkWorld(t, true)
	own := ownBranch(t, b0)
	mine, _ := own.Entry(f)
	next, _ := own.Entry(f + 1)
	for name, c := range map[string]struct {
		abandon   logs.LogRef
		code      string
		abandoned []*logs.Entry
	}{
		// Signed by the recovery authority b removed on its branch (FR-5 (ii)).
		"removed-signer": {mine.Ref(), codes[1], own.Entries()},
		// Does not carry b's removal over: the removed authority stays active on the served branch (F3, (v)).
		"no-carry": {mine.Ref(), codes[3], nil},
		// Abandons another entry of b's branch than the one at the fork point (FR-5 (i)).
		"other-entry": {next.Ref(), codes[3], own.Entries()},
	} {
		t.Run(name, func(t *testing.T) {
			w := base.fork(t)
			a, b := w.of(a0), w.of(b0)
			resolveOn(t, a, c.abandon, c.code, c.abandoned)
			before, _ := localState(t, b)
			b.fail("does not resolve this fork", "y\n", "fork", "accept")
			after, _ := localState(t, b)
			if after.Logs.Account != before.Logs.Account || len(after.Switches) != 0 {
				t.Fatal("a refused resolution changed the state")
			}
			b.fail("'symbolon fork' compares", "", "item", "list")
		})
	}
}

// TestForkWithoutCopy: a state written before the copy existed (07 CS-13 migration) cannot compare a fork; any
// successful run writes the copy.
func TestForkWithoutCopy(t *testing.T) {
	t.Parallel()
	_, _, b, _, _ := forkWorld(t, true)
	stripCopy(t, b)
	b.fail("keeps no copy of its own branch", "", "fork")
}

// TestCopyMigration: a device whose state has no copy yet (an older version wrote it) gets one with its next run.
func TestCopyMigration(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	stripCopy(t, a)
	if st, _ := localState(t, a); len(st.AccountLog) != 0 {
		t.Fatal("copy not stripped")
	}
	a.must("", "item", "list")
	if l := ownBranch(t, a); l.Len() == 0 {
		t.Fatal("no copy after a run")
	}
}

// stripCopy removes the account-log copy from a cli's client state, as an older version wrote it.
func stripCopy(t *testing.T, c *cli) {
	t.Helper()
	rewriteState(t, c, func(st *sync.ClientState) { st.AccountLog = nil })
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

// thisDeviceOf returns the short id of a cli's device authority from its device record (status needs a sync).
func thisDeviceOf(t *testing.T, c *cli) string {
	t.Helper()
	f, err := (&home{dir: c.home}).loadDevice()
	noErr(t, err)
	return shortID(f.Authority)
}

// TestForkFaults breaks every transport call, save and load of 'fork' and 'fork accept' once, each time in a fresh
// copy of a forked world with a valid resolution: every run ends with success or an error message.
func TestForkFaults(t *testing.T) {
	t.Parallel()
	base, a, b, codes, f := forkWorld(t, false)
	own := ownBranch(t, b)
	mine, _ := own.Entry(f)
	resolveOn(t, a, mine.Ref(), codes[3], own.Entries())
	for _, ft := range []fault{faultCall, faultSave, faultLoad} {
		for name, args := range map[string][]string{"show": {"fork"}, "accept": {"fork", "accept"}} {
			t.Run(fmt.Sprint(ft, name), func(t *testing.T) {
				freshSweep(t, ft, base, func(w *world) result { return w.of(b).run("y\n", args...) })
			})
		}
	}
	// Without a fork, 'fork' syncs the account log.
	for _, ft := range []fault{faultCall, faultSave, faultLoad} {
		t.Run(fmt.Sprint(ft, "none"), func(t *testing.T) {
			freshSweep(t, ft, base, func(w *world) result { return w.of(a).run("", "fork") })
		})
	}
}

// TestForkShowValidated (FR-4): the served branch must validate before its entry at the fork point is shown, so a
// server cannot claim signers: an entry whose signature names another key is refused, nothing of the fork is shown.
func TestForkShowValidated(t *testing.T) {
	t.Parallel()
	w, _, b, _, f := forkWorld(t, false)
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind != logs.KindAccount || uint64(len(out)) <= f {
			return out
		}
		e, err := logs.Decode(out[f])
		noErr(t, err)
		e.Sigs[0].Kid = crypto.Kid{1}
		out = slices.Clone(out)
		out[f] = e.Encode()
		return out
	}
	r := b.fail("unauthorised signer", "", "fork")
	if strings.Contains(r.out, "forked at entry") {
		t.Fatalf("an invalid branch was shown: %s", r.out)
	}
	b.fail("unauthorised signer", "y\n", "fork", "accept")
}

// TestForkCorruptCopy: a copy in the state that does not end at the high-water mark stops 'fork' (07 CS-13).
func TestForkCorruptCopy(t *testing.T) {
	t.Parallel()
	_, _, b, _, _ := forkWorld(t, false)
	rewriteState(t, b, func(st *sync.ClientState) { st.AccountLog = st.AccountLog[:len(st.AccountLog)-1] })
	b.fail("client state", "", "fork")
}

// rewriteState lets change modify the client state of a cli and stores it again.
func rewriteState(t *testing.T, c *cli, change func(*sync.ClientState)) {
	t.Helper()
	h := &home{dir: c.home}
	f, err := h.loadDevice()
	noErr(t, err)
	ps, err := h.platformSecret()
	noErr(t, err)
	sk, err := sync.OpenStateKey(kek(ps, f.Authority), f.Authority, f.StateKey)
	noErr(t, err)
	st, err := loadState(h, sk, f.Authority)
	noErr(t, err)
	change(st)
	raw, err := sync.SealState(sk, st)
	noErr(t, err)
	noErr(t, h.syncStore().Save(sync.StateFile, raw))
}
