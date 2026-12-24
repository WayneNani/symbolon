package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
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
	saved, err := devicelayer.OpenSaved(k, f.Authority, f.Saved)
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
	if !strings.Contains(r.out, "Dropped 1 entry of an abandoned account branch from the log of vault") {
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
		// Signed by the recovery authority b removed on its branch (FR-5 (ii)); written without b's branch, which an
		// honest client refuses to sign with that code (OI-66), as a malicious resolver would.
		"removed-signer": {mine.Ref(), codes[1], nil},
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

// TestForkResolveOwnBranch (05 §5, OI-66): b stopped on the abandoned branch (it removed codes[1] and rotated
// there) and keeps the server's branch with a recovery code: the resolution carries the removal over, b switches,
// drops its own re-anchoring of the abandoned branch and works again; a adopts the rotation.
func TestForkResolveOwnBranch(t *testing.T) {
	t.Parallel()
	w, a, b, codes, f := forkWorld(t, true)
	own := ownBranch(t, b)
	b.fail("cancelled", "n\n", "fork", "resolve")
	b.fail("not valid for this account", "y\n"+codes[1]+"\n", "fork", "resolve") // removed on b's branch (FR-5)
	pv, _ := own.PersonalVault()
	heads := func() int {
		raw, err := w.srv.Session(own.Account()).GetHeads(context.Background(), pv, 0)
		noErr(t, err)
		return len(raw.Records)
	}
	n := heads()
	r := b.run("y\n"+codes[3]+"\n", "fork", "resolve")
	if r.code != 0 || !strings.Contains(r.out, "abandoned (this device's branch): remove-authority") ||
		!strings.Contains(r.out, "Resolved the fork at entry "+itoa(f)+": kept the server's branch, removed 1 authority") ||
		!strings.Contains(r.out, "Dropped 1 entry of an abandoned account branch") ||
		strings.Contains(r.out, "wait for an anchor") {
		t.Fatalf("resolve: %+v", r)
	}
	if heads() != n+1 { // the re-anchoring's empty head (AN-2)
		t.Fatalf("%d heads in the personal vault, %d before", heads(), n)
	}
	st, saved := localState(t, b)
	if len(st.Switches) != 1 || st.Switches[0].Abandoned.Seq != f {
		t.Fatalf("switch not recorded: %+v", st.Switches)
	}
	if !slices.Contains(saved.Distrust, recoveryOf(t, own, codes[1]).Kid()) {
		t.Fatal("the authority removed on the abandoned branch is not distrusted")
	}
	if !slices.Contains(w.revoked, recoveryOf(t, own, codes[1]).ID) {
		t.Fatal("the carried-over removal was not revoked at the server")
	}
	// b validated the served branch's heads before its resolution (05 §5, OI-271): its rotation anchored them, so it
	// writes at once, and a sees the edit.
	b.must("pw2\n", "item", "edit", "mail", "--password")
	if out := a.must("", "item", "get", "mail", "--reveal"); !strings.Contains(out, "pw2") {
		t.Fatalf("a does not see b's edit: %s", out)
	}
	b.fail("no fork to resolve", "", "fork", "resolve")
}

// TestForkResolveInterrupted (05 §5, RB-4, OI-271): 'fork resolve' on the abandoned branch with every save of the
// data directory failing once. A run that stops before the upload leaves the fork, which resolves again; a run that
// stops after the resolution reached the server (between the upload and the state write that records the switch)
// is completed by the next command from the journal: no fork is left, and the device writes at once.
func TestForkResolveInterrupted(t *testing.T) {
	t.Parallel()
	base, _, b, codes, _ := forkWorld(t, true)
	freshSweep(t, faultSave, base, func(w *world) result {
		r := w.of(b).run("y\n"+codes[3]+"\n", "fork", "resolve")
		if r.code == 0 {
			return r
		}
		w.quiet(func() {
			c := w.of(b)
			if st := c.run("", "status"); st.code != 0 {
				if !strings.Contains(st.err, "'symbolon fork' compares both branches") {
					w.t.Fatalf("after %q: %s", r.err, st.err)
				}
				c.must("y\n"+codes[3]+"\n", "fork", "resolve")
			}
			c.must("pw2\n", "item", "edit", "mail", "--password")
			c.fail("no fork to resolve", "", "fork", "resolve")
		})
		return r
	})
}

// TestForkResolveSwitchWithoutHeads (05 §5): a device that switches on an account whose personal vault holds no
// heads yet has nothing that waits for an anchor: the sync after the resolution succeeds and the device writes at
// once, without a write from a device of the server's branch first.
func TestForkResolveSwitchWithoutHeads(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	b := pairWith(w, a, "alice")
	a.must("", "status")
	l := ownBranch(t, a)
	snap := w.srv.CloneWithClock(func() uint64 { return uint64(w.clock) })
	b.must("y\n", "devices", "rm", shortID(recoveryOf(t, l, codes[1]).ID))
	w.srv = snap
	a.must("y\n", "devices", "rm", shortID(recoveryOf(t, l, codes[2]).ID))
	b.fail("'symbolon fork' compares both branches", "", "status")
	if out := b.must("y\n"+codes[3]+"\n", "fork", "resolve"); !strings.Contains(out, "removed 1 authority") {
		t.Fatalf("resolve: %s", out)
	}
	b.must("pw\n", "item", "add", "--title", "first", "--password")
	if out := a.must("", "item", "get", "first", "--reveal"); !strings.Contains(out, "pw") {
		t.Fatalf("a does not see b's first item: %s", out)
	}
}

// TestForkResolveReanchorFails (05 §5): the resolution is uploaded, then the sync of the personal vault fails (the
// server serves a broken log once): the command reports that the fork is resolved but re-anchoring failed, and the
// resolution stays (the switch is recorded, there is no fork left to resolve).
func TestForkResolveReanchorFails(t *testing.T) {
	t.Parallel()
	w, _, b, codes, _ := forkWorld(t, true)
	before, broken := len(w.revoked), false
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind != logs.KindVault || len(w.revoked) == before || broken { // not before the resolution's revocation
			return out
		}
		broken = true
		return [][]byte{{0xff}}
	}
	r := b.fail("the fork is resolved, but re-anchoring the vaults failed", "y\n"+codes[3]+"\n", "fork", "resolve")
	if !strings.Contains(r.err, "malformed entry") {
		t.Fatalf("resolve: %+v", r)
	}
	w.logTamper = nil
	if st, _ := localState(t, b); len(st.Switches) != 1 {
		t.Fatalf("switch not kept: %+v", st.Switches)
	}
	b.fail("no fork to resolve", "", "fork", "resolve")
}

// TestForkResolveReported (05 §5, OI-66): b stopped on the abandoned branch (it paired a third device there) and
// hands its branch to a, whose branch the server serves. a resolves it, keeps b (pre-selected because it signed the
// abandoned entry) and b accepts the resolution (FR-5).
func TestForkResolveReported(t *testing.T) {
	t.Parallel()
	w, a, b, codes, f := forkWorld(t, false)
	dir := t.TempDir()
	file := dir + "/branch"
	a.fail("no fork to resolve", "", "fork", "resolve")
	if out := b.must("", "fork", "export", "--out", file); !strings.Contains(out, "Wrote this device's branch ("+
		itoa(f+1)+" entries)") {
		t.Fatalf("export: %s", out)
	}
	b.fail("file exists", "", "fork", "export", "--out", file)
	for _, args := range [][]string{{"fork", "export"}, {"fork", "resolve", "--out", file},
		{"fork", "show", "--abandoned", file}, {"fork", "export", "--abandoned", file, "--out", dir + "/x"}} {
		b.fail("invalid usage", "", args...)
	}
	junk := dir + "/junk"
	noErr(t, os.WriteFile(junk, []byte("junk"), 0o600))
	a.fail("not a branch written by", "", "fork", "resolve", "--abandoned", junk)
	a.fail("no such file", "", "fork", "resolve", "--abandoned", dir+"/missing")
	r := a.run("n\ny\n"+codes[3]+"\n", "fork", "resolve", "--abandoned", file)
	if r.code != 0 || !strings.Contains(r.out, "abandoned (another device's branch): add-authority") ||
		!strings.Contains(r.err, "Remove device \"cli\"") || !strings.Contains(r.out, "removed 0 authorities") ||
		!strings.Contains(r.out, "switch with 'symbolon fork accept'") {
		t.Fatalf("resolve: %+v", r)
	}
	if st, _ := localState(t, a); len(st.Switches) != 0 {
		t.Fatal("a recorded a switch")
	}
	if r := b.run("y\n", "fork", "accept"); r.code != 0 {
		t.Fatalf("accept: %+v", r)
	}
	b.must("pw2\n", "item", "edit", "mail", "--password")
	_ = w
}

// TestForkResolveUnconfirmed: an unconfirmed device cannot resolve (UC-2).
func TestForkResolveUnconfirmed(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	codes := a.initAccount("alice")
	n := w.cli()
	n.must("y\n"+codes[0]+"\n", "recover", "--server", origin, "--account", "alice")
	n.fail("unconfirmed", "", "fork", "resolve")
}

// TestForkResolveSwitchPending (05 §5, §6 step 5, 03 AN-2): a's last head reached the server after b validated the
// kept branch (the server withholds it until the resolution is uploaded), so b keeps no mark for it. That head is
// signed with an identity the resolution's rotation superseded and may be a forgery by the removed authority: b does
// not anchor it. The resolution completes and says so, b's personal vault waits for an anchor, and once a writes at
// its new position b writes again and a sees it. With a rotation on b's branch (b re-anchored there, so the switch
// drops b's heads, FR-10) b holds no accepted head; with a pairing there b keeps its own accepted head, and its empty
// head would collide with a's late one.
func TestForkResolveSwitchPending(t *testing.T) {
	for _, rotate := range []bool{true, false} {
		t.Run(fmt.Sprint("rotate=", rotate), func(t *testing.T) {
			t.Parallel()
			switchPending(t, rotate)
		})
	}
}

func switchPending(t *testing.T, rotate bool) {
	w, a, b, codes, _ := forkWorld(t, rotate)
	a.must("pw3\n", "item", "edit", "mail", "--password")
	id := logs.LogID{Kind: logs.KindAccount, ID: ownBranch(t, a).Account()}
	served := func() int {
		raw, err := w.srv.Session(id.ID).GetLog(context.Background(), id, 0)
		noErr(t, err)
		return len(raw)
	}
	before := served()
	w.headTamper = func(_ logs.ID, out [][]byte) [][]byte { // until the resolution is uploaded
		if served() != before || len(out) == 0 {
			return out
		}
		return out[:len(out)-1]
	}
	r := b.run("y\n"+codes[3]+"\n", "fork", "resolve")
	w.headTamper = nil
	if r.code != 0 || !strings.Contains(r.out, "Resolved the fork") || !strings.Contains(r.err, "personal vault: vault") ||
		!strings.Contains(r.err, "not re-anchored") {
		t.Fatalf("resolve: %+v", r)
	}
	if st, _ := localState(t, b); len(st.Switches) != 1 {
		t.Fatalf("switch not recorded: %+v", st.Switches)
	}
	b.fail("anchor", "pw2\n", "item", "edit", "mail", "--password")
	a.must("pw4\n", "item", "edit", "mail", "--password")
	if out := b.must("", "item", "get", "mail", "--reveal"); !strings.Contains(out, "pw4") {
		t.Fatalf("b does not see a's anchoring edit: %s", out)
	}
	b.must("pw2\n", "item", "edit", "mail", "--password")
	if out := a.must("", "item", "get", "mail", "--reveal"); !strings.Contains(out, "pw2") {
		t.Fatalf("a does not see b's edit: %s", out)
	}
}
