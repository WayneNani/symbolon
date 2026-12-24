package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
	"github.com/WayneNani/symbolon/core/sync"
)

// asked is a stdin whose reads run a function first: what another process does while the command waits for input.
type asked struct {
	r    io.Reader
	then func()
}

func (a *asked) Read(b []byte) (int, error) {
	if f := a.then; f != nil {
		a.then = nil
		f()
	}
	return a.r.Read(b)
}

// runAsked runs a command on c; then runs when the command first waits for input.
func (c *cli) runAsked(then func(), stdin string, args ...string) result {
	c.w.t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	e := c.env("", out, errb)
	e.stdin = &asked{r: strings.NewReader(stdin), then: then}
	code := run(context.Background(), args, e)
	return result{out: out.String(), err: errb.String(), code: code}
}

// markOf returns the stored high-water mark of a vault log.
func markOf(t *testing.T, c *cli, vault logs.ID) uint64 {
	t.Helper()
	st, _ := localState(t, c)
	for _, m := range st.Logs.Vaults {
		if m.ID == vault {
			return m.HWM.Seq
		}
	}
	return 0
}

// sshAgentOf starts the agent of c up to the point where it serves.
func sshAgentOf(t *testing.T, c *cli) (*agentRun, *bytes.Buffer) {
	t.Helper()
	x := openTestDevice(t, c)
	errb := &bytes.Buffer{}
	x.e.stderr = errb
	r := &agentRun{e: x.e, x: x, interval: time.Minute, last: x.e.now()}
	r.ag = sshagent.New(sshagent.Config{Now: x.e.now})
	noErr(t, r.reload())
	return r, errb
}

// TestAgentBesideCommands (07 CS-4a, OI-324): a running SSH agent holds a state from its start. What commands wrote
// since then is taken over by its next sync, not overwritten.
func TestAgentBesideCommands(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("", "vault", "create", "--shared", "ops")
	r, errb := sshAgentOf(t, a)

	a.must("y\n", "org", "admit", "family")
	a.must("", "share", "ops", "--with", "bob")
	ops := a.vaultID("ops")
	mark := markOf(t, a, ops)
	before, _ := localState(t, a)
	if mark == 0 || len(before.Peers) == 0 {
		t.Fatalf("mark %d, %d pins", mark, len(before.Peers))
	}
	w.clock += 60
	r.refresh(t.Context())
	after, _ := localState(t, a)
	if got := markOf(t, a, ops); got < mark {
		t.Errorf("the agent took the mark of the vault log back from %d to %d", mark, got)
	}
	if len(after.Peers) != len(before.Peers) || after.Counter <= before.Counter {
		t.Errorf("after the agent's sync: %d pins of %d, counter %d after %d", len(after.Peers), len(before.Peers),
			after.Counter, before.Counter)
	}
	if errb.Len() != 0 {
		t.Errorf("notices: %s", errb)
	}
	a.must("", "status")
}

// TestAgentKeepsNewerState: a state file put back from a backup under a running agent is older than what the agent
// has seen. It does not go on from it.
func TestAgentKeepsNewerState(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	state := filepath.Join(a.home, dirSync, sync.StateFile)
	old, err := os.ReadFile(state)
	noErr(t, err)
	a.must("", "vault", "create", "ops")
	r, errb := sshAgentOf(t, a)
	noErr(t, os.WriteFile(state, old, 0o600))
	w.clock += 60
	r.refresh(t.Context())
	if !strings.Contains(errb.String(), "older than the one this process holds") {
		t.Fatalf("notices: %q", errb)
	}
}

// TestConfirmedMeanwhile: while 'confirm' waits for another device, 'confirm --history' confirms this one.
func TestConfirmedMeanwhile(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	codes := w.cli()
	code := codes.initAccount("alice")[0]
	n := w.cli()
	n.must("y\n"+code+"\n", "recover", "--server", origin, "--account", "alice")
	w.onSleep = func() bool {
		n.must("I recognise this history\n", "confirm", "--history")
		return false
	}
	if out := n.must("", "confirm"); !strings.Contains(out, "This device is confirmed") {
		t.Fatal(out)
	}
}

// TestAgentWaits: while a command holds the directory the agent keeps its keys and tries again at the next request;
// once this device is removed from the account it drops them.
func TestAgentWaits(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	b := pairWith(w, a, "alice")
	b.must("", "ssh-key", "generate", "--title", "laptop")
	b.must("", "ssh-key", "load", "laptop", "--no-confirm")
	r, errb := sshAgentOf(t, b)
	release, err := r.x.h.files().(sync.Locker).TryLock(lockSession)
	noErr(t, err)
	w.clock += 60
	r.refresh(t.Context())
	if r.ag.Locked() || !strings.Contains(errb.String(), "sync failed, keys kept: another symbolon command") {
		t.Fatalf("while a command works: %q", errb)
	}
	release()
	errb.Reset()
	r.refresh(t.Context()) // the next request: no new interval needed
	if r.ag.Locked() || errb.Len() != 0 {
		t.Fatalf("afterwards: %q", errb)
	}
	id := statusField(b.must("", "status"), "This device")[:8]
	a.must("y\n", "devices", "rm", id)
	w.clock += 60
	r.refresh(t.Context())
	if !r.ag.Locked() {
		t.Fatalf("a removed device still serves keys: %q", errb)
	}
}

// TestQuestionDoesNotBlock: a command that waits for an answer leaves the directory to others. If one of them only
// looked, the first goes on; if it changed something, the first ends before it writes.
func TestQuestionDoesNotBlock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	id := recoveryID(a)
	if r := a.runAsked(func() { a.must("", "status") }, "y\n", "devices", "rm", id); r.code != 0 {
		t.Fatalf("beside 'status': %+v", r)
	}
	id = recoveryID(a)
	r := a.runAsked(func() { a.must("", "vault", "create", "ops") }, "y\n", "devices", "rm", id)
	if r.code == 0 || !strings.Contains(r.err, "run the command again") {
		t.Fatalf("beside 'vault create': %+v", r)
	}
	if got := recoveryID(a); got != id {
		t.Fatal("the authority was removed")
	}
	if out := a.must("", "vault", "list"); !strings.Contains(out, "ops") {
		t.Fatalf("the other command's vault is gone: %s", out)
	}
}

// TestForkQuestionOpen (07 CS-4a): the user reaches somebody before answering the question about a fork, so it does not
// hold the directory either. If another command changed the state meanwhile, the yes counts for nothing.
func TestForkQuestionOpen(t *testing.T) {
	t.Parallel()
	w, a, _, b, _, _ := vaultForkWorld(t)
	log := logs.LogID{Kind: logs.KindVault, ID: b.vaultID("home")}
	resolve := []string{"vault", "fork", "home", "resolve"}
	n := 0
	r := a.runAsked(func() {
		a.must("n\n", "vault", "fork", "home")
		a.must("y\n", resolve...)
		n = len(w.srv.Log(log))
	}, "y\n", resolve...)
	if r.code == 0 || n == 0 || !strings.Contains(r.err, "run the command again") || len(w.srv.Log(log)) != n {
		t.Fatalf("beside another command: %+v", r)
	}
}

// TestLongWaitsReopen: commands that wait long for the user or another device go on with what others changed.
func TestLongWaitsReopen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")

	// recovery-codes new: the user writes the codes down while another command changes the account.
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	e := a.env("", out, errb)
	answers := 0
	e.hidden = func(*env, string) (string, error) {
		answers++
		a.must("", "vault", "create", "while"+string(rune('a'+answers)))
		return codesOf(out.String())[0], nil
	}
	e.stdin = strings.NewReader("y\n")
	if code := run(t.Context(), []string{"recovery-codes", "new"}, e); code != 0 {
		t.Fatalf("recovery-codes: %s", errb)
	}
	if got := statusField(a.must("", "status"), "Recovery codes"); got != "8 active" {
		t.Fatal(got)
	}
	list := a.must("", "vault", "list")
	if !strings.Contains(list, "whileb") {
		t.Fatalf("vaults: %s", list)
	}

	// confirm: the unconfirmed device waits while another of its commands syncs a change of the account.
	n := w.cli()
	n.must("y\n"+codesOf(out.String())[1]+"\n", "recover", "--server", origin, "--account", "alice")
	step, code := 0, ""
	w.onSleep = func() bool {
		step++
		if step == 1 {
			code = lastCode(n.out.String(), "Confirmation code")
			a.must("", "vault", "create", "later")
			n.must("", "status")
			return true
		}
		a.must(code+"\ny\n", "confirm", "--accept")
		return false
	}
	if out := n.must("", "confirm"); !strings.Contains(out, "This device is confirmed") {
		t.Fatal(out)
	}
	if out := n.must("", "vault", "list"); !strings.Contains(out, "later") {
		t.Fatal(out)
	}
}

// TestDirectoryBusy: a lock that another process keeps ends the command after a bounded wait. Not parallel: it
// lowers the waits.
func TestDirectoryBusy(t *testing.T) {
	defer func(a, b time.Duration) { lockWait, lockNotice = a, b }(lockWait, lockNotice)
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	lockWait, lockNotice = 60*time.Millisecond, 10*time.Millisecond
	release, err := (sync.FileStore{Dir: a.home}).TryLock(lockSession)
	noErr(t, err)
	r := a.fail("does not finish", "", "status")
	if !strings.Contains(r.err, "waiting for another symbolon command") {
		t.Error(r.err)
	}
	release()

	// The same when the lock cannot be taken again after a question.
	r = a.runAsked(func() {
		release, err = (sync.FileStore{Dir: a.home}).TryLock(lockSession)
		noErr(t, err)
	}, "y\ny\n", "devices", "rm", recoveryID(a))
	if r.code == 0 || !strings.Contains(r.err, "does not finish") {
		t.Fatalf("%+v", r)
	}
	release()
	a.must("", "status")
}

// TestSetUpRace: two commands that set up a device in the same directory: the second one to store finds the first.
func TestSetUpRace(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	code, other := a.initAccount("alice")[0], b.initAccount("bob")[0]
	c := w.cli()
	r := c.runAsked(func() {
		c.must("y\n"+other+"\n", "recover", "--server", origin, "--account", "bob")
	}, "y\n"+code+"\n", "recover", "--server", origin, "--account", "alice")
	if r.code == 0 || !strings.Contains(r.err, "already holds") {
		t.Fatalf("%+v", r)
	}
	if got := statusField(c.must("", "status"), "Account"); !strings.HasPrefix(got, "bob") {
		t.Fatalf("the directory holds %q", got)
	}
}

// TestNewState (07 CS-23): a device whose state file is lost says so and starts a new one only when the user asks; it
// is unconfirmed then, and a confirmation brings back what another device knows.
func TestNewState(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	b := pairWith(w, a, "alice")
	b.fail("this one has it", "", "status", "--new-state")
	state := filepath.Join(b.home, dirSync, sync.StateFile)
	noErr(t, os.Remove(state))
	for range 2 { // nothing is written, so that a restored file still counts
		b.fail("is missing", "", "item", "list")
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a state was written")
	}
	b.fail("cancelled", "n\n", "status", "--new-state")
	if out := b.must("y\n", "status", "--new-state"); !strings.Contains(out, "unconfirmed") {
		t.Fatal(out)
	}
	b.fail("unconfirmed", "pw\n", "item", "add", "--title", "x", "--password")
	w.onSleep = func() bool {
		a.must(lastCode(b.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept")
		return false
	}
	b.must("", "confirm")
	b.must("pw\n", "item", "add", "--title", "x", "--password")

	// A directory in the place of the file is an error of its own.
	noErr(t, os.Remove(state))
	noErr(t, os.Mkdir(state, 0o700))
	b.fail("", "y\n", "status", "--new-state")
}

// TestNewStateWithJournal (07 CS-23, UC-2): the journal of an interrupted rotation does not confirm a device that lost
// its state. The device hands out the new account key, another confirmed device completes the personal vault and
// confirms it.
func TestNewStateWithJournal(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	b, c := pairWith(base, a, "alice"), pairWith(base, a, "alice")
	a.must("pw\n", "item", "add", "--title", "x", "--password")
	b.must("", "item", "list") // only heads seen before the rotation can be anchored after it (05 §6 step 5)
	id := thisDevice(c)
	w := stateAfter(t, base, openCost(t, faultCall, base, a),
		func(w *world) result { return w.of(a).run("y\n", "devices", "rm", id) },
		func(w *world) bool {
			return strings.Contains(w.of(a).run("", "status").err, "an interrupted rotation is completed")
		})
	a, b = w.of(a), w.of(b)
	noErr(t, os.Remove(filepath.Join(a.home, dirSync, sync.StateFile)))
	first := a.run("y\n", "status", "--new-state")
	if !strings.Contains(first.err, "waits for a confirmed device") {
		t.Fatalf("%+v", first)
	}
	if out := b.must("", "item", "list"); !strings.Contains(out, "x") {
		t.Fatal(out)
	}
	if out := a.must("", "status"); !strings.Contains(out, "unconfirmed") {
		t.Fatal(out)
	}
	w.onSleep = func() bool {
		b.must(lastCode(a.out.String(), "Confirmation code")+"\ny\n", "confirm", "--accept")
		return false
	}
	a.must("", "confirm")
	a.must("pw\n", "item", "add", "--title", "y", "--password")
}

// TestPlatformSecretMissing: a lost platform-secret is not replaced by a new one.
func TestPlatformSecretMissing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	path := filepath.Join(a.home, filePlatform)
	kept, err := os.ReadFile(path)
	noErr(t, err)
	noErr(t, os.Remove(path))
	a.fail("platform-secret is missing", "", "status")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a new platform secret was written")
	}
	noErr(t, os.WriteFile(path, kept, 0o600))
	a.must("", "status")
}
