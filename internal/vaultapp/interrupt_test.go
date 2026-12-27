package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	stdsync "sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// soon fails the test if f does not return: f must not wait for a dialog, a server or the key store.
func soon(t *testing.T, what string, f func()) {
	t.Helper()
	select {
	case <-start(f):
	case <-time.After(20 * time.Second):
		buf := make([]byte, 1<<20)
		t.Fatalf("%s waits\n%s", what, buf[:runtime.Stack(buf, true)])
	}
}

// start runs f in a goroutine; the channel closes when it returned.
func start(f func()) <-chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	return done
}

// stall makes the n-th call of the armed kind ("" is any) hang until its context ends, like a server whose answer
// does not come. The server carries the call out first unless before is set.
type stall struct {
	mu      stdsync.Mutex
	armed   bool
	before  bool
	kind    string
	n       int
	reached chan struct{}
	release chan struct{} // closed: a hanging call goes on (calls that no lock cancels)
}

func (s *stall) arm(kind string, n int, before bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed, s.kind, s.n, s.before = true, kind, n, before
	s.reached, s.release = make(chan struct{}), make(chan struct{})
}

func (s *stall) disarm() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed = false
}

func (s *stall) take(kind string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.armed || s.kind != "" && s.kind != kind {
		return false
	}
	s.n--
	if s.n == 0 {
		s.armed = false
		return true
	}
	return false
}

func hang[T any](s *stall, ctx context.Context, kind string, do func() (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err // as an HTTP client
	}
	if !s.take(kind) {
		return do()
	}
	if !s.before {
		if v, err := do(); err != nil {
			return v, err
		}
	}
	close(s.reached)
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-s.release:
		return do()
	}
}

func hangErr(s *stall, ctx context.Context, kind string, do func() error) error {
	_, err := hang(s, ctx, kind, func() (struct{}, error) { return struct{}{}, do() })
	return err
}

// stallNet is memNet with a stall in its account sessions, its sign-in and its account creation.
type stallNet struct {
	*memNet
	st *stall
}

func (n *stallNet) SignIn(ctx context.Context, server string, acct, authority logs.ID, k *crypto.AuthorityKeys) (Conn,
	error) {
	return hang(n.st, ctx, "SignIn", func() (Conn, error) {
		c, err := n.memNet.SignIn(ctx, server, acct, authority, k)
		if err != nil {
			return nil, err
		}
		return &stallConn{memConn: c.(*memConn), st: n.st}, nil
	})
}

func (n *stallNet) CreateAccount(ctx context.Context, server, invite, h string, genesis *logs.Entry,
	k *crypto.AuthorityKeys) (Conn, error) {
	return hang(n.st, ctx, "CreateAccount", func() (Conn, error) {
		c, err := n.memNet.CreateAccount(ctx, server, invite, h, genesis, k)
		if err != nil {
			return nil, err
		}
		return &stallConn{memConn: c.(*memConn), st: n.st}, nil
	})
}

type stallConn struct {
	*memConn
	st *stall
}

func (c *stallConn) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	return hang(c.st, ctx, "GetLog", func() ([][]byte, error) { return c.memConn.GetLog(ctx, id, from) })
}

func (c *stallConn) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	return hangErr(c.st, ctx, "AppendLog", func() error { return c.memConn.AppendLog(ctx, id, e) })
}

func (c *stallConn) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	return hang(c.st, ctx, "PutEnvelope", func() (uint64, error) { return c.memConn.PutEnvelope(ctx, e) })
}

func (c *stallConn) GetEnvelopes(ctx context.Context, r []byte, after uint64) ([]sync.Envelope, error) {
	return hang(c.st, ctx, "GetEnvelopes", func() ([]sync.Envelope, error) { return c.memConn.GetEnvelopes(ctx, r, after) })
}

func (c *stallConn) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	return hang(c.st, ctx, "GetHeads", func() (sync.HeadPage, error) { return c.memConn.GetHeads(ctx, v, from) })
}

func (c *stallConn) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	return hangErr(c.st, ctx, "PutHead", func() error { return c.memConn.PutHead(ctx, v, h) })
}

func (c *stallConn) PutBlobs(ctx context.Context, v logs.ID, b ...sync.BlobData) error {
	return hangErr(c.st, ctx, "PutBlobs", func() error { return c.memConn.PutBlobs(ctx, v, b...) })
}

func (c *stallConn) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	return hang(c.st, ctx, "ListVaults", func() ([]sync.Membership, error) { return c.memConn.ListVaults(ctx) })
}

func (c *stallConn) PutGossip(ctx context.Context, r []byte) error {
	return hangErr(c.st, ctx, "PutGossip", func() error { return c.memConn.PutGossip(ctx, r) })
}

func (c *stallConn) PutChunk(ctx context.Context, v, item, att logs.ID, i uint64, chunk []byte) error {
	return hangErr(c.st, ctx, "PutChunk", func() error { return c.memConn.PutChunk(ctx, v, item, att, i, chunk) })
}

func (c *stallConn) GetChunk(ctx context.Context, v, att logs.ID, i uint64) ([]byte, error) {
	return hang(c.st, ctx, "GetChunk", func() ([]byte, error) { return c.memConn.GetChunk(ctx, v, att, i) })
}

func (c *stallConn) RevokeAuthority(ctx context.Context, id logs.ID) error {
	return hangErr(c.st, ctx, "RevokeAuthority", func() error { return c.memConn.RevokeAuthority(ctx, id) })
}

func (c *stallConn) ListAgentRequests(ctx context.Context) ([]sync.AgentListing, error) {
	return hang(c.st, ctx, "ListAgentRequests", func() ([]sync.AgentListing, error) {
		return c.memConn.ListAgentRequests(ctx)
	})
}

func (c *stallConn) DeleteAccount(ctx context.Context, h string) ([]client.DeletionBlocker, error) {
	return hang(c.st, ctx, "DeleteAccount", func() ([]client.DeletionBlocker, error) { return c.memConn.DeleteAccount(ctx, h) })
}

// stalling puts a stall under the sessions x opens from its next unlock on, which it does.
func (x *desk) stalling() *stall {
	st := &stall{}
	x.app.cfg.Net = &stallNet{memNet: x.w.net, st: st}
	if x.app.LockState() == Unlocked {
		must(x.w.t, x.b.Lock())
		must(x.w.t, x.b.Unlock())
	}
	return st
}

// lockDuring runs op until the stall is reached, locks and returns op's error; false if op ended without reaching it.
func (x *desk) lockDuring(st *stall, op func() error) (bool, error) {
	x.w.t.Helper()
	var err error
	done := start(func() { err = op() })
	select {
	case <-st.reached:
	case <-done:
		return false, err
	}
	soon(x.w.t, "Lock", x.app.Lock)
	if x.app.LockState() != Locked || x.app.s != nil {
		x.w.t.Fatal("not locked")
	}
	soon(x.w.t, "the cancelled operation", func() { <-done })
	return true, err
}

// waitDialogs are file dialogs that stay open until the test answers.
type waitDialogs struct {
	open   chan struct{}
	answer chan string
}

func newWaitDialogs() *waitDialogs {
	return &waitDialogs{open: make(chan struct{}, 1), answer: make(chan string, 1)}
}

func (d *waitDialogs) wait() (string, error) { d.open <- struct{}{}; return <-d.answer, nil }

func (d *waitDialogs) OpenFile(string) (string, error)         { return d.wait() }
func (d *waitDialogs) SaveFile(string, string) (string, error) { return d.wait() }

// TestLockDuringDialog (07 KS-5a): the app locks while a file dialog is open, and what the user picks afterwards is
// discarded, also when the app was unlocked again in between: nothing is attached, written or imported.
func TestLockDuringDialog(t *testing.T) {
	_, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	dir := t.TempDir()
	src := filepath.Join(dir, "geheim.txt")
	must(t, os.WriteFile(src, []byte("title,password\nx,y\n"), 0o600))
	x.dt.openPath = src
	att, err := x.b.AddAttachment(d.ID)
	must(t, err)
	d, err = x.b.GetItem(d.ID)
	must(t, err)
	target := filepath.Join(t.TempDir(), "ziel.txt")
	for name, c := range map[string]struct {
		pick string
		call func() error
	}{
		"import": {src, func() error { _, err := x.b.ChooseImportFile(); return err }},
		"add":    {src, func() error { _, err := x.b.AddAttachment(d.ID); return err }},
		"save":   {target, func() error { _, err := x.b.SaveAttachment(d.ID, att.ID); return err }},
		"export": {target, func() error { _, err := x.b.ExportData("backup", nil, ""); return err }},
		"save version": {target, func() error {
			_, err := x.b.SaveVersionAttachment(d.ID, x.app.s.entries[mustKey(t, d.ID)].rev.Header.Rev, att.ID)
			return err
		}},
	} {
		for _, again := range []bool{false, true} {
			dlg := newWaitDialogs()
			x.app.cfg.Dialogs = dlg
			var got error
			done := start(func() { got = c.call() })
			soon(t, name+": the dialog", func() { <-dlg.open })
			soon(t, name+": Lock", x.app.Lock)
			if x.app.LockState() != Locked || x.app.s != nil {
				t.Fatalf("%s: not locked while the dialog is open", name)
			}
			if again {
				must(t, x.b.Unlock())
			}
			dlg.answer <- c.pick
			<-done
			wantCode(t, got, CodeLocked)
			if !again {
				must(t, x.b.Unlock())
			}
			if x.app.imp != nil {
				t.Fatalf("%s: a file chosen before the lock is open", name)
			}
		}
	}
	if left, err := os.ReadDir(filepath.Dir(target)); err != nil || len(left) != 0 {
		t.Fatalf("written after the lock: %v %v", left, err)
	}
	now, err := x.b.GetItem(d.ID)
	must(t, err)
	if len(now.Attachments) != 1 {
		t.Fatalf("attachments %+v", now.Attachments)
	}
}

// TestSaveAttachmentChanged: the attachment is looked up again after the dialog.
func TestSaveAttachmentChanged(t *testing.T) {
	_, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	src := filepath.Join(t.TempDir(), "a.txt")
	must(t, os.WriteFile(src, []byte("a"), 0o600))
	x.dt.openPath = src
	att, err := x.b.AddAttachment(d.ID)
	must(t, err)
	for _, c := range []struct{ call, change func() error }{
		{func() error { _, err := x.b.SaveAttachment(d.ID, att.ID); return err },
			func() error { return x.b.RemoveAttachment(d.ID, att.ID) }},
		{func() error { _, err := x.b.AddAttachment(d.ID); return err }, func() error { return x.b.MoveToTrash(d.ID) }},
	} {
		dlg := newWaitDialogs()
		x.app.cfg.Dialogs = dlg
		var got error
		done := start(func() { got = c.call() })
		soon(t, "the dialog", func() { <-dlg.open })
		must(t, c.change()) // the app stays usable while the dialog is open
		dlg.answer <- src
		<-done
		wantCode(t, got, CodeNotFound)
	}
	if b, err := os.ReadFile(src); err != nil || string(b) != "a" {
		t.Fatalf("written: %q %v", b, err)
	}
}

// TestLockCancelsCalls (07 KS-5a): Lock ends the server call that holds the app and does not wait for its answer; the
// operation reports the lock.
func TestLockCancelsCalls(t *testing.T) {
	_, x := paired(t)
	d, err := firstItem(x)
	must(t, err)
	src := filepath.Join(t.TempDir(), "a.txt")
	must(t, os.WriteFile(src, bytes.Repeat([]byte("klartext"), 1000), 0o600))
	x.dt.openPath = src
	att, err := x.b.AddAttachment(d.ID)
	must(t, err)
	x.dt.savePath = filepath.Join(t.TempDir(), "ziel.txt")
	st := x.stalling()
	for _, c := range []struct {
		kind string
		call func() error
	}{
		{"GetLog", func() error { _, err := x.b.SyncNow(); return err }},
		{"ListVaults", func() error { _, err := x.b.SyncNow(); return err }},
		{"PutChunk", func() error { _, err := x.b.AddAttachment(d.ID); return err }},
		{"GetChunk", func() error { _, err := x.b.SaveAttachment(d.ID, att.ID); return err }},
		{"ListAgentRequests", func() error { _, err := x.b.GetAgentRequests(); return err }},
	} {
		st.arm(c.kind, 1, true)
		reached, err := x.lockDuring(st, c.call)
		if !reached {
			t.Fatalf("%s not reached: %v", c.kind, err)
		}
		wantCode(t, err, CodeLocked)
		if got := x.lockEvents(); got[len(got)-1] != Locked {
			t.Fatalf("%s: events %v", c.kind, got)
		}
		must(t, x.b.Unlock())
	}
	if left, err := os.ReadDir(filepath.Dir(x.dt.savePath)); err != nil || len(left) != 0 {
		t.Fatalf("plaintext left on the disk: %v %v", left, err)
	}
	status, err := x.b.SyncNow()
	must(t, err)
	if status.State != "ok" || len(status.FailedVaults) != 0 {
		t.Fatalf("status %+v", status)
	}
}

// TestLockBehindPolls: polls that queue on the app do not hold up a lock, however many there are.
func TestLockBehindPolls(t *testing.T) {
	_, x := paired(t)
	st := x.stalling()
	st.arm("ListAgentRequests", 1, true)
	var polls stdsync.WaitGroup
	for range 20 {
		polls.Go(func() { _, _ = x.b.GetAgentRequests() })
	}
	<-st.reached
	soon(t, "Lock", x.app.Lock)
	soon(t, "the polls", polls.Wait)
	must(t, x.b.Unlock())
}

// TestIdleLockDuringCall: the idle timer locks while a server call hangs, and a call of the UI restarts it also while
// another one holds the app.
func TestIdleLockDuringCall(t *testing.T) {
	w, x := paired(t)
	st := x.stalling()
	st.arm("ListVaults", 1, true)
	done := start(func() { _, _ = x.b.SyncNow() })
	<-st.reached
	w.clock.advance(4 * time.Minute)
	soon(t, "touch", x.app.touch)
	w.clock.advance(4 * time.Minute)
	if x.app.LockState() != Unlocked {
		t.Fatal("locked although the UI was used")
	}
	soon(t, "the idle lock", func() { w.clock.advance(time.Minute) })
	if x.app.LockState() != Locked {
		t.Fatal("not locked")
	}
	<-done
}

// TestLockDuringUnlock: a lock ends an unlock that waits for the key store or for the server; no session opens, and
// the next unlock works.
func TestLockDuringUnlock(t *testing.T) {
	_, x := paired(t)
	st := x.stalling()
	must(t, x.b.Lock())
	n := len(x.lockEvents())
	for _, kind := range []string{"SignIn", "GetLog", "ListVaults"} {
		st.arm(kind, 1, true)
		if reached, err := x.lockDuring(st, x.b.Unlock); !reached || !errors.Is(err, CodeCancelled) {
			t.Fatalf("%s: reached %v, %v", kind, reached, err)
		}
	}
	x.app.cfg.Store = &promptStore{memStore: x.store, st: st}
	st.arm("Load", 1, true)
	if reached, err := x.lockDuring(st, x.b.Unlock); !reached || !errors.Is(err, CodeCancelled) {
		t.Fatalf("prompt: reached %v, %v", reached, err)
	}
	if got := x.lockEvents()[n:]; slices.Contains(got, Unlocked) {
		t.Fatalf("told an unlock: %v", got)
	}
	// The caller's own end is not a lock.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := x.app.Unlock(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	must(t, x.b.Unlock())
}

// promptStore is a key store whose prompt can stay open.
type promptStore struct {
	*memStore
	st *stall
}

func (p *promptStore) Load(ctx context.Context, id string) (crypto.Secret, error) {
	return hang(p.st, ctx, "Load", func() (crypto.Secret, error) { return p.memStore.Load(ctx, id) })
}

// TestLockSweepWrite: a write that a lock interrupts at any of its server calls, after the server carried the call
// out, leaves a vault that opens, holds either the old or the new title and takes the next write.
func TestLockSweepWrite(t *testing.T) {
	_, x := paired(t)
	st := x.stalling()
	title := "Mail"
	for n := 1; ; n++ {
		d, err := firstItem(x)
		must(t, err)
		next := title + "!"
		st.arm("", n, false)
		reached, err := x.lockDuring(st, func() error {
			return x.b.UpdateItem(d.ID, ItemDraft{Type: "login", Title: next})
		})
		st.disarm()
		if !reached {
			must(t, err)
			if n < 5 {
				t.Fatalf("only %d calls", n)
			}
			return
		}
		wantCode(t, err, CodeLocked)
		must(t, x.b.Unlock())
		d, err = firstItem(x)
		must(t, err)
		if d.Title != title && d.Title != next {
			t.Fatalf("call %d: title %q", n, d.Title)
		}
		title += "."
		must(t, x.b.UpdateItem(d.ID, ItemDraft{Type: "login", Title: title}))
	}
}

// TestLockSweepRotation (05 §18 RB-4, RV-5, AN-2): the removal of a device that a lock interrupts at any of its server
// calls is completed by the next unlock, or did not happen and can be repeated; nothing is lost either way.
func TestLockSweepRotation(t *testing.T) {
	for n := 1; ; n++ {
		w, x, _ := secretsWorld(t)
		before, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
		must(t, err)
		st := x.stalling()
		phone := w.phone.d.Authority()
		st.arm("", n, false)
		reached, err := x.lockDuring(st, func() error { return x.b.RemoveDevice(phone.String()) })
		st.disarm()
		if !reached {
			must(t, err)
			if n < 10 {
				t.Fatalf("only %d calls", n)
			}
			return
		}
		wantCode(t, err, CodeLocked)
		if err := x.b.Unlock(); err != nil {
			t.Fatalf("call %d: %v", n, err)
		}
		if a, _ := x.app.s.d.Log().Authority(phone); !a.Removed {
			if err := x.b.RemoveDevice(phone.String()); err != nil {
				t.Fatalf("call %d: again: %v", n, err)
			}
		}
		status, err := x.b.SyncNow()
		must(t, err)
		if status.State != "ok" || len(status.FailedVaults) != 0 || status.MaintenancePending {
			t.Fatalf("call %d: status %+v", n, status)
		}
		if !slices.Contains(w.net.revoked, phone) || x.app.s.d.AKEpoch() != 1 {
			t.Fatalf("call %d: revoked %v, epoch %d", n, w.net.revoked, x.app.s.d.AKEpoch())
		}
		after, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
		must(t, err)
		if len(after) != len(before) {
			t.Fatalf("call %d: %d items, before %d", n, len(after), len(before))
		}
		x.app.Shutdown()
	}
}

// TestLockDuringSetup (07 KS-5a): a lock neither waits for an account creation nor breaks it off, which would lose the
// new account; the app locks as soon as it is done.
func TestLockDuringSetup(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	st := x.stalling()
	sheet, err := x.b.StartAccount(newAccount())
	must(t, err)
	st.arm("CreateAccount", 1, true)
	var res RecoveryCodesResult
	done := start(func() { res, err = x.b.ConfirmAccount(sheet.Codes[0]) })
	<-st.reached
	soon(t, "Lock", x.app.Lock)
	close(st.release)
	soon(t, "the setup", func() { <-done })
	must(t, err)
	if !res.Stored || x.app.LockState() != Locked || x.app.s != nil || slices.Contains(x.lockEvents(), Unlocked) {
		t.Fatalf("result %+v, state %s, events %v", res, x.app.LockState(), x.lockEvents())
	}
	must(t, x.b.Unlock()) // the account exists and opens
	// Once the session is open, a lock interrupts the first sync like any other.
	y := w.desk()
	st = y.stalling()
	req := newAccount()
	req.Handle = "dora"
	sheet, err = y.b.StartAccount(req)
	must(t, err)
	st.arm("ListVaults", 1, true)
	reached, err := y.lockDuring(st, func() error { _, err := y.b.ConfirmAccount(sheet.Codes[0]); return err })
	if !reached || err != nil {
		t.Fatalf("reached %v, %v", reached, err)
	}
	must(t, y.b.Unlock())
}

// TestSetupAfterWaitingLock: a setup that finds a lock waiting for the app lets it through first.
func TestSetupAfterWaitingLock(t *testing.T) {
	x := newWorld(t).desk()
	if !x.app.gate.request() {
		t.Fatal("no setup runs")
	}
	var served atomic.Bool
	var err error
	done := start(func() {
		_, err = setUp(x.app, t.Context(), func(ctx context.Context) (struct{}, error) {
			if !served.Load() {
				return struct{}{}, errors.New("the setup overtook the lock")
			}
			return struct{}{}, ctx.Err()
		})
	})
	x.app.mu.Lock() // the waiting lock gets the mutex, whether or not the setup asked for it before
	served.Store(true)
	x.app.gate.done()
	x.app.mu.Unlock()
	soon(t, "the setup", func() { <-done })
	must(t, err)
}

// TestLockGate: a lock cancels the context of running operations and of those that start until it is served; two
// locks at once are served one after the other.
func TestLockGate(t *testing.T) {
	g := newLockGate()
	a, end := g.join(t.Context())
	defer end()
	for range 2 {
		if !g.request() {
			t.Fatal("refused without a setup")
		}
	}
	<-a.Done()
	b, endB := g.join(t.Context())
	defer endB()
	if b.Err() == nil {
		t.Fatal("an operation before the lock is not cancelled")
	}
	g.done()
	if c, end := g.join(t.Context()); c.Err() == nil {
		t.Fatal("fresh context while a lock waits")
	} else {
		end()
	}
	if g.beginSetup() {
		t.Fatal("a setup while a lock waits")
	}
	g.done()
	c, endC := g.join(t.Context())
	if c.Err() != nil {
		t.Fatal("cancelled after the lock")
	}
	endC()
	if !g.beginSetup() || g.request() {
		t.Fatal("a lock waits for a setup")
	}
	if d, end := g.opened(t.Context()); d.Err() == nil {
		t.Fatal("the session of a setup goes on after a lock")
	} else {
		end()
	}
	if !g.endSetup() || g.endSetup() {
		t.Fatal("the lock during the setup is not reported once")
	}
}

// TestLockSeenAtOnce: a lock counts from the moment it was asked for, also when the operation ends before the context of
// its caller is cancelled (each one is cancelled in a goroutine of its own): an unlock reports no success and leaves no
// session, and an operation hands out nothing.
func TestLockSeenAtOnce(t *testing.T) {
	_, x := paired(t)
	a := x.app
	for range 50 {
		_, err := online(a, t.Context(), func(context.Context, *session) (string, error) {
			a.gate.request()
			return "secret", nil
		})
		a.gate.done()
		wantCode(t, err, CodeLocked)
	}
	for range 50 {
		a.mu.Lock()
		err := a.unlocking(t.Context(), func(context.Context) error { a.gate.request(); return nil })
		open := a.s != nil
		a.gate.done()
		a.mu.Unlock()
		if wantCode(t, err, CodeCancelled); open {
			t.Fatal("a session is open after the lock")
		}
	}
}

// TestLockedResultDropped: an operation that ends without noticing the lock hands out nothing.
func TestLockedResultDropped(t *testing.T) {
	_, x := paired(t)
	running, locking := make(chan struct{}), make(chan struct{})
	var v string
	var err error
	done := start(func() {
		v, err = online(x.app, t.Context(), func(ctx context.Context, _ *session) (string, error) {
			close(running)
			<-ctx.Done()
			return "klartext", nil
		})
	})
	<-running
	locked := start(func() { close(locking); x.app.Lock() })
	<-locking
	<-done
	<-locked
	if v != "" || !errors.Is(err, CodeLocked) {
		t.Fatalf("%q, %v", v, err)
	}
}

// TestDeleteAccountLocked (05 §15.1 AD-8): a lock during the deletion does not wait for it; the deleted account's
// local data is removed when the answer comes.
func TestDeleteAccountLocked(t *testing.T) {
	w, x := paired(t)
	st := x.stalling()
	storeID := x.app.s.rec.StoreID
	st.arm("DeleteAccount", 1, true)
	var res DeletionResult
	var err error
	done := start(func() { res, err = x.b.DeleteAccount(handle) })
	<-st.reached
	soon(t, "Lock", x.app.Lock)
	if x.app.LockState() != Locked {
		t.Fatal("not locked")
	}
	close(st.release)
	<-done
	must(t, err)
	if _, kept := x.store.secrets[storeID]; !res.Deleted || !res.LocalRemoved || kept || !w.srv.Deleted(w.phone.acct()) {
		t.Fatalf("result %+v, secret kept %v", res, kept)
	}
	if left, err := os.ReadDir(x.dir); err != nil || len(left) != 0 {
		t.Fatalf("left %v %v", left, err)
	}
}

// TestLockDuringKeyRegistration (05 SK-4 step 5): a lock during the upload of a passkey neither waits nor breaks the
// account: a passkey whose entry the server holds keeps its credential and has its envelope, another one is removed
// from the server again; registering the key works afterwards.
func TestLockDuringKeyRegistration(t *testing.T) {
	for _, before := range []bool{false, true} {
		w := newWorld(t)
		x := keyAccount(t, w, false)
		st := &stall{}
		x.app.cfg.Net = &stallNet{memNet: w.net, st: st}
		must(t, x.b.Lock())
		must(t, x.b.UnlockWithSecurityKey(""))
		st.arm("AppendLog", 1, before)
		reached, err := x.lockDuring(st, func() error { return x.b.RegisterKeyAuthority("", "Schlüssel") })
		if !reached || err == nil {
			t.Fatalf("before %v: reached %v, %v", before, reached, err)
		}
		if got := len(w.net.revoked); got != map[bool]int{false: 0, true: 1}[before] {
			t.Fatalf("before %v: %d revoked", before, got)
		}
		must(t, x.b.UnlockWithSecurityKey(""))
		must(t, x.b.RegisterKeyAuthority("", "Schlüssel"))
		pk := passkeys(x)
		if len(pk) != 1 {
			t.Fatalf("before %v: %d passkeys", before, len(pk))
		}
		kid := pk[0].Kid()
		envs, err := w.srv.Session(x.app.s.d.Log().Account()).GetEnvelopes(t.Context(), kid[:], 0)
		if err != nil || len(envs) == 0 {
			t.Fatalf("before %v: envelopes %d %v", before, len(envs), err)
		}
	}
}

// faultConn fails the reading of a log or the storing of an envelope.
type faultConn struct {
	*memConn
	getErr, putErr error
	short          bool // the log ends before the entry
}

func (c *faultConn) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if c.getErr != nil || c.short {
		return nil, c.getErr
	}
	return c.memConn.GetLog(ctx, id, from)
}

func (c *faultConn) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	if c.putErr != nil {
		return 0, c.putErr
	}
	return c.memConn.PutEnvelope(ctx, e)
}

// TestSettlePasskeyFaults: a registration is settled by what the server's log holds; while the server does not say,
// nothing is revoked.
func TestSettlePasskeyFaults(t *testing.T) {
	w, x := paired(t)
	held, _ := x.app.s.d.Log().Entry(1)
	out := &account.Output{Account: []*logs.Entry{held}, Envelopes: []account.Envelope{{Entry: held.Hash(), Bytes: []byte{1}}}}
	conn := x.app.s.conn.(*memConn)
	id := logs.NewID()
	for _, c := range []struct {
		conn    faultConn
		err     error
		revoked int
	}{
		{faultConn{getErr: errInjected}, errInjected, 0},
		{faultConn{putErr: errInjected}, errInjected, 0},
		{faultConn{}, nil, 0},
		{faultConn{short: true}, nil, 1},
	} {
		w.net.revoked = nil
		c.conn.memConn = conn
		if err := settlePasskey(t.Context(), &c.conn, id, out); !errors.Is(err, c.err) || len(w.net.revoked) != c.revoked {
			t.Fatalf("%+v: %v, revoked %v", c, err, w.net.revoked)
		}
	}
	other, _ := x.app.s.d.Log().Entry(0)
	moved := *other
	moved.Seq = 1 // another entry at the position
	w.net.revoked = nil
	must(t, settlePasskey(t.Context(), conn, id, &account.Output{Account: []*logs.Entry{&moved}}))
	if len(w.net.revoked) != 1 {
		t.Fatal("not revoked")
	}
}

// TestLockedSetupNotRefused (05 §1.1 step 6): an unlock that resumes a stored setup and is interrupted by a lock is no
// refusal of the server: the setup stays and cannot be discarded.
func TestLockedSetupNotRefused(t *testing.T) {
	s := newStoredSetup(t)
	st := &stall{}
	s.app.cfg.Net = &stallNet{memNet: s.w.net, st: st}
	st.arm("CreateAccount", 1, true)
	reached, err := s.lockDuring(st, func() error { return s.unlock(t) })
	if !reached || !errors.Is(err, CodeCancelled) {
		t.Fatalf("reached %v, %v", reached, err)
	}
	if s.app.setupWasRefused() {
		t.Fatal("an interrupted attempt counts as refused")
	}
	must(t, s.b.CancelSetup())
	must(t, s.unlock(t))
}
