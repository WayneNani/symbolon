package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// TestStateMissing (07 CS-23, OI-326): a device whose client state is gone does not go on with an empty one. A restored
// file counts as before; only the user's choice starts a new state, and the device is unconfirmed then.
func TestStateMissing(t *testing.T) {
	w, x := paired(t)
	wantCode(t, x.b.StartNewState(), CodeInvalid) // unlocked
	x.app.Lock()
	wantCode(t, x.b.StartNewState(), CodeInvalid) // the state is there
	file := x.syncFile(sync.StateFile)
	state, err := os.ReadFile(file)
	must(t, err)
	record, err := os.ReadFile(x.dir + "/" + fileDevice)
	must(t, err)
	must(t, os.Remove(file))
	wantCode(t, x.b.Unlock(), CodeStateMissing)
	w.net.signInErr = client.ErrUnavailable
	wantCode(t, x.b.Unlock(), CodeStateMissing) // offline too
	w.net.signInErr = nil
	now, err := os.ReadFile(x.dir + "/" + fileDevice)
	must(t, err)
	if fileExists(file) || !bytes.Equal(now, record) || x.app.LockState() != Locked {
		t.Fatal("the refused unlock wrote something")
	}
	must(t, os.WriteFile(file, state, 0o600))
	must(t, x.b.Unlock())
	if x.app.s.d.Status() != account.StatusConfirmed {
		t.Fatal("the restored state does not count")
	}

	// The choice stands until the server answers, and a state that comes back wins over it.
	x.app.Lock()
	must(t, os.Remove(file))
	must(t, x.b.StartNewState())
	w.net.signInErr = client.ErrUnavailable
	wantCode(t, x.b.Unlock(), CodeUnavailable)
	w.net.signInErr = nil
	must(t, os.WriteFile(file, state, 0o600))
	must(t, x.b.Unlock())
	if x.app.s.d.Status() != account.StatusConfirmed {
		t.Fatal("the choice replaced a state that is there")
	}
	x.app.Lock()
	must(t, os.Remove(file))
	wantCode(t, x.b.Unlock(), CodeStateMissing) // the earlier choice is spent

	must(t, x.b.StartNewState())
	must(t, os.WriteFile(file, []byte("x"), 0o600)) // a state that does not open is no missing one
	for _, down := range []error{nil, client.ErrUnavailable} {
		w.net.signInErr = down
		if code := codeOf(x.b.Unlock()); code == CodeStateMissing || code == CodeUnavailable {
			t.Fatalf("code %s", code)
		}
	}
	w.net.signInErr = nil
	must(t, os.Remove(file))
	must(t, x.b.Unlock())
	if x.app.s.d.Status() != account.StatusUnconfirmed || !fileExists(file) {
		t.Fatalf("status %s", x.app.s.d.Status())
	}
	ov, err := x.b.GetOverview()
	must(t, err)
	if ov.AllCount != 1 || ov.Vaults[0].Writable {
		t.Fatalf("overview %+v", ov)
	}
	x.app.Lock()
	must(t, x.b.Unlock())
	if x.app.s.d.Status() != account.StatusUnconfirmed {
		t.Fatal("confirmed after a restart")
	}
	// Another device's confirmation ends it (05 §3.1).
	code, err := x.b.StartConfirmation()
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		must(t, w.phone.eng.ApproveConfirmation(w.ctx, w.phone.d, code.Code, func(*account.ConfirmRequest) bool { return true }))
	}
	must(t, x.b.AwaitConfirmation())
	if x.app.s.d.Status() != account.StatusConfirmed {
		t.Fatal("not confirmed")
	}
}

// TestStateMissingWithJournal (07 CS-23, UC-2): the lost state counts also for a device that has a rotation to resume:
// its journal does not bring the confirmation back. The device hands out the new account key; the personal vault waits
// for a confirmed device, which then confirms this one.
func TestStateMissingWithJournal(t *testing.T) {
	w, x := paired(t)
	y := w.desk()
	y.pair()
	_, err := x.b.SyncNow()
	must(t, err)
	w.net.appendFailAt = w.net.appends + 3 // the account entries are up, the personal vault's rotate is not
	if err := x.b.RemoveDevice(w.phone.d.Authority().String()); err == nil {
		t.Fatal("the upload did not break off")
	}
	if j, err := devicelayer.LoadJournal(x.app.files()); err != nil || j == nil {
		t.Fatalf("no journal: %v", err)
	}
	must(t, os.Remove(x.syncFile(sync.StateFile)))
	wantCode(t, x.b.Unlock(), CodeStateMissing)
	must(t, x.b.StartNewState())
	must(t, x.b.Unlock())
	if x.app.s.d.Status() != account.StatusUnconfirmed || status(t, x).Problem == nil {
		t.Fatalf("status %s", x.app.s.d.Status())
	}
	st, err := y.b.SyncNow()
	must(t, err)
	if st.State != "ok" || len(titlesOf(t, y)) != 1 {
		t.Fatalf("other device %+v", st)
	}
	code, err := x.b.StartConfirmation()
	must(t, err)
	r, err := y.b.GetConfirmationRequest(code.Code)
	must(t, err)
	must(t, y.b.ApproveConfirmation(code.Code, r.DeviceID))
	must(t, x.b.AwaitConfirmation())
	if x.app.s.d.Status() != account.StatusConfirmed || len(titlesOf(t, x)) != 1 {
		t.Fatalf("status %s", x.app.s.d.Status())
	}
}

// TestStartNewStateFailures: without a device or with an unreadable directory there is nothing to choose.
func TestStartNewStateFailures(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	wantCode(t, x.b.StartNewState(), CodeNotFound)
	_, y := paired(t)
	y.app.Lock()
	must(t, os.Remove(y.syncFile(sync.StateFile)))
	must(t, os.Mkdir(y.syncFile(sync.StateFile), 0o700))
	wantCode(t, y.b.StartNewState(), CodeUnknown)
}

// otherProcess writes the client state of the unlocked app as a second process on the same data directory would.
func otherProcess(t *testing.T, x *desk) {
	t.Helper()
	s := x.app.s
	e, err := sync.Open(sync.Config{Transport: s.conn, Store: x.app.syncStore(), StateKey: s.sk, Account: s.d,
		Holder: s.d.Authority(), Server: s.rec.Server, Now: x.app.now, Stored: sync.StoredRequired})
	must(t, err)
	must(t, e.Persist())
	must(t, e.Persist())
}

// TestStateChanged (07 CS-4a, OI-326): when another process changed the client state, the app opens it again: a sync goes
// on at once, any other operation fails once with a code of its own and works the next time.
func TestStateChanged(t *testing.T) {
	w, x := paired(t)
	otherProcess(t, x)
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Neu"})
	before := x.app.s
	st, err := x.b.SyncNow()
	must(t, err)
	if st.State != "ok" || x.app.s == before || len(titlesOf(t, x)) != 2 {
		t.Fatalf("status %+v", st)
	}
	otherProcess(t, x)
	ov, err := x.b.GetOverview()
	must(t, err)
	create := func() error {
		_, err := x.b.CreateItem(ov.Vaults[0].ID, ItemDraft{Type: "note", Title: "Hier"})
		return err
	}
	wantCode(t, create(), CodeStateChanged)
	must(t, create())
	if n := len(titlesOf(t, x)); n != 3 {
		t.Fatalf("%d items", n)
	}
	// An operation that went on in another session meanwhile leaves that one alone.
	var now *session
	_, err = online(x.app, w.ctx, func(ctx context.Context, _ *session) (int, error) {
		must(t, x.app.reopenLocked(ctx))
		now = x.app.s
		return 0, sync.ErrStateChanged
	})
	if !errors.Is(err, sync.ErrStateChanged) || x.app.s != now {
		t.Fatalf("opened again: %v", err)
	}
	x.app.Lock()
	must(t, x.b.Unlock())
}

// TestStateChangedRefused: an older state than the one the app holds, a missing one and an unreachable server do not
// replace the open session; the status names the problem, and the app goes on when the cause is gone.
func TestStateChangedRefused(t *testing.T) {
	w, x := paired(t)
	file := x.syncFile(sync.StateFile)
	old, err := os.ReadFile(file)
	must(t, err)
	must(t, x.app.s.eng.Persist())
	open := x.app.s
	refused := func(when string, code Code) {
		t.Helper()
		st, err := x.b.SyncNow()
		must(t, err)
		if st.Problem == nil || *st.Problem != string(code) || x.app.s != open || len(titlesOf(t, x)) != 1 {
			t.Fatalf("%s: %+v", when, st)
		}
	}
	good, err := os.ReadFile(file)
	must(t, err)
	must(t, os.WriteFile(file, old, 0o600))
	refused("older", CodeStateChanged)
	must(t, os.Remove(file))
	refused("missing", CodeStateMissing)
	record, err := os.ReadFile(x.dir + "/" + fileDevice)
	must(t, err)
	if x.app.s.save() == nil {
		t.Fatal("the device record was saved without the state it belongs to")
	}
	if now, err := os.ReadFile(x.dir + "/" + fileDevice); err != nil || !bytes.Equal(now, record) {
		t.Fatalf("the record was written: %v", err)
	}
	must(t, os.WriteFile(file, good, 0o600))
	otherProcess(t, x)
	w.clock.advance(1)
	x.w.net.signInErr = client.ErrUnavailable
	refused("unreachable", CodeUnavailable)
	x.w.net.signInErr = nil
	rec, err := os.ReadFile(x.dir + "/" + fileDevice)
	must(t, err)
	must(t, os.Remove(x.dir+"/"+fileDevice))
	refused("no record", CodeNotFound)
	must(t, os.WriteFile(x.dir+"/"+fileDevice, rec, 0o600))
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Neu"}) // nothing here holds it
	w.net.hide = []logs.ID{w.phone.personal()}
	refused("withheld", CodeWithheld)
	w.net.hide = nil
	if st, err := x.b.SyncNow(); err != nil || st.State != "ok" || x.app.s == open {
		t.Fatalf("%+v %v", st, err)
	}
	if errors.Is(x.app.status.problem, sync.ErrStateChanged) {
		t.Fatal("the problem stays")
	}
}

// TestStorageFull: the quota of the server is a code of its own, not "try again later" (the client's error is both).
func TestStorageFull(t *testing.T) {
	err := fmt.Errorf("%w for the vault: %w", client.ErrStorageFull, sync.ErrRateLimited)
	if got := codeOf(err); got != CodeStorageFull {
		t.Fatalf("code %q", got)
	}
	if got := codeOf(sync.ErrRateLimited); got == CodeStorageFull {
		t.Fatalf("code %q", got)
	}
}
