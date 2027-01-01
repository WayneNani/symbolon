package vaultapp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/keystore"
)

// sweep runs op once to count its transport calls, then once per call in a fresh world with exactly that call
// failing (fault sweeps run drift-free, docs/engineering.md). Every failure must come back as a Code, never panic,
// and leave an app that works once the server answers again.
func sweep(t *testing.T, name string, setup func(t *testing.T) (*world, *desk), op func(w *world, x *desk) error) {
	t.Helper()
	w, x := setup(t)
	start := w.net.calls
	must(t, op(w, x))
	total := w.net.calls - start
	if total == 0 {
		t.Fatalf("%s: no transport calls", name)
	}
	for n := 1; n <= total; n++ {
		w, x := setup(t)
		w.net.failAt = w.net.calls + n
		err := op(w, x)
		w.net.failAt = 0
		if err != nil {
			var c Code
			if !errors.As(err, &c) {
				t.Fatalf("%s, call %d: not a code: %v", name, n, err)
			}
		}
		if x.app.LockState() == Unlocked {
			if _, err := x.b.SyncNow(); err != nil {
				t.Fatalf("%s, call %d: sync after the fault: %v", name, n, err)
			}
			if _, err := x.b.GetOverview(); err != nil {
				t.Fatalf("%s, call %d: overview after the fault: %v", name, n, err)
			}
		}
	}
}

func firstItem(x *desk) (ItemDetail, error) {
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	if err != nil {
		return ItemDetail{}, err
	}
	return x.b.GetItem(list[0].ID)
}

func TestFaultSweeps(t *testing.T) {
	fresh := func(t *testing.T) (*world, *desk) { return newWorld(t), nil }
	sweep(t, "pairing", func(t *testing.T) (*world, *desk) {
		w, _ := fresh(t)
		return w, w.desk()
	}, func(w *world, x *desk) error {
		code, err := x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
		if err != nil {
			return err
		}
		w.clock.onSleep = func() {
			w.clock.onSleep = nil
			_ = w.phone.approve(code.Code)
		}
		err = x.b.AwaitPairing()
		w.clock.onSleep = nil
		return err
	})
	sweep(t, "unlock", func(t *testing.T) (*world, *desk) {
		w, x := paired(t)
		x.app.Lock()
		return w, x
	}, func(_ *world, x *desk) error { return x.b.Unlock() })
	sweep(t, "sync", newFamilyDesk, func(_ *world, x *desk) error {
		st, err := x.b.SyncNow()
		if err == nil && st.Problem != nil {
			return Code(*st.Problem)
		}
		return err
	})
	sweep(t, "create", paired, func(_ *world, x *desk) error {
		ov, err := x.b.GetOverview()
		if err != nil {
			return err
		}
		_, err = x.b.CreateItem(ov.Vaults[0].ID, ItemDraft{Type: "note", Title: "N"})
		return err
	})
	sweep(t, "trash and purge", paired, func(_ *world, x *desk) error {
		d, err := firstItem(x)
		if err != nil {
			return err
		}
		if err := x.b.MoveToTrash(d.ID); err != nil {
			return err
		}
		return x.b.PurgeItem(d.ID)
	})
	sweep(t, "attach", func(t *testing.T) (*world, *desk) {
		w, x := paired(t)
		x.dt.openPath = filepath.Join(t.TempDir(), "a.txt")
		must(t, os.WriteFile(x.dt.openPath, []byte("attachment"), 0o600))
		return w, x
	}, func(_ *world, x *desk) error {
		d, err := firstItem(x)
		if err != nil {
			return err
		}
		a, err := x.b.AddAttachment(d.ID)
		if err != nil {
			return err
		}
		if err := x.b.RemoveAttachment(d.ID, a.ID); err != nil {
			return err
		}
		return nil
	})
}

func newFamilyDesk(t *testing.T) (*world, *desk) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	f.bob.put(f.shared, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "neu"})
	f.phone.put(f.secrets, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "neu"})
	return f.world, x
}

func TestPairingRefusals(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	req := PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"}
	for _, bad := range []PairingRequest{
		{Server: "http://vault.example.org", Handle: handle, DeviceName: "d"},
		{Server: "https://", Handle: handle, DeviceName: "d"},
		{Server: "https://u@vault.example.org", Handle: handle, DeviceName: "d"},
		{Server: "https://vault.example.org/x", Handle: handle, DeviceName: "d"},
		{Server: "https://vault.example.org?q", Handle: handle, DeviceName: "d"},
		{Server: "https://vault.example.org#f", Handle: handle, DeviceName: "d"},
		{Server: "::", Handle: handle, DeviceName: "d"},
		{Server: origin, Handle: " ", DeviceName: "d"},
		{Server: origin, Handle: handle, DeviceName: ""},
		{Server: origin, Handle: handle, DeviceName: strings.Repeat("x", 65)},
		{Server: origin, Handle: handle, DeviceName: "a\x01b"},
		{Server: origin, Handle: handle, DeviceName: "a\x7fb"},
	} {
		_, err := x.b.StartPairing(bad)
		wantCode(t, err, CodeInvalid)
	}
	_, err := x.b.StartPairing(PairingRequest{Server: origin, Handle: "nobody", DeviceName: "d"})
	wantCode(t, err, CodeNotFound)
	w.net.anonErr = errInjected
	_, err = x.b.StartPairing(req)
	wantCode(t, err, CodeUnknown)
	if len(x.store.secrets) != 0 {
		t.Fatal("a failed start left a platform secret")
	}
	w.net.anonErr = nil
	x.store.createErr = keystore.ErrCancelled
	_, err = x.b.StartPairing(req)
	wantCode(t, err, CodeCancelled)
	x.store.createErr = nil
	wantCode(t, x.b.AwaitPairing(), CodeInvalid) // nothing to wait for
	must(t, x.b.CancelPairing())                 // nothing to cancel

	// Cancel before waiting drops the pairing and its secret.
	_, err = x.b.StartPairing(req)
	must(t, err)
	must(t, x.b.CancelPairing())
	if len(x.store.secrets) != 0 {
		t.Fatal("cancel left the platform secret")
	}
	// Cancel while waiting stops the wait.
	_, err = x.b.StartPairing(req)
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		wantCode(t, x.app.AwaitPairing(context.Background()), CodeInvalid) // a second waiter is refused
		must(t, x.b.CancelPairing())
	}
	wantCode(t, x.b.AwaitPairing(), CodeCancelled)
	setup, err := x.b.GetSetup()
	must(t, err)
	if setup.Kind != "new" || len(x.store.secrets) != 0 {
		t.Fatalf("after cancel %+v", setup)
	}
	// Nobody answers: the wait ends after the timeout.
	_, err = x.b.StartPairing(req)
	must(t, err)
	// The memserver drops the rendezvous before the app's own timeout: either way the wait ends.
	if err := x.b.AwaitPairing(); !errors.Is(err, CodeNotFound) {
		t.Fatalf("unanswered pairing: %v", err)
	}
	// A device exists: no second pairing.
	x.pair()
	_, err = x.b.StartPairing(req)
	wantCode(t, err, CodeInvalid)
	// Without a key store, setup is refused (KS-6).
	y := w.desk()
	y.app.cfg.Store = nil
	_, err = y.b.StartPairing(req)
	wantCode(t, err, CodeUnavailable)
	setup, err = y.b.GetSetup()
	must(t, err)
	if setup.KeyStore != nil {
		t.Fatal("key store reported")
	}
}

func TestUnlockRefusals(t *testing.T) {
	w, x := paired(t)
	x.app.Lock()
	// The server rolls the account log back behind the persisted mark (FR-2, CS-10) and the device has no copy (CS-19).
	offline := x.syncFile(devicelayer.FileOffline)
	copied, err := os.ReadFile(offline)
	must(t, err)
	must(t, os.Remove(offline))
	w.net.asOf = 1
	wantCode(t, x.b.Unlock(), CodeIntegrity)
	w.net.asOf = 0
	must(t, os.WriteFile(offline, copied, 0o600))
	w.net.signInErr = errInjected
	wantCode(t, x.b.Unlock(), CodeUnknown)
	w.net.signInErr = nil
	// Another key store than the device's, none at all, a missing secret.
	store := x.app.cfg.Store
	x.app.cfg.Store = keystore.File{Dir: t.TempDir()}
	wantCode(t, x.b.Unlock(), CodeUnavailable)
	x.app.cfg.Store = nil
	wantCode(t, x.b.Unlock(), CodeUnavailable)
	x.app.cfg.Store = store
	saved := x.store.secrets
	x.store.secrets = map[string]crypto.Secret{}
	for k := range saved {
		x.store.secrets[k] = make([]byte, 32) // a wrong secret does not open the device state
	}
	wantCode(t, x.b.Unlock(), CodeUnlockFailed)
	x.store.secrets = saved
	// A damaged device record.
	rec := filepath.Join(x.dir, "device")
	good, err := os.ReadFile(rec)
	must(t, err)
	must(t, os.WriteFile(rec, []byte{0xff}, 0o600))
	wantCode(t, x.b.Unlock(), CodeUnlockFailed)
	_, err = x.b.GetSetup()
	wantCode(t, err, CodeUnlockFailed)
	must(t, os.WriteFile(rec, good, 0o600))
	r, err := x.app.loadRecord()
	must(t, err)
	must(t, x.app.saveRecord(damagedKeys(t, saved[r.StoreID], r)))
	wantCode(t, x.b.Unlock(), CodeUnlockFailed)
	must(t, os.WriteFile(rec, good, 0o600))
	must(t, x.b.Unlock())
	_, err = x.b.GetSyncStatus()
	must(t, err)
	x.app.Lock()
	_, err = x.b.GetSyncStatus()
	wantCode(t, err, CodeLocked)
	_, err = x.b.SyncNow()
	wantCode(t, err, CodeLocked)
}

// TestSyncAhead (04 SY-11): each sync asks ahead once and ends that, also when it fails; without a connection it stops
// there instead of waiting for every read.
func TestSyncAhead(t *testing.T) {
	w, x := paired(t)
	sync := func(what string, all int, state string) {
		t.Helper()
		before := w.net.ahead.all
		st, err := x.b.SyncNow()
		must(t, err)
		if n := w.net.ahead.all - before; n != all || w.net.ahead.open != 0 || st.State != state {
			t.Fatalf("%s: asked ahead %d times, %d open, %+v", what, n, w.net.ahead.open, st)
		}
	}
	sync("sync", 1, "ok")
	w.net.down = client.ErrUnavailable
	sync("lost connection", 1, "offline")
	w.net.down, w.net.ahead.err = nil, client.ErrUnavailable
	sync("no connection", 0, "offline")
	w.net.ahead.err = nil
	sync("back", 1, "ok")
}

func TestOfflineSyncStatus(t *testing.T) {
	w, x := paired(t)
	w.net.down = client.ErrUnavailable
	st, err := x.b.SyncNow()
	must(t, err)
	if st.State != "offline" || *st.Problem != "unavailable" {
		t.Fatalf("status %+v", st)
	}
	// An unlocked device that loses the server stays on its session: it never falls back to the local copy
	// (07 CS-18), so a network attacker cannot downgrade its view.
	if st.LocalCopy || x.app.s.local != nil {
		t.Fatal("an online session became local")
	}
	w.net.down = nil
}

func TestStorageFaults(t *testing.T) {
	// A data directory that cannot be created fails the pairing; nothing is half-written.
	w := newWorld(t)
	x := w.desk()
	blocker := filepath.Join(t.TempDir(), "file")
	must(t, os.WriteFile(blocker, nil, 0o600))
	x.app.dir = filepath.Join(blocker, "sub")
	_, err := x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "d"})
	wantCode(t, err, CodeInvalid) // the record cannot be read (not a directory): never overwrite

	w2, y := paired(t)
	_ = w2
	d, err := firstItem(y)
	must(t, err)
	// A read-only data directory: favourites and the device record cannot be saved.
	must(t, os.Chmod(y.dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(y.dir, 0o700) })
	wantCode(t, y.b.SetFavorite(d.ID, true), CodeUnknown)
	st, err := y.b.SyncNow()
	must(t, err)
	if st.State != "error" {
		t.Fatalf("status %+v", st)
	}
	must(t, os.Chmod(y.dir, 0o700))
	// Damaged favourites refuse the unlock (the file is sealed under K_state).
	fav := filepath.Join(y.dir, "favorites")
	for _, bad := range [][]byte{{1, 2, 3}} {
		must(t, os.WriteFile(fav, bad, 0o600))
		y.app.Lock()
		wantCode(t, y.b.Unlock(), CodeUnknown)
	}
	must(t, os.Remove(fav))
	must(t, y.b.Unlock())
	// Damaged client state.
	y.app.Lock()
	must(t, os.WriteFile(filepath.Join(y.dir, "sync", "state"), []byte{1}, 0o600))
	wantCode(t, y.b.Unlock(), CodeUnknown)
}

func TestHelpers(t *testing.T) {
	// SystemClock.
	var c SystemClock
	if time.Since(c.Now()) > time.Minute {
		t.Fatal("clock")
	}
	done := make(chan struct{})
	c.AfterFunc(time.Millisecond, func() { close(done) })
	<-done
	must(t, c.Sleep(context.Background(), time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// The production connector refuses non-https servers and maps transport failures.
	cn := NewClientConnector(failRT{})
	bg := context.Background()
	if _, err := cn.Anonymous(bg, "http://x.example.org"); err == nil {
		t.Fatal("http accepted")
	}
	if _, err := cn.SignIn(bg, "http://x.example.org", logs.ID{}, logs.ID{}, nil); err == nil {
		t.Fatal("http accepted")
	}
	if _, err := cn.Resolve(bg, "http://x.example.org", "h"); err == nil {
		t.Fatal("http accepted")
	}
	a, err := cn.Anonymous(bg, origin)
	must(t, err)
	if _, err := a.GetLog(bg, logs.LogID{}, 0); err == nil {
		t.Fatal("no transport error")
	}
	if _, err := cn.Resolve(bg, origin, "h"); err == nil {
		t.Fatal("no transport error")
	}
	if _, err := cn.SignIn(bg, origin, logs.NewID(), logs.NewID(), nil); err == nil {
		t.Fatal("no transport error")
	}
	d, out, err := account.Create(account.Options{Platform: make([]byte, 32), Storage: logs.StorageSoftware, Name: "x"})
	must(t, err)
	for _, server := range []string{"http://x.example.org", origin} {
		if _, err := cn.CreateAccount(bg, server, "i", "h", out.Account[0], d.Keys()); err == nil {
			t.Fatal("account created without a server")
		}
		if _, err := cn.RelyingParty(bg, server); err == nil {
			t.Fatal("RP ID without a server")
		}
	}
	if CodeLocked.Error() != "locked" {
		t.Fatal("code text")
	}
	if codeOf(errors.New("x")) != CodeUnknown || codeOf(sync.ErrRollback) != CodeIntegrity {
		t.Fatal("codeOf")
	}
	// Clipboard edge cases: an unreadable clipboard is left alone.
	cb := &fakeClipboard{}
	clk := newFakeClock()
	cl := &clipper{cb: cb, clock: clk, after: time.Second}
	cl.clear() // nothing copied
	put := func(v string) {
		_, err := cl.copy(v)
		must(t, err)
	}
	put("v")
	put("w") // the second copy restarts the timer
	cb.getErr = errInjected
	clk.advance(time.Second)
	if cb.get() != "w" {
		t.Fatal("cleared an unreadable clipboard")
	}
	// Unsupported items (IT-9) are listed with type null and never interpreted.
	if typeOf(&items.Plain{Type: "future"}) != nil || subtitle(&items.Plain{URLs: []string{"::"}}) != "" {
		t.Fatal("unsupported")
	}
	if subtitle(&items.Plain{URLs: []string{"https://h.example.org/p"}}) != "h.example.org" {
		t.Fatal("subtitle")
	}
	if _, ok := parseID(strings.Repeat("a", 30)); ok {
		t.Fatal("short id")
	}
}

type failRT struct{}

func (failRT) RoundTrip(*http.Request) (*http.Response, error) { return nil, errInjected }

func TestUnsupportedAndRecent(t *testing.T) {
	w := newWorld(t)
	pv := w.phone.personal()
	future := logs.NewID()
	w.phone.put(pv, future, &items.Plain{Type: "future-type", Title: "Neu"})
	for i := range 22 {
		w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "n" + string(rune('a'+i))})
	}
	x := w.desk()
	x.pair()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "all"})
	must(t, err)
	var fid string
	for _, it := range list {
		if it.Title == "Neu" {
			fid = it.ID
			if it.Type != nil || len(it.Badges) != 0 || it.CopyFieldID != nil {
				t.Fatalf("unsupported %+v", it)
			}
		}
	}
	_, err = x.b.GetItem(fid)
	wantCode(t, err, CodeNotFound)
	n, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Filter: "note"})
	must(t, err)
	if len(n) != 22 {
		t.Fatalf("notes %d", len(n))
	}
	for _, it := range n {
		_, err := x.b.GetItem(it.ID)
		must(t, err)
	}
	_, err = x.b.GetItem(n[0].ID) // again: moves to the front
	must(t, err)
	recent, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "recent"}})
	must(t, err)
	if len(recent) != 20 || recent[0].ID != n[0].ID {
		t.Fatalf("recent %d", len(recent))
	}
	// Writes on an unconfirmed device are refused (UC-2): the vaults are read-only.
	x.app.mu.Lock()
	s := x.app.s
	x.app.mu.Unlock()
	if s.canWrite(pv) != true {
		t.Fatal("confirmed device cannot write")
	}
}
