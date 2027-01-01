package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/autofill"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// slow is a paired app that shows its own copy while the server takes its time: every sign-in waits for an answer.
type slow struct {
	*desk
	asked  chan struct{} // one value per sign-in that waits
	answer chan error    // its result
	synced chan string   // the calls of OnSynced
}

func earlyDesk(t *testing.T) (*world, *slow) {
	t.Helper()
	w, x := paired(t)
	s := &slow{desk: x, asked: make(chan struct{}, 8), answer: make(chan error, 8), synced: make(chan string, 8)}
	x.app.cfg.OnSynced = func(code string) { s.synced <- code }
	x.app.Lock()
	w.net.onSignIn = func(ctx context.Context) error {
		s.asked <- struct{}{}
		select {
		case err := <-s.answer:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(patience):
			return errInjected
		}
	}
	return w, s
}

// patience bounds every wait of these tests: a broken app fails them instead of hanging.
const patience = 5 * time.Second

func within[T any](t *testing.T, c <-chan T) (v T) {
	t.Helper()
	select {
	case v = <-c:
	case <-time.After(patience):
		t.Fatal("it did not happen")
	}
	return v
}

func (s *slow) ends(t *testing.T, want string) {
	t.Helper()
	if got := within(t, s.synced); got != want {
		t.Fatalf("the first sync ended with %q, want %q", got, want)
	}
}

func (s *slow) quiet(t *testing.T) {
	t.Helper()
	select {
	case got := <-s.synced:
		t.Fatalf("OnSynced(%q)", got)
	default:
	}
}

// TestEarlyView (07 CS-24): the items are there while the server still takes its time, and everything that only reads them
// works; what writes waits for the first sync, which brings what changed meanwhile.
func TestEarlyView(t *testing.T) {
	w, x := earlyDesk(t)
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Neu"})
	must(t, x.b.Unlock())
	within(t, x.asked)
	if got := titlesOf(t, x.desk); !slices.Equal(got, []string{"Mail"}) {
		t.Fatalf("items %v", got)
	}
	if st := status(t, x.desk); st.State != "syncing" || st.LocalCopy || st.Device != "confirmed" || st.Problem != nil || st.LastSync != nil {
		t.Fatalf("status %+v", st)
	}
	if x.app.LockState() != Unlocked || x.lockEvents()[len(x.lockEvents())-1] != Unlocked {
		t.Fatal("not unlocked")
	}
	ov, err := x.b.GetOverview()
	must(t, err)
	if len(ov.Vaults) != 1 || !ov.Vaults[0].Writable {
		t.Fatalf("vaults %+v", ov.Vaults)
	}
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	id := list[0].ID
	it, err := x.b.GetItem(id)
	must(t, err)
	var secret string
	for _, f := range it.Fields {
		if f.Kind == items.KindPassword {
			secret, err = x.b.RevealField(id, f.ID)
			must(t, err)
			_, err = x.b.CopyField(id, f.ID)
			must(t, err)
		}
	}
	if secret != "correct horse battery staple 42!" || x.clip.get() != secret {
		t.Fatal("wrong password")
	}
	must(t, x.b.OpenUrl(id, 0))
	target, err := autofill.Web("https://mail.example.org")
	must(t, err)
	if cs, err := NewAutofill(x.app).Candidates(target); err != nil || len(cs) != 1 {
		t.Fatalf("autofill %v %v", cs, err)
	}

	saved := make(chan error, 1)
	go func() {
		_, err := x.b.CreateItem(ov.Vaults[0].ID, ItemDraft{Type: "note", Title: "Sofort"})
		saved <- err
	}()
	select {
	case err := <-saved:
		t.Fatalf("saved before the first sync: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	x.quiet(t)
	x.answer <- nil
	x.ends(t, "")
	must(t, within(t, saved))
	if got := titlesOf(t, x.desk); !slices.Equal(got, []string{"Mail", "Neu", "Sofort"}) {
		t.Fatalf("items %v", got)
	}
	if st := status(t, x.desk); st.State != "ok" || st.LastSync == nil {
		t.Fatalf("status %+v", st)
	}
	if x.app.early.s != nil {
		t.Fatal("the view stays")
	}
	recent, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "recent"}})
	must(t, err)
	if !slices.ContainsFunc(recent, func(r ItemSummary) bool { return r.ID == id }) {
		t.Fatal("what was opened meanwhile is not among the recent items")
	}
}

// TestEarlyViewLock (07 KS-5a): a lock during the first sync drops the view at once and ends the sync, without a reason for
// the host; the next unlock works.
func TestEarlyViewLock(t *testing.T) {
	_, x := earlyDesk(t)
	for range 2 {
		must(t, x.b.Unlock())
		within(t, x.asked)
		view := x.app.early.s
		x.app.Lock()
		if x.app.LockState() != Locked || x.lockEvents()[len(x.lockEvents())-1] != Locked {
			t.Fatal("not locked")
		}
		if view.entries != nil || len(view.opened) != 0 || x.app.early.s != nil {
			t.Fatal("the view keeps its items")
		}
		_, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
		wantCode(t, err, CodeLocked)
		x.quiet(t)
	}
	must(t, x.b.Unlock())
	x.answer <- nil
	x.ends(t, "")
}

// TestEarlyViewEnds: after the first sync the app is where an unlock without the view ends: on the local copy while the server is
// away, locked with the reason when the server refuses the device.
func TestEarlyViewEnds(t *testing.T) {
	_, x := earlyDesk(t)
	must(t, x.b.Unlock())
	x.answer <- client.ErrUnavailable
	x.ends(t, "")
	if st := status(t, x.desk); st.State != "offline" || !st.LocalCopy {
		t.Fatalf("status %+v", st)
	}
	if got := titlesOf(t, x.desk); !slices.Equal(got, []string{"Mail"}) {
		t.Fatalf("items %v", got)
	}
	x.app.Lock()

	must(t, x.b.Unlock())
	x.answer <- client.ErrUnauthenticated
	x.ends(t, string(codeOf(client.ErrUnauthenticated)))
	if x.app.LockState() != Locked || x.lockEvents()[len(x.lockEvents())-1] != Locked {
		t.Fatal("a refused device stays open")
	}
	_, err := x.b.GetOverview()
	wantCode(t, err, CodeLocked)
}

// TestEarlyViewUnconfirmed: a device that may not write offers no writes in the view either.
func TestEarlyViewUnconfirmed(t *testing.T) {
	_, x := earlyDesk(t)
	close(x.answer)
	must(t, x.b.Unlock())
	x.ends(t, "")
	unconfirm(t, x.desk)
	must(t, x.app.s.save())
	x.app.Lock()
	x.answer = make(chan error, 8)
	must(t, x.b.Unlock())
	ov, err := x.b.GetOverview()
	must(t, err)
	if ov.Vaults[0].Writable {
		t.Fatal("writable")
	}
	x.answer <- nil
	x.ends(t, "")
}

// TestNoEarlyView: without a whole copy of its own the device waits for the server, as it does when the host does not ask for
// the end of the first sync.
func TestNoEarlyView(t *testing.T) {
	waits := func(t *testing.T, x *slow) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- x.b.Unlock() }()
		within(t, x.asked)
		select {
		case err := <-done:
			t.Fatalf("the unlock did not wait: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		x.answer <- nil
		must(t, within(t, done))
		x.quiet(t)
		if got := titlesOf(t, x.desk); !slices.Equal(got, []string{"Mail"}) {
			t.Fatalf("items %v", got)
		}
		x.app.Lock()
	}
	_, x := earlyDesk(t)
	told := x.app.cfg.OnSynced
	x.app.cfg.OnSynced = nil
	waits(t, x)
	x.app.cfg.OnSynced = told
	must(t, os.Remove(x.syncFile("offline")))
	must(t, os.Remove(x.syncFile("offline-digest")))
	waits(t, x)
}

// TestEarlyViewSSH (09 S12): a sign request that unlocks the app goes on with the keys that the first sync loads.
func TestEarlyViewSSH(t *testing.T) {
	_, x := earlyDesk(t)
	done := make(chan bool, 1)
	go func() { done <- unlocker{x.app}.Unlock(context.Background()) }()
	within(t, x.asked)
	select {
	case <-done:
		t.Fatal("the request did not wait for the keys")
	case <-time.After(20 * time.Millisecond):
	}
	x.answer <- errors.New("refused")
	if within(t, done) {
		t.Fatal("a refused device signs")
	}
	go func() { done <- unlocker{x.app}.Unlock(context.Background()) }()
	x.answer <- nil
	if !within(t, done) {
		t.Fatal("no unlock")
	}
}

// TestEarlyViewReads: reading while the first sync replaces the view needs no order between the two (the race detector
// checks it), and every answer is whole or says that the app is locked.
func TestEarlyViewReads(t *testing.T) {
	_, x := earlyDesk(t)
	close(x.answer)
	for i := range 6 {
		must(t, x.b.Unlock())
		var wg stdsync.WaitGroup
		for range 3 {
			wg.Go(func() {
				for range 5 {
					list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
					if err != nil {
						continue // locked
					}
					it, err := x.b.GetItem(list[0].ID)
					if err == nil {
						_, _ = x.b.CopyField(it.ID, it.Fields[0].ID)
					}
					if _, err := x.b.GetOverview(); err != nil && !errors.Is(err, CodeLocked) {
						t.Error(err)
					}
					_, _ = x.b.GetSyncStatus()
				}
			})
		}
		if i%2 == 0 {
			x.app.Lock()
		}
		wg.Wait()
		x.app.Lock()
	}
}

// TestEarlyViewLockAtOnce (07 KS-5a): the lock does not wait for a server call that cannot be broken off.
func TestEarlyViewLockAtOnce(t *testing.T) {
	w, x := earlyDesk(t)
	w.net.onSignIn = func(context.Context) error {
		x.asked <- struct{}{}
		return within(t, x.answer)
	}
	must(t, x.b.Unlock())
	within(t, x.asked)
	view := x.app.early.s
	locked := start(x.app.Lock)
	for range 100 {
		if ev := x.lockEvents(); ev[len(ev)-1] == Locked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ev := x.lockEvents(); ev[len(ev)-1] != Locked {
		t.Fatal("the lock waits for the server")
	}
	x.app.early.mu.Lock()
	gone := view.entries == nil && x.app.early.s == nil
	x.app.early.mu.Unlock()
	if !gone {
		t.Fatal("the view keeps its items")
	}
	x.answer <- nil
	within(t, locked)
	x.quiet(t)
}

// TestEarlyViewIdle (07 KS-5): the idle time runs from the early view on, and no timer stays after a refusal.
func TestEarlyViewIdle(t *testing.T) {
	w, x := earlyDesk(t)
	pending := func() (n int) {
		for _, c := range w.clock.timers {
			if !c.stopped && !c.fired {
				n++
			}
		}
		return n
	}
	before := pending()
	must(t, x.b.Unlock())
	within(t, x.asked)
	w.clock.advance(DefaultIdleTimeout + time.Second)
	if x.app.LockState() != Locked {
		t.Fatal("open after the idle time")
	}
	must(t, x.b.Unlock())
	within(t, x.asked)
	x.answer <- client.ErrUnauthenticated
	x.ends(t, string(CodeUnlockFailed))
	if n := pending(); n != before {
		t.Fatalf("%d timers, want %d", n, before)
	}
}

// TestEarlyViewHandOn: the synced session takes over what the view read: the opened entries, and the copy, which is not
// read or downloaded again.
func TestEarlyViewHandOn(t *testing.T) {
	w, x := earlyDesk(t)
	must(t, x.b.Unlock())
	within(t, x.asked)
	entries := maps.Clone(x.app.early.s.opened)
	must(t, os.Remove(x.syncFile(devicelayer.FileOffline)))
	w.net.hide = []logs.ID{w.phone.personal()} // the server serves no blob
	x.answer <- nil
	x.ends(t, "")
	if st := status(t, x.desk); st.State != "ok" {
		t.Fatalf("status %+v", st)
	}
	if len(entries) == 0 || !maps.Equal(entries, x.app.s.opened) {
		t.Fatal("the entries were opened again")
	}
}

// TestEarlyViewRefusals: an unlock that fails before the view says why itself; a device whose record does not open, or whose copy
// does not reach its state, waits for the server.
func TestEarlyViewRefusals(t *testing.T) {
	w, x := earlyDesk(t)
	x.store.cancel = true
	wantCode(t, x.b.Unlock(), CodeCancelled)
	x.store.cancel = false
	w.net.onSignIn = nil

	rec, err := x.app.loadRecord()
	must(t, err)
	good := rec.Saved
	rec.Saved = []byte{1}
	must(t, x.app.saveRecord(rec))
	wantCode(t, x.b.Unlock(), codeOf(account.ErrSaved))
	rec.Saved = good
	must(t, x.app.saveRecord(rec))

	older, err := os.ReadFile(x.syncFile(devicelayer.FileOffline))
	must(t, err)
	must(t, x.b.Unlock())
	x.ends(t, "")
	_, err = x.b.CreateItem(w.phone.personal().String(), ItemDraft{Type: "note", Title: "N"})
	must(t, err)
	x.app.Lock()
	must(t, os.WriteFile(x.syncFile(devicelayer.FileOffline), older, 0o600))
	must(t, x.b.Unlock())
	x.quiet(t)
	if got := titlesOf(t, x.desk); !slices.Equal(got, []string{"Mail", "N"}) {
		t.Fatalf("items %v", got)
	}
}

// TestEarlyViewLockBefore: a lock while the key store asks leaves no view behind.
func TestEarlyViewLockBefore(t *testing.T) {
	_, x := earlyDesk(t)
	var locked <-chan struct{}
	err := x.app.opening(context.Background(), func(context.Context) (*record, crypto.Secret, error) {
		locked = start(x.app.Lock)
		for !x.app.gate.requested() {
			time.Sleep(time.Millisecond)
		}
		rec, err := x.app.loadRecord()
		must(t, err)
		return rec, bytes.Clone(x.store.secrets[rec.StoreID]), nil
	}, func() {})
	wantCode(t, err, CodeCancelled)
	within(t, locked)
	if x.app.early.s != nil || x.app.LockState() != Locked {
		t.Fatal("open after the lock")
	}
}

// hangs runs an operation that asks the server and gets no answer until the returned function is called with its result.
func hangs(t *testing.T, x *desk) (answer func(error) error) {
	t.Helper()
	asked, reply, done := make(chan struct{}), make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := online(x.app, context.Background(), func(ctx context.Context, _ *session) (int, error) {
			close(asked)
			select {
			case err := <-reply:
				return 0, err
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		})
		done <- err
	}()
	within(t, asked)
	return func(err error) error {
		reply <- err
		return within(t, done)
	}
}

// TestReadsDuringRequest (07 CS-24): while any operation waits for the server, reading, revealing, copying and autofill answer
// as before it, the status stays, and what was opened meanwhile is kept.
func TestReadsDuringRequest(t *testing.T) {
	_, x := paired(t)
	st := status(t, x)
	before, err := x.b.GetOverview()
	must(t, err)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	want, err := x.b.GetItem(list[0].ID)
	must(t, err)
	x.app.s.recent = nil

	answer := hangs(t, x)
	if got := status(t, x); !reflect.DeepEqual(got, st) {
		t.Fatalf("status %+v, want %+v", got, st)
	}
	ov, err := x.b.GetOverview()
	must(t, err)
	if !reflect.DeepEqual(ov, before) {
		t.Fatalf("overview %+v, want %+v", ov, before)
	}
	if got, err := x.b.GetItem(list[0].ID); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("item %+v %v, want %+v", got, err, want)
	}
	for _, f := range want.Fields {
		if f.Kind == items.KindPassword {
			_, err := x.b.RevealField(list[0].ID, f.ID)
			must(t, err)
			must(t, second(x.b.CopyField(list[0].ID, f.ID)))
		}
	}
	target, err := autofill.Web("https://mail.example.org")
	must(t, err)
	if cs, err := NewAutofill(x.app).Candidates(target); err != nil || len(cs) != 1 {
		t.Fatalf("autofill %v %v", cs, err)
	}
	if x.app.early.s.report != x.app.s.report {
		t.Fatal("the health findings are computed again")
	}
	must(t, answer(nil))
	if x.app.early.s != nil || len(x.app.s.recent) != 1 || len(x.app.s.entries) != 1 {
		t.Fatal("the session after the request")
	}
	must(t, hangs(t, x)(nil)) // nothing was opened: what was opened before stays
	if len(x.app.s.recent) != 1 {
		t.Fatal("recent items lost")
	}
}

// TestReadsDuringRequestLock (07 KS-5a): a lock ends the view of an operation at once, and one that came before the view
// prevents it.
func TestReadsDuringRequestLock(t *testing.T) {
	_, x := paired(t)
	hangs(t, x)
	view := x.app.early.s
	x.app.Lock()
	if view.entries != nil || x.app.early.s != nil || x.app.LockState() != Locked {
		t.Fatal("the view stays")
	}
	_, err := x.b.GetOverview()
	wantCode(t, err, CodeLocked)
	must(t, x.b.Unlock())
	x.app.mu.Lock()
	x.app.gate.request()
	x.app.showBefore(x.app.s)()
	if end := x.app.showBefore(x.app.s); x.app.early.s != nil {
		end()
		t.Fatal("a view after the lock was asked for")
	}
	x.app.gate.done()
	x.app.mu.Unlock()
}

// TestSyncsByItself: an unlocked app syncs every syncEvery, tells the host, goes on after a failure and offline, and does not
// count as activity; a host that does not hear of it, and a locked app, get no sync.
func TestSyncsByItself(t *testing.T) {
	w, x := paired(t)
	synced := 0
	x.app.cfg.OnSynced = func(code string) {
		if code != "" {
			t.Errorf("OnSynced(%q)", code)
		}
		synced++
	}
	calls := w.net.calls
	w.clock.advance(syncEvery)
	if synced != 0 || w.net.calls != calls {
		t.Fatal("synced for nobody")
	}
	must(t, second(x.b.SyncNow())) // starts the wait
	add := func(title string) {
		w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: title})
	}
	ends := func(n int, state string, titles ...string) {
		t.Helper()
		x.app.mu.Lock()
		st, entries := x.app.syncStatusLocked(), len(x.app.s.entries)
		x.app.mu.Unlock()
		if synced != n || st.State != state || entries != len(titles) {
			t.Fatalf("%d syncs, %+v, %d items", synced, st, entries)
		}
	}
	add("A")
	w.clock.advance(syncEvery - 1)
	ends(0, "ok", "Mail")
	w.clock.advance(1)
	ends(1, "ok", "Mail", "A")
	add("B")
	w.net.down = client.ErrUnavailable
	w.clock.advance(syncEvery)
	ends(2, "offline", "Mail", "A")
	w.net.down = nil
	w.clock.advance(syncEvery)
	ends(3, "ok", "Mail", "A", "B")
	w.clock.advance(DefaultIdleTimeout - 3*syncEvery)
	if x.app.LockState() != Locked {
		t.Fatal("syncing kept the app unlocked")
	}
	n := synced
	w.clock.advance(10 * syncEvery)
	if synced != n {
		t.Fatal("a locked app synced")
	}
}
