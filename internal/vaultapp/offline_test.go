package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// titlesOf lists the titles of every item the app shows, sorted.
func titlesOf(t *testing.T, x *desk) []string {
	t.Helper()
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	var out []string
	for _, it := range list {
		out = append(out, it.Title)
	}
	slices.Sort(out)
	return out
}

func status(t *testing.T, x *desk) SyncStatus {
	t.Helper()
	st, err := x.b.GetSyncStatus()
	must(t, err)
	return st
}

// stateOf opens the app's client state as the app does.
func stateOf(t *testing.T, x *desk) (*sync.ClientState, crypto.Secret) {
	t.Helper()
	rec, err := x.app.loadRecord()
	must(t, err)
	k, err := account.DeviceKEK(x.store.secrets[rec.StoreID], rec.Authority)
	must(t, err)
	sk, st, err := x.app.state(k, rec)
	must(t, err)
	return st, sk
}

// syncFile is a file of the app's client state directory.
func (x *desk) syncFile(name string) string { return filepath.Join(x.dir, dirSync, name) }

// TestOfflineUnlock (07 CS-18, OI-74): with the server unreachable the app opens read-only on what it validated
// before: the items are there, nothing can be written, the status says so; a sync while the server stays away keeps
// the local view; a server that comes back with an older account log is detected as at an online unlock and the
// local view stays; an honest server ends the local session and the sync shows what changed meanwhile.
func TestOfflineUnlock(t *testing.T) {
	w, x := paired(t)
	before := titlesOf(t, x)
	if st := status(t, x); st.LocalCopy {
		t.Fatal("an online session reports the local copy")
	}
	x.app.Lock()
	state, err := os.ReadFile(x.syncFile(sync.StateFile))
	must(t, err)
	w.net.signInErr = client.ErrUnavailable
	must(t, x.b.Unlock())
	if got := titlesOf(t, x); !slices.Equal(got, before) {
		t.Fatalf("offline items %v, want %v", got, before)
	}
	st := status(t, x)
	if !st.LocalCopy || st.State != "offline" || st.Problem == nil || *st.Problem != "unavailable" {
		t.Fatalf("status %+v", st)
	}
	ov, err := x.b.GetOverview()
	must(t, err)
	for _, v := range ov.Vaults {
		if v.Writable {
			t.Fatalf("vault %s writable offline", v.Name)
		}
	}
	_, err = x.b.CreateItem(ov.Vaults[0].ID, ItemDraft{Type: "note", Title: "N"})
	if err == nil {
		t.Fatal("an item was written offline")
	}
	_, err = x.b.ListShareLinks()
	wantCode(t, err, CodeUnavailable)
	_, err = x.app.s.conn.VaultAudit(w.ctx, x.app.s.personal(), 1)
	wantCode(t, codeOf(err), CodeUnavailable)
	if err := x.app.s.writable(); !errors.Is(err, devicelayer.ErrOffline) {
		t.Fatalf("writable offline: %v", err)
	}
	// The server stays away: the local session stays.
	st, err = x.b.SyncNow()
	must(t, err)
	if !st.LocalCopy || st.State != "offline" {
		t.Fatalf("status %+v", st)
	}
	if now, err := os.ReadFile(x.syncFile(sync.StateFile)); err != nil || !bytes.Equal(now, state) {
		t.Fatal("the local session wrote the client state")
	}
	// Meanwhile the phone writes; the server comes back with an older account log: rejected, the local view stays.
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Neu"})
	w.net.signInErr = nil
	w.net.asOf = 1
	st, err = x.b.SyncNow()
	must(t, err)
	if !st.LocalCopy || st.Problem == nil || *st.Problem != "integrity" {
		t.Fatalf("status after a rollback %+v", st)
	}
	if got := titlesOf(t, x); !slices.Equal(got, before) {
		t.Fatalf("items after a rollback %v", got)
	}
	// It withholds the blobs of the personal vault: the sync fails, the local view stays.
	w.net.asOf = 0
	w.net.hide = []logs.ID{w.phone.personal()}
	st, err = x.b.SyncNow()
	must(t, err)
	if !st.LocalCopy || st.Problem == nil {
		t.Fatalf("status with withheld blobs %+v", st)
	}
	// Honest again: online, with the phone's item.
	w.net.hide = nil
	st, err = x.b.SyncNow()
	must(t, err)
	if st.LocalCopy || st.State != "ok" || st.LastSync == nil {
		t.Fatalf("status back online %+v", st)
	}
	if got := titlesOf(t, x); !slices.Contains(got, "Neu") {
		t.Fatalf("items back online %v", got)
	}
	ov, err = x.b.GetOverview()
	must(t, err)
	if !ov.Vaults[0].Writable {
		t.Fatal("not writable back online")
	}
	_, err = x.b.CreateItem(ov.Vaults[0].ID, ItemDraft{Type: "note", Title: "Online"})
	must(t, err)
}

// TestOfflineUnlockRefusals: without the copies, or with copies that do not open, the unlock fails as before; a
// refused sign-in (a removed device) and other failures never open locally; a copy that does not reach the
// personal vault fails with the cause.
func TestOfflineUnlockRefusals(t *testing.T) {
	w, x := paired(t)
	x.app.Lock()
	w.net.signInErr = client.ErrUnauthenticated
	wantCode(t, x.b.Unlock(), CodeUnlockFailed)
	w.net.signInErr = errInjected
	wantCode(t, x.b.Unlock(), CodeUnknown)
	// The account log fetch fails for want of a server: local.
	w.net.signInErr = nil
	w.net.down = client.ErrUnavailable
	must(t, x.b.Unlock())
	if !status(t, x).LocalCopy {
		t.Fatal("not local")
	}
	x.app.Lock()
	w.net.down = nil
	w.net.signInErr = client.ErrUnavailable

	offline := x.syncFile(devicelayer.FileOffline)
	good, err := os.ReadFile(offline)
	must(t, err)
	must(t, os.WriteFile(offline, []byte{1, 2, 3}, 0o600))
	wantCode(t, x.b.Unlock(), CodeIntegrity)
	must(t, os.Remove(offline))
	wantCode(t, x.b.Unlock(), CodeUnavailable)
	must(t, os.WriteFile(offline, good, 0o600))

	// A copy of an older state: the personal vault does not validate against the state's head.
	w.net.signInErr = nil
	must(t, x.b.Unlock())
	ov, err := x.b.GetOverview()
	must(t, err)
	_, err = x.b.CreateItem(ov.Vaults[0].ID, ItemDraft{Type: "note", Title: "N"})
	must(t, err)
	x.app.Lock()
	newer, err := os.ReadFile(offline)
	must(t, err)
	must(t, os.WriteFile(offline, good, 0o600))
	w.net.signInErr = client.ErrUnavailable
	wantCode(t, x.b.Unlock(), CodeUnavailable)
	must(t, os.WriteFile(offline, newer, 0o600))
	must(t, x.b.Unlock())
	x.app.Lock()

	// The client state without the copy of the own branch, with one that does not replay, and one that does not open.
	stateFile := x.syncFile(sync.StateFile)
	raw, err := os.ReadFile(stateFile)
	must(t, err)
	st, sk := stateOf(t, x)
	edit := func(fn func(*sync.ClientState)) {
		c := *st
		fn(&c)
		b, err := sync.SealState(sk, &c)
		must(t, err)
		must(t, os.WriteFile(stateFile, b, 0o600))
	}
	edit(func(c *sync.ClientState) { c.AccountLog = nil })
	wantCode(t, x.b.Unlock(), CodeUnavailable)
	edit(func(c *sync.ClientState) { c.AccountLog = c.AccountLog[:1] })
	wantCode(t, x.b.Unlock(), CodeUnknown) // sync.ErrState
	must(t, os.WriteFile(stateFile, []byte{1}, 0o600))
	wantCode(t, x.b.Unlock(), CodeUnknown)
	must(t, os.WriteFile(stateFile, raw, 0o600))
	// A journal that does not decode, favourites that do not open.
	journal := filepath.Join(x.dir, devicelayer.FileJournal)
	must(t, os.WriteFile(journal, []byte{0xff}, 0o600))
	wantCode(t, x.b.Unlock(), CodeUnknown)
	must(t, os.Remove(journal))
	favorites := filepath.Join(x.dir, fileFavorites)
	must(t, os.WriteFile(favorites, []byte{1}, 0o600))
	wantCode(t, x.b.Unlock(), CodeUnknown) // sync.ErrState
	must(t, os.Remove(favorites))
	must(t, x.b.Unlock())
	// A local session whose server is still away: a sync attempt keeps it.
	x.app.mu.Lock()
	x.app.reconnectLocked(context.Background())
	local := x.app.s.local != nil
	x.app.mu.Unlock()
	if !local {
		t.Fatal("left the local session without a server")
	}
}

// TestForkUnlock (03 FR-4, 07 CS-13): a server that serves a branch of the account log without the device's
// acknowledged entry is a fork; the app opens read-only on its own branch and keeps it while the fork is served.
func TestForkUnlock(t *testing.T) {
	w, x := paired(t)
	before := titlesOf(t, x)
	acct := w.phone.acct()
	ctx := context.Background()
	raw, err := w.srv.Session(acct).GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	must(t, err)
	entries, err := logs.DecodeEntries(raw)
	must(t, err)
	l, err := logs.ReplayAccount(acct, entries)
	must(t, err)
	// A second copy of the phone writes another entry at the same position (individually valid).
	twin, err := account.Restore(l, w.phone.d.Saved(), account.Options{Platform: bytes.Repeat([]byte{7}, 32),
		Storage: logs.StorageSoftware, Name: "phone", Now: w.now})
	must(t, err)
	_, branch, err := twin.AddRecoveryCodes()
	must(t, err)
	_, codes, err := w.phone.d.AddRecoveryCodes()
	must(t, err)
	must(t, w.phone.eng.Publish(w.ctx, codes))
	_, err = x.b.SyncNow() // the app acknowledges the served entry
	must(t, err)
	x.app.Lock()
	forked := slices.Clone(raw)
	for _, e := range branch.Account {
		forked = append(forked, e.Encode())
	}
	w.net.logTamper = func(got [][]byte) [][]byte {
		if len(got) == 0 {
			return got
		}
		e, err := logs.Decode(got[0])
		if err != nil || e.Log.Kind != logs.KindAccount || e.Log.ID != acct || e.Seq != 0 {
			return got
		}
		return forked
	}
	must(t, x.b.Unlock())
	st := status(t, x)
	if !st.LocalCopy || st.State != "error" || st.Problem == nil || *st.Problem != "integrity" {
		t.Fatalf("status on a fork %+v", st)
	}
	if got := titlesOf(t, x); !slices.Equal(got, before) {
		t.Fatalf("items on the own branch %v", got)
	}
	st, err = x.b.SyncNow()
	must(t, err)
	if !st.LocalCopy || *st.Problem != "integrity" {
		t.Fatalf("status while the fork is served %+v", st)
	}
	w.net.logTamper = nil
	st, err = x.b.SyncNow()
	must(t, err)
	if st.LocalCopy || st.Problem != nil {
		t.Fatalf("status after the fork %+v", st)
	}
}
