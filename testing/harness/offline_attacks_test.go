package harness_test

// Offline unlock of the apps (07 CS-18, CS-19; OI-74): a device that cannot reach the server opens read-only on what
// it already validated. The copy is kept from the server's answers, so the server shapes what goes into it: the
// test checks that only what the persisted state vouches for is kept, that nothing reaches the server while the
// device runs on the copy, and that a server that comes back with older state is detected as before. In depth:
// internal/devicelayer (TestOfflineCopy*) and internal/vaultapp (TestOfflineUnlock*, TestForkUnlock).

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/testing/harness"
)

var offlineKey = bytes.Repeat([]byte{0x17}, 32) // the fixture's K_state

// openEngine opens an engine of the device over a transport and store, as a new app session does, with its
// identity and keyring loaded.
func openEngine(t *testing.T, x *device, tr sync.Transport, store sync.Store) (*sync.Engine, error) {
	t.Helper()
	e, err := sync.Open(sync.Config{Transport: tr, Store: store, StateKey: offlineKey, Account: x.d,
		Holder: x.d.Authority(), Server: origin, Joined: sync.JoinedPairing, Status: sync.StatusConfirmed,
		Now: func() uint64 { return x.n.clock }})
	noErr(t, err)
	if _, err := e.SyncAccount(x.n.ctx); err != nil {
		return e, err
	}
	if err := e.LoadIdentity(x.n.ctx, x.d); err != nil {
		return e, err
	}
	if _, err := e.LoadKeyring(x.n.ctx, x.d); err != nil {
		return e, err
	}
	_, err = e.Sync(x.n.ctx)
	return e, err
}

// itemTitles are the titles of the personal vault as an engine holds them.
func itemTitles(t *testing.T, e *sync.Engine, vault logs.ID) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, tr := range e.VaultState(vault).Triples() {
		rev, err := e.Open(vault, logs.ID(tr.Item))
		noErr(t, err)
		p, err := rev.Plain()
		noErr(t, err)
		out[p.Title] = true
	}
	return out
}

// opened decodes a stored state of the device (nil: the one stored now).
func opened(t *testing.T, x *device, raw []byte) *sync.ClientState {
	t.Helper()
	if raw == nil {
		var err error
		raw, err = x.store.Load(sync.StateFile)
		noErr(t, err)
	}
	st, err := sync.OpenState(offlineKey, x.d.Authority(), raw)
	noErr(t, err)
	return st
}

func TestRule_CS19_OfflineReadOnly(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), loginItem("a"))
	files := sync.NewMemStore()
	c := devicelayer.NewOfflineCopy(files, offlineKey, y.d.Authority())
	e, err := openEngine(t, y, c.Transport(y.transport()), c.Store(y.store))
	noErr(t, err)
	c.Flush()
	if !itemTitles(t, e, y.vault)["a"] {
		t.Fatal("the online session does not show a")
	}
	copied, _ := files.Load(devicelayer.FileOffline)

	// While the copy is recorded, the server rolls the vault back and serves another branch of the account log:
	// rejected, and nothing of it enters the copy.
	x.write(logs.NewID(), loginItem("b"))
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetHeads}, n.back, 3))
	_, err = openEngine(t, y, c.Transport(y.transport()), c.Store(y.store))
	wantAny(t, "rollback while recording", err, sync.ErrRollback, items.ErrRollback)
	c.Flush()
	if now, _ := files.Load(devicelayer.FileOffline); !bytes.Equal(now, copied) {
		t.Fatal("a rejected answer changed the offline copy")
	}
	n.srv.Reset()

	// The server is unreachable: the copy opens read-only with exactly the validated items; no call reaches the
	// server, nothing is written to the state.
	state, _ := y.store.Load(sync.StateFile)
	start := len(n.srv.Calls())
	r, err := devicelayer.LoadOffline(files, offlineKey, y.d.Authority())
	noErr(t, err)
	off, err := openEngine(t, y, r, devicelayer.ReadOnly(y.store))
	noErr(t, err)
	titles := itemTitles(t, off, y.vault)
	if !titles["a"] || titles["b"] {
		t.Fatalf("offline items %v: want the validated a, not b", titles)
	}
	s := func() *items.Sealed {
		pos, epoch := off.Position(y.vault)
		tk, err := off.Keys().TK(items.ID(y.vault), epoch)
		noErr(t, err)
		sealed, err := items.Seal(off.VaultState(y.vault).NextRevisionKey(items.ID(logs.NewID())), tk, y.d.Identity(),
			items.SealParams{Epoch: epoch, VaultLog: pos, Author: off.Author()}, loginItem("offline"))
		noErr(t, err)
		return sealed
	}()
	step, err := off.NextHead(y.vault, y.d.Identity(), []*items.Sealed{s})
	noErr(t, err)
	if _, err := off.WriteHead(n.ctx, y.vault, step, []*items.Sealed{s}); !errors.Is(err, devicelayer.ErrOffline) {
		t.Fatalf("an offline write: %v", err)
	}
	for _, call := range n.srv.Calls()[start:] {
		if call.Client == "phone" {
			t.Fatalf("the offline device called %s", call.Op)
		}
	}
	if now, _ := y.store.Load(sync.StateFile); !bytes.Equal(now, state) {
		t.Fatal("the offline device wrote its state")
	}

	// The server comes back with an older head or an older account log: detected as at every online unlock.
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetHeads}, n.back, 3))
	_, err = openEngine(t, y, y.transport(), y.store)
	wantAny(t, "older head after offline", err, sync.ErrRollback, items.ErrRollback)
	n.srv.Reset()
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"phone"}, Op: harness.OpGetLog, Kind: logs.KindAccount},
		n.back, n.back.Writes()))
	st := e.State()
	_, _, err = devicelayer.AccountLog(n.ctx, y.transport(), n.acct(y.d), st, false, nil)
	wantAny(t, "older account log after offline", err, sync.ErrRollback)
	// Every save bumps the state counter (the account sync before the rejected vault); nothing else moved.
	before, after := opened(t, y, state), opened(t, y, nil)
	before.Counter, after.Counter = 0, 0
	unchanged(t, "a server back with older state", before, after)
	// Honest again: online, with b.
	n.srv.Reset()
	back, err := openEngine(t, y, y.transport(), y.store)
	noErr(t, err)
	if !itemTitles(t, back, y.vault)["b"] {
		t.Fatal("b missing after the server came back")
	}
}
