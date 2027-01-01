package mobile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// stranger is another account that shares a vault with the laptop's account; the laptop never accepted it.
func (w *world) stranger() (*device, logs.ID) {
	t, ctx := w.t, w.ctx
	t.Helper()
	d, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{9}, 32),
		Storage: logs.StorageSoftware, Name: "server", Now: w.now})
	must(t, err)
	eng, err := sync.Open(sync.Config{Transport: w.srv.Session(d.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x18}, 32), Account: d, Holder: d.Authority(), Server: origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.now})
	must(t, err)
	must(t, eng.Publish(ctx, out))
	_, err = eng.LoadKeyring(ctx, d)
	must(t, err)
	o := &device{w: w, d: d, eng: eng}
	v, err := eng.CreateVault(ctx, d, logs.VaultShared, nil)
	must(t, err)
	o.putIn(v, &items.Plain{Type: items.TypeNote, Title: "Persönlich", Tags: []string{"symbolon:vault-name"}},
		login("Bank", "https://bank.example", "alice", "12345"))
	me := w.laptop.d.Log().Account()
	w.srv.SetRole(v, me, memserver.RoleWrite)
	must(t, eng.Grant(ctx, d, v, []sync.Share{{Account: me, Role: logs.RoleWrite}}))
	return o, v
}

// TestWaitingVaults (05 SH-11, OI-327): Android's autofill and lists have nothing of a vault whose owner the user did not
// accept; the app shows it apart, and the acceptance makes it a vault like any other.
func TestWaitingVaults(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	o, v := w.stranger()
	_, err := p.app.SyncNow()
	must(t, err)
	seen := func() (candidates, listed int) {
		t.Helper()
		cs, err := read[[]vaultapp.AutofillCandidate](p.app.AutofillCandidates("https://bank.example", ""))
		must(t, err)
		l, err := read[[]vaultapp.ItemSummary](p.app.ListItems("all", "", "bank", ""))
		must(t, err)
		return len(cs), len(l)
	}
	if c, l := seen(); c != 0 || l != 0 {
		t.Fatalf("%d candidates, %d listed", c, l)
	}
	ov, err := read[vaultapp.Overview](p.app.Overview())
	must(t, err)
	if ov.Waiting != 1 || ov.MoreWaiting || len(ov.Vaults) != 1 {
		t.Fatalf("%+v", ov)
	}
	ws, err := read[vaultapp.WaitingVaults](p.app.WaitingVaults(""))
	must(t, err)
	if len(ws.Vaults) != 1 || ws.Next != nil {
		t.Fatalf("%+v", ws)
	}
	if g := ws.Vaults[0]; g.ID != v.String() || g.Kind != "account" || g.OwnerID != o.d.Log().Account().String() ||
		g.SafetyNumber == "" || g.Role != "write" || g.OwnerName != "" || g.Problem != nil {
		t.Fatalf("%+v", g)
	}
	wantCode(t, p.app.AcceptVaultOwner(v.String(), ""), vaultapp.CodeInvalid)
	must(t, p.app.AcceptVaultOwner(v.String(), "bank"))
	if c, l := seen(); c != 1 || l != 1 {
		t.Fatalf("accepted: %d candidates, %d listed", c, l)
	}
	p.app.Lock()
	_, err = p.app.WaitingVaults("")
	wantCode(t, err, vaultapp.CodeLocked)
}

// TestNewState (07 CS-23, OI-326): a lost client state is a code of its own; after the user's choice the device is
// unconfirmed until another device confirms it.
func TestNewState(t *testing.T) {
	w := newWorld(t)
	p := w.phone()
	p.pair()
	p.app.Lock()
	wantCode(t, p.app.StartNewState(), vaultapp.CodeInvalid)
	must(t, os.Remove(filepath.Join(p.dir, "sync", sync.StateFile)))
	wantCode(t, p.app.Unlock(), vaultapp.CodeStateMissing)
	must(t, p.app.StartNewState())
	must(t, p.app.Unlock())
	device := func() string {
		t.Helper()
		st, err := read[vaultapp.SyncStatus](p.app.SyncStatus())
		must(t, err)
		return st.Device
	}
	if d := device(); d != "unconfirmed" {
		t.Fatal(d)
	}
	_, err := p.app.StartConfirmation()
	must(t, err)
	must(t, p.app.CancelConfirmation())
	wantCode(t, p.app.AwaitConfirmation(), vaultapp.CodeNotFound)
	code, err := p.app.StartConfirmation()
	must(t, err)
	w.clock.mu.Lock()
	w.clock.onSleep = func() {
		_, err := w.laptop.eng.SyncAccount(w.ctx)
		must(t, err)
		must(t, w.laptop.eng.ApproveConfirmation(w.ctx, w.laptop.d, code, func(*account.ConfirmRequest) bool { return true }))
	}
	w.clock.mu.Unlock()
	must(t, p.app.AwaitConfirmation())
	if d := device(); d != "confirmed" {
		t.Fatal(d)
	}
}
