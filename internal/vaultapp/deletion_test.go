package vaultapp

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// TestDeleteAccount (05 §15.1 AD-1, AD-8; OI-75): the app deletes the account only with the typed handle; after the
// server confirmed it locks, removes its files and the platform secret and is set up anew.
func TestDeleteAccount(t *testing.T) {
	w, x := paired(t)
	info, err := x.b.GetAccount()
	must(t, err)
	if info.Handle != handle || info.Server != origin || info.Device != "laptop" {
		t.Fatalf("account %+v", info)
	}
	_, err = x.b.DeleteAccount("mallory")
	wantCode(t, err, CodeInvalid)
	w.net.failAt, w.net.calls = 1, 0
	_, err = x.b.DeleteAccount(handle)
	wantCode(t, err, CodeUnknown)
	w.net.failAt = 0
	storeID := x.app.s.rec.StoreID
	res, err := x.b.DeleteAccount(handle)
	must(t, err)
	if !res.Deleted || !res.LocalRemoved || len(res.Blockers) != 0 {
		t.Fatalf("result %+v", res)
	}
	if !w.srv.Deleted(w.phone.acct()) {
		t.Fatal("the server kept the account")
	}
	if x.app.LockState() != Locked || x.locks[len(x.locks)-1] != Locked {
		t.Fatalf("lock state %s, events %v", x.app.LockState(), x.locks)
	}
	if _, ok := x.store.secrets[storeID]; ok {
		t.Fatal("the platform secret stays")
	}
	st, err := x.b.GetSetup()
	must(t, err)
	if st.Kind != "new" {
		t.Fatalf("setup %+v", st)
	}
	left, err := os.ReadDir(x.dir)
	must(t, err)
	if len(left) != 0 {
		t.Fatalf("files left: %v", left)
	}
	_, err = x.b.GetAccount()
	wantCode(t, err, CodeLocked)
	_, err = x.b.DeleteAccount(handle)
	wantCode(t, err, CodeLocked)
}

// TestDeleteAccountTooEarly (AD-1): a device added less than 7 days ago gets the time from which it may delete the
// account; nothing is deleted.
func TestDeleteAccountTooEarly(t *testing.T) {
	w, x := paired(t)
	from := w.clock.Now().Add(5 * 24 * time.Hour)
	w.net.deletionErr = &client.DeletionWaitError{From: from}
	res, err := x.b.DeleteAccount(handle)
	must(t, err)
	if res.Deleted || res.Blockers == nil || res.AllowedFrom == nil || *res.AllowedFrom != iso(from) ||
		w.srv.Deleted(w.phone.acct()) || x.app.LockState() != Unlocked {
		t.Fatalf("result %+v", res)
	}
}

// TestDeleteAccountBlocked (AD-4): while the account is the only admin of a vault with other members, the server
// refuses and the app names the vault; nothing is deleted.
func TestDeleteAccountBlocked(t *testing.T) {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	bob := w.account("bob", "bob-phone")
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	inv, err := ph.eng.Invite(ctx, ref.Org)
	must(t, err)
	must(t, bob.eng.JoinOrg(ctx, inv))
	_, err = ph.eng.SyncOrg(ctx, ref.Org)
	must(t, err)
	must(t, ph.eng.AddMember(ctx, ph.d, ref.Org, bob.acct()))
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, nil)
	must(t, err)
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Familie", Tags: []string{devicelayer.TagVaultName}})
	must(t, ph.eng.Grant(ctx, ph.d, v, []sync.Share{{Account: bob.acct(), Role: logs.RoleRead}}))
	ph.record(devicelayer.TagOrg, "Team", devicelayer.LabelOrg, ref.Org.String())
	x := w.desk()
	x.pair()
	res, err := x.b.DeleteAccount(handle)
	must(t, err)
	if res.Deleted || len(res.Blockers) != 2 {
		t.Fatalf("result %+v", res)
	}
	kinds := map[string]DeletionBlocker{}
	for _, b := range res.Blockers {
		kinds[b.Kind] = b
	}
	if kinds["vault"].Name != "Familie" || kinds["vault"].Members != 1 || kinds["org"].Name != "Team" {
		t.Fatalf("blockers %+v", res.Blockers)
	}
	if w.srv.Deleted(ph.acct()) || x.app.LockState() != Unlocked {
		t.Fatal("deleted although blocked")
	}
	// Names the app does not know are shown by their ids.
	x.app.s.vaults = x.app.s.vaults[:1]
	if n := derefName(x.app.s.vaultName(v), v); n != v.String()[:8] {
		t.Fatalf("name %q", n)
	}
	if n := x.app.s.orgName(logs.NewID()); len(n) != 8 {
		t.Fatalf("name %q", n)
	}
}

// TestDeleteAccountLocalLeft: the account is deleted, but the local data or the platform secret could not be removed;
// an unconfirmed device may not delete.
func TestDeleteAccountLocalLeft(t *testing.T) {
	_, x := paired(t)
	unconfirm(t, x)
	_, err := x.b.DeleteAccount(handle)
	wantCode(t, err, CodeInvalid)
	must(t, x.b.Lock())
	must(t, x.b.Unlock())
	x.store.deleteErr = errInjected
	res, err := x.b.DeleteAccount(handle)
	must(t, err)
	if !res.Deleted || res.LocalRemoved {
		t.Fatalf("result %+v", res)
	}
	// Without a key store (unlocked with the security key) the secret cannot be removed either.
	_, y := paired(t)
	y.app.cfg.Store = nil
	res, err = y.b.DeleteAccount(handle)
	must(t, err)
	if !res.Deleted || res.LocalRemoved {
		t.Fatalf("result %+v", res)
	}
	if _, err := os.Stat(filepath.Join(y.dir, fileDevice)); !os.IsNotExist(err) {
		t.Fatal("the device record stays")
	}
}
