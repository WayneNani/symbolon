package vaultapp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// second puts another account into the installation: a copy of the record of the own one whose key store entry is storeID.
func (x *desk) second(storeID string) string {
	x.w.t.Helper()
	id := logs.NewID().String()
	r, err := loadRecord(x.dir)
	must(x.w.t, err)
	r.StoreID = storeID
	x.app.dir = x.app.accountDir(id)
	must(x.w.t, x.app.createDirs())
	must(x.w.t, x.app.saveRecord(r))
	x.app.dir = x.dir
	return id
}

// TestRemoveAccount: another account goes with its key, also one whose record or key is damaged or gone, but not while its key
// cannot be deleted.
func TestRemoveAccount(t *testing.T) {
	_, x := paired(t)
	x.app.Lock()
	refused := errors.New("refused")
	for name, c := range map[string]struct {
		storeID string
		change  func(dir string)
		deletes int
		want    error
	}{
		"key":                 {"k", func(string) {}, 1, nil},
		"key gone":            {"k", func(string) { x.store.deleteErr = keystore.ErrNotFound }, 1, nil},
		"key kept":            {"k", func(string) { x.store.deleteErr = refused }, 1, refused},
		"no key":              {"", func(string) {}, 0, nil},
		"no key store":        {"k", func(string) { x.app.cfg.Store = nil }, 0, nil},
		"no key, no store":    {"", func(string) { x.app.cfg.Store = nil }, 0, nil},
		"damaged":             {"k", func(dir string) { must(t, os.WriteFile(filepath.Join(dir, fileDevice), []byte{1}, 0o600)) }, 0, nil},
		"files that stay":     {"", func(dir string) { must(t, os.Chmod(filepath.Dir(dir), 0o500)) }, 0, os.ErrPermission},
		"nothing of it there": {"", func(dir string) { must(t, os.RemoveAll(dir)) }, 0, errNoDevice},
	} {
		id := x.second(c.storeID)
		dir := x.app.accountDir(id)
		must(t, x.b.SwitchAccount(id))
		x.store.deletes = 0
		c.change(dir)
		err := x.app.removeAccount(t.Context(), id)
		x.app.cfg.Store, x.store.deleteErr = x.store, nil
		must(t, os.Chmod(filepath.Dir(dir), 0o700))
		if !errors.Is(err, c.want) || x.store.deletes != c.deletes {
			t.Errorf("%s: %v, %d keys deleted", name, err, x.store.deletes)
		}
		if gone := !fileExists(dir); c.want == nil && (!gone || x.app.dir != x.dir) {
			t.Errorf("%s: gone %v, now in %s", name, gone, x.app.dir)
		}
		if errors.Is(c.want, refused) && (!fileExists(dir) || x.app.dir != dir) {
			t.Errorf("%s: the account is gone, its key is not", name)
		}
		must(t, os.RemoveAll(dir))
		must(t, x.b.SwitchAccount(""))
	}
	must(t, x.b.Unlock())
}

// TestSwitchAccount: the lock screen changes only to an account whose record reads, and not while another one is set up; keys
// and events of the SSH agent stay with their account.
func TestSwitchAccount(t *testing.T) {
	_, x := paired(t)
	key, k := x.sshKeyItem("deploy")
	must(t, x.b.SetSshKey(key, SSHKeySettings{Load: loadAlways, OnDemand: true}))
	c := x.dial()
	x.app.Lock()
	x.store.cancel = true
	if <-c.sign(k) != 5 || c.identities() != 1 || len(x.app.agent.pending) != 1 {
		t.Fatal("setup: no key on demand and no event")
	}
	id, damaged := x.second("k"), x.second("k")
	must(t, x.b.SwitchAccount(id))
	if c.identities() != 0 || len(x.app.agent.pending) != 0 {
		t.Fatal("the agent of the account before goes on")
	}
	x.app.agent = nil // a phone has none
	record := filepath.Join(x.dir, fileDevice)
	own, err := os.ReadFile(record)
	must(t, err)
	for _, dir := range []string{x.dir, x.app.accountDir(damaged)} {
		must(t, os.WriteFile(filepath.Join(dir, fileDevice), []byte{1}, 0o600))
	}
	for _, to := range []string{"", damaged} {
		wantCode(t, codeOf(x.b.SwitchAccount(to)), CodeUnlockFailed)
	}
	if x.app.dir != x.app.accountDir(id) {
		t.Fatalf("now in %s", x.app.dir)
	}
	must(t, os.WriteFile(record, own, 0o600))
	setup, err := x.b.GetSetup()
	must(t, err)
	if len(setup.Accounts) != 2 || setup.Accounts[0].ID != "" || setup.Accounts[1].ID != id {
		t.Fatalf("a damaged account is offered: %+v", setup.Accounts)
	}

	must(t, os.Remove(record)) // the own account is new: pairing it or recovering it comes first
	must(t, x.b.SwitchAccount(""))
	x.store.cancel = false
	_, err = x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(t, err)
	wantCode(t, x.b.SwitchAccount(id), CodeInvalid)
	must(t, x.b.CancelPairing())
	_, err = x.b.StartRecovery(RecoveryRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(t, err)
	wantCode(t, x.b.SwitchAccount(id), CodeInvalid)
	must(t, x.b.CancelSetup())
	must(t, x.b.SwitchAccount(id))
}

// TestOpenEmergencyFails (12 EA-24): wherever the opening of the owner's account breaks off, either nothing is left of it, no key
// either, or the account is here and the next unlock goes on; the own account works in any case.
func TestOpenEmergencyFails(t *testing.T) {
	w, x, bob, id := released(t)
	for name, c := range map[string]struct{ fail, heal func() }{
		"no answer":    {func() { w.net.anonErr = errInjected }, func() { w.net.anonErr = nil }},
		"no RP ID":     {func() { w.net.rpErr = errInjected }, func() { w.net.rpErr = nil }},
		"no key store": {func() { x.store.createErr = errInjected }, func() { x.store.createErr = nil }},
	} {
		c.fail()
		wantCode(t, x.b.OpenEmergency(id, "bob", nil), CodeUnknown)
		c.heal()
		if fileExists(x.app.accountDir(bob.acct().String())) || x.app.dir != x.dir || len(x.store.secrets) != 1 || x.app.onboard != nil {
			t.Fatalf("%s: something is left", name)
		}
		if locked := x.app.LockState() == Locked; locked != (name != "no answer") {
			t.Fatalf("%s: locked %v", name, locked)
		}
		if x.app.LockState() == Locked {
			must(t, x.b.Unlock())
		}
	}
	for n := 1; ; n++ {
		w.net.failAt = w.net.calls + n
		err := x.b.OpenEmergency(id, "bob", nil)
		w.net.failAt = 0
		if err == nil {
			t.Fatalf("call %d: opened, though it failed", n)
		}
		if x.app.LockState() == Locked {
			must(t, x.b.Unlock())
		}
		if x.app.dir != x.dir { // from here on it is an unlock
			if acc, err := x.b.GetAccount(); err != nil || acc.Handle != "bob" {
				t.Fatalf("call %d: %+v %v", n, acc, err)
			}
			return
		}
		if fileExists(x.app.accountDir(bob.acct().String())) || len(x.store.secrets) != 1 {
			t.Fatalf("call %d: something is left, %d keys", n, len(x.store.secrets))
		}
		w.clock.advance(memserver.RecoveryWindow * time.Second)
		if x.app.LockState() == Locked {
			must(t, x.b.Unlock())
		}
	}
}
