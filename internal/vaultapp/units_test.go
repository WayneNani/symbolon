package vaultapp

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/health"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func TestInvariantPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	invariant(errInjected)
}

func TestVaultOfUnknownVaultPanics(t *testing.T) {
	_, x := paired(t)
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	x.app.s.vaultOf(&entry{key: key{vault: logs.NewID()}})
}

func TestFindingsBadgesAndCategories(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	var e *entry
	for _, v := range s.entries {
		e = v
	}
	k := e.key
	for _, f := range []health.Finding{
		{Exposed: 3, Reused: 2, Old: true, AgeDays: 400},
		{Weak: true, Bits: 12, TOTP: true, Passkey: true},
		{},
	} {
		f.Vault, f.Item, f.Title = items.ID(k.vault), items.ID(k.item), "t"
		s.findings = map[key]*health.Finding{k: &f}
		s.report = &health.Report{Findings: []health.Finding{f}, Passwords: 1}
		b := s.badges(e)
		r := s.securityReport(context.Background())
		cats := categories(&f)
		want := 0
		for _, c := range []bool{f.Exposed > 0, f.Reused > 0, f.Weak, f.Old, f.TOTP, f.Passkey} {
			if c {
				want++
			}
		}
		if len(cats) != want || len(r.Findings) != want {
			t.Fatalf("finding %+v: categories %v report %v", f, cats, r.Findings)
		}
		if f.Exposed > 0 && (!slices.Contains(b, "exposed") || r.Exposed != 1) {
			t.Fatalf("exposed: %v %+v", b, r)
		}
		if f.Old && !slices.Contains(b, "old") {
			t.Fatalf("old: %v", b)
		}
	}
}

func TestDeviceViews(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	yes, no := true, false
	for _, c := range []struct {
		a          logs.Authority
		kind, stor string
	}{
		{logs.Authority{AuthorityRecord: logs.AuthorityRecord{Kind: logs.AuthorityPasskey}}, "security-key", "prf-device-bound"},
		{logs.Authority{AuthorityRecord: logs.AuthorityRecord{Kind: logs.AuthorityPasskey, Synced: &no}}, "security-key", "prf-device-bound"},
		{logs.Authority{AuthorityRecord: logs.AuthorityRecord{Kind: logs.AuthorityPasskey, Synced: &yes}}, "synced-passkey", "prf-synced"},
		{logs.Authority{AuthorityRecord: logs.AuthorityRecord{Kind: logs.AuthorityDevice, Storage: logs.StorageHardware}}, "desktop", "tpm"},
	} {
		c.a.ID = logs.NewID()
		c.a.Name = []byte("not a name ciphertext")
		v := s.deviceView(&c.a)
		if v.Kind != c.kind || v.KeyStorage != c.stor || v.Name != c.a.ID.String()[:8] {
			t.Fatalf("%+v: %+v", c.a, v)
		}
	}
}

func TestFavoritesFile(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	// Two favourites in one vault and equal titles: the sort compares the item ids.
	for range 2 {
		w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Gleich"})
	}
	_, err := x.b.SyncNow()
	must(t, err)
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "gleich"})
	must(t, err)
	if len(list) != 2 {
		t.Fatalf("list %d", len(list))
	}
	for _, it := range list {
		must(t, x.b.SetFavorite(it.ID, true))
	}
	must(t, x.b.SetFavorite(list[0].ID, false))
	must(t, x.b.SetFavorite(list[0].ID, true))
	s := x.app.s
	fav := filepath.Join(x.dir, "favorites")
	seal := func(v any) {
		b, err := cbor.Marshal(v)
		must(t, err)
		ct, err := crypto.CAEADSeal(s.sk, "client-state", s.favoritesAD(), b)
		must(t, err)
		must(t, os.WriteFile(fav, ct, 0o600))
	}
	seal("not a list")
	wantErr(t, s.loadFavorites(), sync.ErrState)
	seal(make([][2]logs.ID, maxFavorites+1))
	wantErr(t, s.loadFavorites(), sync.ErrState)
	must(t, os.Remove(fav))
	must(t, os.Mkdir(fav, 0o700))
	if err := s.loadFavorites(); err == nil {
		t.Fatal("a directory read as favourites")
	}
	must(t, os.Remove(fav))
	// The limit of favourites.
	for i := len(s.favorites); i < maxFavorites; i++ {
		s.favorites[key{item: logs.NewID()}] = true
	}
	wantCode(t, x.b.SetFavorite(list[0].ID, true), CodeInvalid)
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if err == nil || !containsErr(err, want) {
		t.Fatalf("want %v, got %v", want, err)
	}
}

func containsErr(err, want error) bool {
	for e := err; e != nil; {
		if e == want {
			return true
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}

func TestListedButNotGranted(t *testing.T) {
	f := newFamily(t)
	// The server lists bob's private vault for alice, but its log does not grant her: it is not shown.
	v, err := f.bob.eng.CreateVault(f.ctx, f.bob.d, logs.VaultShared, nil)
	must(t, err)
	_, err = f.bob.eng.SyncVault(f.ctx, v)
	must(t, err)
	f.srv.SetRole(v, f.phone.acct(), "read")
	x := f.desk()
	x.pair()
	ov, err := x.b.GetOverview()
	must(t, err)
	for _, vs := range ov.Vaults {
		if vs.ID == v.String() {
			t.Fatal("ungranted vault shown")
		}
	}
	// A removed device shows up as removed in the security report of another device.
	y := f.desk()
	y.pair()
	ph := f.phone
	_, err = ph.eng.SyncAccount(f.ctx)
	must(t, err)
	_, err = ph.eng.SyncVault(f.ctx, ph.personal())
	must(t, err)
	out, err := ph.d.RemoveAndRotate(logs.ReasonRemoval, ph.eng.VaultLog(ph.personal()), deviceAuthority(y))
	must(t, err)
	must(t, ph.eng.Publish(f.ctx, out))
	x.app.Lock()
	must(t, x.b.Unlock())
	r, err := x.b.GetSecurityReport()
	must(t, err)
	if len(r.Devices) != 2 {
		t.Fatalf("devices %+v", r.Devices)
	}
}

func TestPairingSignInFails(t *testing.T) {
	w := newWorld(t)
	x := w.desk()
	code, err := x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(t, err)
	w.clock.onSleep = func() {
		w.clock.onSleep = nil
		must(t, w.phone.approve(code.Code))
		w.net.signInErr = errInjected
	}
	wantCode(t, x.b.AwaitPairing(), CodeUnknown)
	w.net.signInErr = nil
	if len(x.store.secrets) != 0 {
		t.Fatal("the failed pairing kept its platform secret")
	}
	// The state file is missing at unlock: nothing to compare against yet.
	_, y := paired(t)
	y.app.Lock()
	must(t, os.Remove(filepath.Join(y.dir, "sync", "state")))
	must(t, y.b.Unlock())
}
