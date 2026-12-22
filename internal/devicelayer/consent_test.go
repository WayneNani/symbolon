package devicelayer

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestConsent (05 SH-11): SyncShared leaves out a vault whose owner the user did not accept, Offers describes it, and
// after the acceptance it syncs; a vault that grants the account nothing is neither used nor offered.
func TestConsent(t *testing.T) {
	w := newWorld(t)
	e, err := sync.Open(sync.Config{Transport: w.tr, Store: w.estore, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: w.d, Holder: w.d.Authority(), Server: "https://vault.example.org", Now: w.clock, AskOwners: true})
	must(t, err)
	w.eng = e
	_, err = e.LoadKeyring(w.ctx, w.d)
	must(t, err)

	md, mout, err := account.Create(account.Options{Platform: platform(), Storage: logs.StorageSoftware, Name: "m",
		Now: w.clock})
	must(t, err)
	me, err := sync.Open(sync.Config{Transport: w.srv.Session(md.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x19}, 32), Account: md, Holder: md.Authority(), Server: "https://vault.example.org",
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.clock})
	must(t, err)
	must(t, me.Publish(w.ctx, mout))
	_, err = me.LoadKeyring(w.ctx, md)
	must(t, err)
	acct := w.d.Log().Account()
	vault := func(org *logs.ID, grant bool) logs.ID {
		v, err := me.CreateVault(w.ctx, md, logs.VaultShared, org)
		must(t, err)
		w.srv.SetRole(v, acct, "write")
		if grant {
			must(t, me.Grant(w.ctx, md, v, []sync.Share{{Account: acct, Role: logs.RoleWrite}}))
		}
		return v
	}
	ref, err := me.CreateOrg(w.ctx, md)
	must(t, err)
	granted, bare, ofOrg, gone := vault(nil, true), vault(nil, false), vault(&ref.Org, false), logs.NewID()

	s := w.session()
	for _, v := range []logs.ID{granted, bare, ofOrg} {
		if ok, err := s.SyncShared(w.ctx, v); ok || !errors.Is(err, sync.ErrNotAccepted) {
			t.Fatalf("%v %v", ok, err)
		}
	}
	offers := s.Offers(w.ctx, []logs.ID{granted, bare, ofOrg, gone})
	if len(offers) != 3 {
		t.Fatalf("offers %+v", offers)
	}
	if o := offers[0]; o.Vault != granted || o.Role != logs.RoleWrite || *o.Owner.Account != md.Log().Ref() || o.Err != nil {
		t.Fatalf("offer %+v", o)
	}
	if o := offers[1]; o.Vault != ofOrg || *o.Owner.Org != ref || o.Err != nil {
		t.Fatalf("offer %+v", o)
	}
	if o := offers[2]; o.Vault != gone || o.Err == nil {
		t.Fatalf("offer %+v", o)
	}
	_, err = e.AcceptOwner(w.ctx, *offers[0].Owner.Account)
	must(t, err)
	if ok, err := s.SyncShared(w.ctx, granted); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.SyncShared(w.ctx, bare); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	w.tr.fail["GetHeads"] = errors.New("boom")
	if ok, err := s.SyncShared(w.ctx, granted); ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
}
