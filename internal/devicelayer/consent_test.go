package devicelayer

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// owner is another account at the same server.
type owner struct {
	t *testing.T
	w *world
	d *account.Device
	e *sync.Engine
}

func newOwner(t *testing.T, w *world) *owner {
	t.Helper()
	d, out, err := account.Create(account.Options{Platform: platform(), Storage: logs.StorageSoftware, Name: "m",
		Now: w.clock})
	must(t, err)
	e, err := sync.Open(sync.Config{Transport: w.srv.Session(d.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x19}, 32), Account: d, Holder: d.Authority(), Server: "https://vault.example.org",
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.clock})
	must(t, err)
	must(t, e.Publish(w.ctx, out))
	_, err = e.LoadKeyring(w.ctx, d)
	must(t, err)
	return &owner{t: t, w: w, d: d, e: e}
}

// vault creates a vault of the owner that the server lists for the world's account; grant shares it for real.
func (o *owner) vault(grant bool) logs.ID {
	o.t.Helper()
	acct := o.w.d.Log().Account()
	v, err := o.e.CreateVault(o.w.ctx, o.d, logs.VaultShared, nil)
	must(o.t, err)
	o.w.srv.SetRole(v, acct, "write")
	if grant {
		must(o.t, o.e.Grant(o.w.ctx, o.d, v, []sync.Share{{Account: acct, Role: logs.RoleWrite}}))
	}
	return v
}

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

	x := newOwner(t, w)
	md, me, acct := x.d, x.e, w.d.Log().Account()
	vault := func(org *logs.ID, grant bool) logs.ID {
		if org == nil {
			return x.vault(grant)
		}
		v, err := me.CreateVault(w.ctx, md, logs.VaultShared, org)
		must(t, err)
		w.srv.SetRole(v, acct, "write")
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
	page := s.Offers(w.ctx, []logs.ID{granted, bare, ofOrg, gone}, logs.ID{}, 4)
	if len(page.Offers) != 3 || page.Next != nil || !slices.IsSortedFunc(page.Offers, func(a, b Offer) int {
		return bytes.Compare(a.Vault[:], b.Vault[:])
	}) {
		t.Fatalf("offers %+v", page)
	}
	offers := map[logs.ID]Offer{}
	for _, o := range page.Offers {
		offers[o.Vault] = o
	}
	if o := offers[granted]; o.Vault != granted || o.Role != logs.RoleWrite || *o.Owner.Account != md.Log().Ref() || o.Err != nil {
		t.Fatalf("offer %+v", o)
	}
	if o := offers[ofOrg]; o.Vault != ofOrg || *o.Owner.Org != ref || o.Err != nil {
		t.Fatalf("offer %+v", o)
	}
	if o := offers[gone]; o.Vault != gone || o.Err == nil {
		t.Fatalf("offer %+v", o)
	}
	_, err = e.AcceptOwner(w.ctx, *offers[granted].Owner.Account)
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

// TestOfferPages (05 SH-11): vaults that grant the account nothing do not push a real offer out of a page, a page asks
// about a bounded number of vaults, and the next one goes on after it.
func TestOfferPages(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	x := newOwner(t, w)
	var vaults, granted []logs.ID
	for i := range 7 {
		v := x.vault(i >= 5)
		vaults = append(vaults, v)
		if i >= 5 {
			granted = append(granted, v)
		}
	}
	slices.SortFunc(granted, func(a, b logs.ID) int { return bytes.Compare(a[:], b[:]) })
	collect := func(limit int) (got []logs.ID, pages int) {
		var after logs.ID
		for {
			p := s.Offers(w.ctx, vaults, after, limit)
			pages++
			if len(p.Offers) > limit {
				t.Fatalf("%d offers on a page of %d", len(p.Offers), limit)
			}
			for _, o := range p.Offers {
				got = append(got, o.Vault)
			}
			if p.Next == nil {
				return got, pages
			}
			after = *p.Next
		}
	}
	if got, pages := collect(7); !slices.Equal(got, granted) || pages != 1 {
		t.Fatalf("%v in %d pages, want %v", got, pages, granted)
	}
	if got, _ := collect(1); !slices.Equal(got, granted) {
		t.Fatalf("one by one: %v, want %v", got, granted)
	}
	offerScan = 3
	defer func() { offerScan = 200 }()
	if got, pages := collect(7); !slices.Equal(got, granted) || pages != 3 {
		t.Fatalf("%v in %d pages, want %v in 3", got, pages, granted)
	}
}
