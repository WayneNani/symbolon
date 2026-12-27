package devicelayer

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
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
		Account: w.d, Holder: w.d.Authority(), Server: "https://vault.example.org", Now: w.clock})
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

// contacts are the contact records of the personal vault as the server's copy has them.
func (w *world) contacts() map[string]logs.AccountRef {
	w.t.Helper()
	out := map[string]logs.AccountRef{}
	for _, p := range w.plains(w.personal()) {
		for _, c := range Contacts([]*items.Plain{p}) {
			out[p.Title] = c
		}
	}
	return out
}

// plains are the items of a vault as the server's copy has them.
func (w *world) plains(v logs.ID) []*items.Plain {
	w.t.Helper()
	_, err := w.eng.SyncVault(w.ctx, v)
	must(w.t, err)
	var out []*items.Plain
	for _, tr := range w.eng.VaultState(v).Triples() {
		rev, err := w.eng.Open(v, logs.ID(tr.Item))
		must(w.t, err)
		p, err := rev.Plain()
		must(w.t, err)
		out = append(out, p)
	}
	return out
}

// TestAcceptOwner (05 SH-11): an acceptance counts for the owner that was shown, and reaches the record before the pin.
func TestAcceptOwner(t *testing.T) {
	w := newWorld(t)
	s, m := w.session(), newOwner(t, w)
	v, ref := m.vault(true), m.d.Log().Ref()
	other := ref
	other.Genesis[0]++
	if err := s.AcceptOwner(w.ctx, v, other, "mal"); !errors.Is(err, crypto.ErrKeyChanged) {
		t.Fatal(err)
	}
	org, err := m.e.CreateOrg(w.ctx, m.d)
	must(t, err)
	ofOrg, err := m.e.CreateVault(w.ctx, m.d, logs.VaultShared, &org.Org)
	must(t, err)
	w.srv.SetRole(ofOrg, w.d.Log().Account(), "write")
	if err := s.AcceptOwner(w.ctx, ofOrg, ref, "mal"); !errors.Is(err, crypto.ErrKeyChanged) {
		t.Fatal(err)
	}
	if err := s.AcceptOwner(w.ctx, logs.NewID(), ref, "mal"); err == nil {
		t.Fatal("accepted the owner of an unknown vault")
	}
	accepted := func() bool { p, _ := w.eng.Pin(ref.Account); return p.State == sync.PinTOFU }
	refused := errors.New("unconfirmed")
	s.Writable = func() error { return refused }
	if err := s.AcceptOwner(w.ctx, v, ref, "mal"); !errors.Is(err, refused) || accepted() {
		t.Fatalf("%v, accepted %v", err, accepted())
	}
	if got := w.contacts(); len(got) != 0 {
		t.Fatalf("records %v", got)
	}
	s = w.session()
	must(t, s.AcceptOwner(w.ctx, v, ref, "mal"))
	if got := w.contacts(); !accepted() || got["mal"] != ref {
		t.Fatalf("accepted %v, records %v", accepted(), got)
	}
}

// TestRecordContact (05 SH-11, 02 PN-3): every record of the account gets the accepted genesis and keeps its name, also
// one without a genesis; a record that is right is not written again, and only a name makes a new one.
func TestRecordContact(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	c := logs.AccountRef{Account: logs.NewID(), Genesis: crypto.Kid{1}}
	must(t, s.RecordContact(w.ctx, "", c))
	if got := w.contacts(); len(got) != 0 {
		t.Fatalf("records %v", got)
	}
	must(t, s.RecordContact(w.ctx, "bob", c))
	put := func(p *items.Plain) {
		must(t, s.WriteItem(w.ctx, w.personal(), logs.NewID(), true, func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
			return p, nil
		}))
	}
	put(NewRecord(TagContact, "bare", map[string]string{LabelAccount: c.Account.String()}))
	carol := logs.AccountRef{Account: logs.NewID(), Genesis: crypto.Kid{9}}
	put(NewContact("carol", carol))
	c.Genesis = crypto.Kid{2}
	must(t, s.RecordContact(w.ctx, "ignored", c))
	want := map[string]logs.AccountRef{"bob": c, "bare": c, "carol": carol}
	if got := w.contacts(); !maps.Equal(got, want) {
		t.Fatalf("records %v, want %v", got, want)
	}
	seq := headSeq(w, w.personal())
	must(t, s.RecordContact(w.ctx, "ignored", c))
	if got := headSeq(w, w.personal()); got != seq {
		t.Fatalf("head %d after %d: a right record was written again", got, seq)
	}
	w.tr.fail["PutHead"] = errors.New("boom")
	c.Genesis = crypto.Kid{3}
	if err := s.RecordContact(w.ctx, "", c); err == nil {
		t.Fatal("a failed write is no error")
	}
}
