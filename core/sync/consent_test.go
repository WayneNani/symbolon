package sync_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// restarted reopens the device and loads its keys.
func (x *dev) restarted() *dev {
	x.reopen()
	_, err := x.e.LoadKeyring(x.w.ctx, x.d)
	ok(x.w.t, err)
	return x
}

// foreign lets an account that x never accepted share a vault with one item with x, as a server that works with this
// account can arrange it.
func (x *dev) foreign(name string) (*dev, logs.ID) {
	x.w.t.Helper()
	m := x.w.create(name)
	v := m.sharedVault(x.w.t)
	x.w.srv.SetRole(v, acct(x), "write")
	m.grant(x.w.t, v, logs.RoleWrite, x)
	return m, v
}

// holds reports whether a state names a vault or an account anywhere (07 CS-22: a vault that waits takes no room).
func holds(st *sync.ClientState, vault, owner logs.ID) bool {
	for _, h := range st.Logs.Vaults {
		if h.ID == vault {
			return true
		}
	}
	for _, h := range st.Heads {
		if h.Vault == vault {
			return true
		}
	}
	for _, c := range st.Copies {
		if c.Log.ID == vault || c.Log.ID == owner {
			return true
		}
	}
	for _, p := range st.Peers {
		if p.Account.Account == owner {
			return true
		}
	}
	return false
}

// TestForeignVault (05 SH-11): the vault of an account that the user did not accept is not used, takes no room in the
// state and does not disturb the others; after the acceptance of the owner it is a vault like any other.
func TestForeignVault(t *testing.T) {
	w := newWorld(t)
	x := w.create("x")
	own := x.sharedVault(t)
	m, v := x.foreign("mallory")
	before := x.e.State()

	_, err := x.e.LoadVaultKeys(w.ctx, x.d, v)
	want(t, err, sync.ErrNotAccepted)
	_, err = x.e.SyncVault(w.ctx, v)
	want(t, err, sync.ErrNotAccepted)
	want(t, x.e.SyncVaultLog(w.ctx, v), sync.ErrNotAccepted)
	_, err = x.e.ReleasableVault(w.ctx, v)
	want(t, err, sync.ErrNotAccepted)
	o, err := x.e.VaultOffer(w.ctx, v)
	ok(t, err)
	ref := m.d.Log().Ref()
	if want := (sync.VaultOffer{Vault: v, Kind: logs.VaultShared, Owner: logs.Owner{Account: &ref}, Role: logs.RoleWrite,
		SafetyNumber: crypto.SafetyNumber(x.d.Log().GenesisKid(), ref.Genesis)}); !reflect.DeepEqual(o, want) {
		t.Fatalf("offer %+v, want %+v", o, want)
	}
	if !reflect.DeepEqual(x.e.State(), before) || holds(x.e.State(), v, acct(m)) {
		t.Fatal("the vault left a trace")
	}
	if !x.e.Idle() {
		t.Fatal("the offer left its operation open")
	}
	_, err = x.e.Sync(w.ctx)
	ok(t, err)
	x.mustRead(t, own, 1)

	// Another genesis than the one shown is not accepted, and nothing of it is kept.
	other := ref
	other.Genesis[0] ^= 1
	_, err = x.e.AcceptOwner(w.ctx, other)
	want(t, err, crypto.ErrKeyChanged)
	_, err = x.e.AcceptOwner(w.ctx, x.d.Log().Ref())
	want(t, err, sync.ErrInvalid)
	if holds(x.e.State(), v, acct(m)) {
		t.Fatal("a refused acceptance left a trace")
	}
	pin, err := x.e.AcceptOwner(w.ctx, ref)
	ok(t, err)
	if pin.State != sync.PinTOFU || pin.Account != ref {
		t.Fatalf("pin %+v", pin)
	}
	x.mustRead(t, v, 1)
	x.restarted().mustRead(t, v, 1)
	o, err = x.e.VaultOffer(w.ctx, v)
	ok(t, err)
	if o.Pin != sync.PinTOFU {
		t.Fatalf("offer %+v", o)
	}
}

// TestSeenOwner: an owner whom this holder only met while it validated signatures (pin "seen") is not accepted
// (02 PN-1), nor is a vault that grants the account nothing an offer.
func TestSeenOwner(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	bob, carol := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, bob, carol)
	bob.mustRead(t, v, 1) // the org's owner was accepted with the invitation (05 §8)
	if p, _ := bob.e.Pin(acct(carol)); p.State != sync.PinSeen {
		t.Fatalf("pin %+v", p)
	}
	cv := carol.sharedVault(t)
	w.srv.SetRole(cv, acct(bob), "read")
	_, err := bob.read(cv)
	want(t, err, sync.ErrNotAccepted)
	o, err := bob.e.VaultOffer(w.ctx, cv)
	ok(t, err)
	if o.Pin != sync.PinSeen || o.Role != logs.RoleNone {
		t.Fatalf("offer %+v", o)
	}
	_, err = carol.e.Contact(w.ctx, acct(bob))
	ok(t, err)
	carol.grant(t, cv, logs.RoleRead, bob)
	_, err = bob.e.Contact(w.ctx, acct(carol)) // the other way to accept her
	ok(t, err)
	bob.mustRead(t, cv, 1)
}

// TestForeignOrgVault: a vault of an org that this device did not join waits as well; the offer says only what the
// server claims (PN-4).
func TestForeignOrgVault(t *testing.T) {
	f := newFam(t)
	w := f.w
	bob := f.join(t, "bob")
	org := f.org.Org
	v, err := f.a.e.CreateVault(w.ctx, f.a.d, logs.VaultShared, &org)
	ok(t, err)
	f.a.grant(t, v, logs.RoleRead, bob)
	bob.mustRead(t, v, 0)

	x := w.create("x")
	w.srv.SetRole(v, acct(x), "read")
	_, err = x.read(v)
	want(t, err, sync.ErrNotAccepted)
	o, err := x.e.VaultOffer(w.ctx, v)
	ok(t, err)
	if ref := f.org; !reflect.DeepEqual(o, sync.VaultOffer{Vault: v, Kind: logs.VaultShared, Owner: logs.Owner{Org: &ref},
		Role: logs.RoleNone}) {
		t.Fatalf("offer %+v", o)
	}
}

// TestAcceptRecorded (05 SH-11): the contacts that another own device recorded are accepted without a request to the
// server; a pin of this device wins over a record, and a record with another genesis opens nothing.
func TestAcceptRecorded(t *testing.T) {
	w := newWorld(t)
	x := w.create("x")
	m, v := x.foreign("mallory")
	ref := m.d.Log().Ref()
	before := x.e.State()
	ok(t, x.e.AcceptRecorded(w.ctx, nil))
	ok(t, x.e.AcceptRecorded(w.ctx, []logs.AccountRef{x.d.Log().Ref()}))
	if !reflect.DeepEqual(x.e.State(), before) {
		t.Fatal("nothing to accept changed the state")
	}

	other := ref
	other.Genesis[0] ^= 1
	ok(t, x.e.AcceptRecorded(w.ctx, []logs.AccountRef{other}))
	_, err := x.read(v)
	want(t, err, crypto.ErrKeyChanged)
	ok(t, x.e.AcceptRecorded(w.ctx, []logs.AccountRef{ref})) // the pin stays
	if p, _ := x.e.Pin(acct(m)); p.Account != other {
		t.Fatalf("pin %+v", p)
	}

	y := w.create("y")
	w.srv.SetRole(v, acct(y), "read")
	m.grant(t, v, logs.RoleRead, y)
	ok(t, y.e.AcceptRecorded(w.ctx, []logs.AccountRef{ref}))
	if p, _ := y.e.Pin(acct(m)); p != (sync.Pin{Account: ref, State: sync.PinTOFU, Since: w.clock}) {
		t.Fatalf("pin %+v", p)
	}
	y.restarted().mustRead(t, v, 1)
	seen, _ := y.e.Pin(acct(m))
	ok(t, y.e.AcceptRecorded(w.ctx, []logs.AccountRef{ref, other}))
	if p, _ := y.e.Pin(acct(m)); p != seen {
		t.Fatalf("pin %+v, want %+v", p, seen)
	}

	// A verified contact stays verified, whatever the record names.
	sn, err := y.e.SafetyNumber(acct(m))
	ok(t, err)
	ok(t, y.e.VerifyContact(w.ctx, acct(m), sn))
	verified, _ := y.e.Pin(acct(m))
	ok(t, y.e.AcceptRecorded(w.ctx, []logs.AccountRef{ref, other}))
	if p, _ := y.e.Pin(acct(m)); p.State != sync.PinVerified || !reflect.DeepEqual(p, verified) {
		t.Fatalf("pin %+v, want %+v", p, verified)
	}

	z := w.create("z")
	e, err := z.open(func(c *sync.Config) { c.Store = failingStore{Store: c.Store, save: errBoom} })
	ok(t, err)
	want(t, e.AcceptRecorded(w.ctx, []logs.AccountRef{ref}), errBoom)
}

// TestAcceptRecordedSeen: an account merely met while validating signatures becomes a contact with its record, unless
// the record names another genesis (PN-3).
func TestAcceptRecordedSeen(t *testing.T) {
	f := newFam(t)
	bob, carol := f.join(t, "bob"), f.join(t, "carol")
	v := f.a.sharedVault(t)
	f.a.grant(t, v, logs.RoleRead, bob, carol)
	bob.mustRead(t, v, 1)
	seen, _ := bob.e.Pin(acct(carol))
	other := seen.Account
	other.Genesis[0] ^= 1
	ok(t, bob.e.AcceptRecorded(f.w.ctx, []logs.AccountRef{other}))
	if p, _ := bob.e.Pin(acct(carol)); p != seen {
		t.Fatalf("pin %+v, want %+v", p, seen)
	}
	ok(t, bob.e.AcceptRecorded(f.w.ctx, []logs.AccountRef{seen.Account}))
	seen.State = sync.PinTOFU
	if p, _ := bob.e.Pin(acct(carol)); p != seen {
		t.Fatalf("pin %+v, want %+v", p, seen)
	}
}

// TestForeignVaultOtherDevice: gossip of an own device that uses such a vault does not bring it here, a handover of
// the confirmed device that adds this one does, with its acceptance of the owner (07 HO-1, HO-2, XC-2).
func TestForeignVaultOtherDevice(t *testing.T) {
	w := newWorld(t)
	x := w.create("x")
	x.write(logs.NewID(), login("a"))
	y := x.pair("y")
	m, v := x.foreign("mallory")
	x.accepts(m)
	x.mustRead(t, v, 1)
	ak, ep := x.d.AK(), x.d.AKEpoch()
	_, err := x.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	ok(t, y.e.CheckGossip(w.ctx, ak, ep))
	if st := y.e.State(); holds(st, v, acct(m)) || len(st.Gossip) != 1 {
		t.Fatalf("the gossip left the vault, or was not read: %+v", st.Gossip)
	}
	w.clock += sync.GossipInterval
	_, err = y.e.AcceptOwner(w.ctx, m.d.Log().Ref())
	ok(t, err)
	_, err = x.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	ok(t, y.e.CheckGossip(w.ctx, ak, ep))
	if !holds(y.e.State(), v, acct(m)) {
		t.Fatal("the accepted vault is not compared")
	}

	e, err := x.open(func(c *sync.Config) { c.Store = sync.NewMemStore() })
	ok(t, err)
	_, err = e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	_, err = e.MergeHandover(w.ctx, x.e.Handover())
	ok(t, err)
	_, err = e.SyncVault(w.ctx, v)
	ok(t, err)
	if len(e.VaultState(v).Triples()) != 1 {
		t.Fatal("the handed over vault is not used")
	}

	// Without the giver's pins the vault is left out. If the server refuses its log at first, its position stays as a mark:
	// the sync skips it once the log is served, and goes on with the others.
	h, err := sync.DecodeHandover(x.e.Handover())
	ok(t, err)
	h.Peers = []sync.Pin{}
	for _, role := range []string{"read", ""} {
		e, err = x.open(func(c *sync.Config) { c.Store = sync.NewMemStore() })
		ok(t, err)
		_, err = e.LoadKeyring(w.ctx, x.d)
		ok(t, err)
		w.srv.SetRole(v, acct(x), role)
		_, err = e.MergeHandover(w.ctx, h.Encode())
		ok(t, err)
		w.srv.SetRole(v, acct(x), "read")
		_, err = e.Sync(w.ctx)
		ok(t, err)
		st := e.State()
		used := slices.ContainsFunc(st.Heads, func(h sync.HeadState) bool { return h.Vault == v })
		if _, marked := lookupHWM(st.Logs.Vaults, v); used || marked != (role == "") {
			t.Fatalf("role %q: used %v, marked %v", role, used, marked)
		}
	}
}

// TestVaultOfferFailures: what the server serves for a vault that waits is only a claim until it validates.
func TestVaultOfferFailures(t *testing.T) {
	w := newWorld(t)
	x := w.create("x")
	m, v := x.foreign("mallory")
	var serve func(out [][]byte) [][]byte
	r := &rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID != v || serve == nil {
			return out
		}
		return serve(out)
	}}
	x.withRewriter(r)
	offer := func() error { _, err := x.e.VaultOffer(w.ctx, v); return err }
	serve = func([][]byte) [][]byte { return nil }
	want(t, offer(), sync.ErrNotFound)
	ok(t, x.e.SyncVaultLog(w.ctx, v)) // an empty log is no vault
	serve = func([][]byte) [][]byte { return [][]byte{{0xff}} }
	want(t, offer(), logs.ErrMalformed)
	// The genesis of another log: the body names no vault owner.
	raw, err := x.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: acct(x)}, 0)
	ok(t, err)
	serve = func([][]byte) [][]byte { return raw[:1] }
	want(t, offer(), sync.ErrMalformed)
	want(t, x.e.SyncVaultLog(w.ctx, v), sync.ErrNotAccepted)
	// A genesis that names x as owner does not validate, whatever the server claims.
	en, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: v}, Type: logs.TypeGenesis,
		Body: logs.VaultGenesisBody{Vault: v, Kind: logs.VaultShared, Owner: logs.Owner{}}})
	ok(t, err)
	serve = func([][]byte) [][]byte { return [][]byte{en.Encode()} }
	if err := offer(); err == nil {
		t.Fatal("a vault without an owner was offered")
	}
	want(t, x.e.SyncVaultLog(w.ctx, v), sync.ErrNotAccepted)
	serve = nil
	x.tr = &faulty{Transport: w.srv.Session(acct(x)), hook: failOn("GetLog", acct(m))}
	x.restarted()
	want(t, offer(), errBoom)
	_, err = x.e.AcceptOwner(w.ctx, m.d.Log().Ref())
	want(t, err, errBoom)
	x.tr = &faulty{Transport: w.srv.Session(acct(x)), hook: failOn("GetLog", v)}
	x.restarted()
	want(t, offer(), errBoom)
}
