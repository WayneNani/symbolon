package sync_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestHandoverSharedVaults (OI-41, HO-1): a device paired after its account joined a shared vault (granted by
// another account) and created a vault of its own merges heads of both: the merge loads the vaults' keys
// (envelopes and keyring) before it accepts their heads.
func TestHandoverSharedVaults(t *testing.T) {
	f := newFam(t)
	w := f.w
	bob := f.join(t, "bob")
	v := f.a.sharedVault(t)
	f.a.grant(t, v, logs.RoleWrite, bob)
	bob.mustRead(t, v, 1)
	own := bob.sharedVault(t)
	phone := bob.pair("phone")
	st := phone.e.State()
	if len(st.Heads) != 2 { // the personal vault of bob has no head
		t.Fatalf("handover heads: %d", len(st.Heads))
	}
	phone.mustRead(t, v, 1)
	phone.mustRead(t, own, 1)

	// Alice removes bob from her vault. Bob's devices keep working: the gossip of the phone still names the vault,
	// which the server no longer serves to bob.
	_, err := f.a.e.Revoke(w.ctx, f.a.d, v, []logs.ID{acct(bob)})
	ok(t, err)
	ak, ep := phone.d.AK(), phone.d.AKEpoch()
	_, err = phone.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	bob.reopen()
	ok(t, bob.e.CheckGossip(w.ctx, ak, ep))
}

// TestHandoverKeysFor: the key loading of a handover merge (OI-41) and vaults the server no longer serves.
func TestHandoverKeysFor(t *testing.T) {
	f := newFam(t)
	w := f.w
	bob := f.join(t, "bob")
	v := f.a.sharedVault(t)
	f.a.grant(t, v, logs.RoleWrite, bob)
	bob.mustRead(t, v, 1)
	raw := bob.e.Handover()
	h, err := sync.DecodeHandover(raw)
	ok(t, err)

	// A fresh engine of bob's device whose envelope fetch fails cannot load the keys.
	fresh := func(hook func(string, logs.ID) error) *sync.Engine {
		e, err := bob.open(func(c *sync.Config) {
			c.Store = sync.NewMemStore()
			c.Transport = &faulty{Transport: bob.tr, hook: hook}
		})
		ok(t, err)
		_, err = e.LoadKeyring(w.ctx, bob.d)
		ok(t, err)
		return e
	}
	_, err = fresh(failOn("GetVaultEnvelopes")).MergeHandover(w.ctx, raw)
	want(t, err, errBoom)
	// A vault whose every epoch has a key is not loaded again (no envelope fetch).
	ft := &faulty{Transport: bob.tr}
	loaded, err := bob.open(func(c *sync.Config) { c.Store = sync.NewMemStore(); c.Transport = ft })
	ok(t, err)
	_, err = loaded.AcceptOwner(w.ctx, f.a.d.Log().Ref())
	ok(t, err)
	_, err = loaded.LoadVaultKeys(w.ctx, bob.d, v)
	ok(t, err)
	ft.hook = failOn("GetVaultEnvelopes")
	_, err = loaded.MergeHandover(w.ctx, raw)
	ok(t, err)
	// A head whose vault log fails to fetch (not a refusal) fails the merge.
	headsOnly := sync.Handover{Heads: h.Heads, Peers: h.Peers, MinVersion: h.MinVersion}
	_, err = fresh(failOn("GetLog", v)).MergeHandover(w.ctx, headsOnly.Encode())
	want(t, err, errBoom)
	// A replica without keys (a verifier) loads none: the head cannot be accepted, and the vault is named as left out.
	e, err := bob.open(func(c *sync.Config) {
		c.Store = sync.NewMemStore()
		c.Account = sync.NewLogReplica(acct(bob))
	})
	ok(t, err)
	_, err = e.SyncAccount(w.ctx)
	ok(t, err)
	_, err = e.MergeHandover(w.ctx, headsOnly.Encode())
	ok(t, err)
	if got := e.Uncompared(); !slices.Equal(got, []logs.ID{v}) {
		t.Fatalf("left out %v", got)
	}

	// After a rotation the vault has two epochs: an engine without any key of it loads them all.
	ok(t, f.a.e.RotateVault(w.ctx, f.a.d, v))
	bob.mustRead(t, v, 1)
	bob.writeIn(v, logs.NewID(), login("epoch 1"))
	_, err = fresh(nil).MergeHandover(w.ctx, bob.e.Handover())
	ok(t, err)
	h, err = sync.DecodeHandover(bob.e.Handover())
	ok(t, err)

	// After the revoke the server refuses the vault to bob: a device paired now takes the vault position as a
	// floor and skips the head; the same position with another hash is a fork.
	_, err = f.a.e.Revoke(w.ctx, f.a.d, v, []logs.ID{acct(bob)})
	ok(t, err)
	tablet := bob.pair("tablet")
	if _, ok := lookupHWM(tablet.e.State().Logs.Vaults, v); !ok {
		t.Fatal("the refused vault's position was not kept as a floor")
	}
	forked := *h
	forked.Logs.Vaults = append([]sync.LogHWM{}, h.Logs.Vaults...)
	for i := range forked.Logs.Vaults {
		if forked.Logs.Vaults[i].ID == v {
			forked.Logs.Vaults[i].HWM.Hash[0] ^= 1
		}
	}
	bob.reopen()
	_, err = bob.e.MergeHandover(w.ctx, forked.Encode())
	want(t, err, sync.ErrFork)
}

func lookupHWM(list []sync.LogHWM, id logs.ID) (sync.LogHWM, bool) {
	for _, h := range list {
		if h.ID == id {
			return h, true
		}
	}
	return sync.LogHWM{}, false
}

// belowMark: bob's engine holds a copy of a vault log or of the org log that ends below its mark. His phone reported a
// later position while the server refused the log to him (a floor, 07 XC-2), then he got access again. The next sync
// replays the copy, which fetches the log of its signer (returned) again.
func belowMark(t *testing.T, org bool) (bob *dev, id logs.LogID, signer logs.ID, edit *tampered) {
	t.Helper()
	f := newFam(t)
	w, a := f.w, f.a
	bob = f.join(t, "bob")
	var err error
	if org {
		id, signer = orgID(f.org.Org), acct(a)
	} else {
		carol := f.join(t, "carol")
		v := a.sharedVault(t)
		id, signer = vaultID(v), acct(carol)
		a.grant(t, v, logs.RoleAdmin, carol)
		carol.mustRead(t, v, 1)
		carol.grant(t, v, logs.RoleRead, bob)
	}
	edit = &tampered{Transport: bob.tr}
	bob.e, err = bob.open(func(c *sync.Config) { c.Transport = edit })
	ok(t, err)
	reads := func(x *dev) {
		if org {
			_, err := x.e.SyncOrg(w.ctx, id.ID)
			ok(t, err)
		} else {
			x.mustRead(t, id.ID, 1)
		}
	}
	reads(bob)
	phone := bob.pair("phone")
	if org {
		f.join(t, "dave")
	} else {
		ok(t, a.e.RotateVault(w.ctx, a.d, id.ID))
	}
	reads(phone)
	ak, ep := phone.d.AK(), phone.d.AKEpoch()
	_, err = phone.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	if org {
		ok(t, qerr(a.e.RemoveMember(w.ctx, a.d, id.ID, acct(bob))))
	} else {
		_, err = a.e.Revoke(w.ctx, a.d, id.ID, []logs.ID{acct(bob)})
		ok(t, err)
	}
	ok(t, bob.e.CheckGossip(w.ctx, ak, ep))
	if org {
		inv, err := a.e.Invite(w.ctx, id.ID)
		ok(t, err)
		ok(t, bob.tr.RedeemOrgInvite(w.ctx, id.ID, inv.Secret[:])) // JoinOrg would sync the log
		ok(t, a.e.AddMember(w.ctx, a.d, id.ID, acct(bob)))
	} else {
		a.grant(t, id.ID, logs.RoleRead, bob)
	}
	return bob, id, signer, edit
}

// TestReplayBelowMark (04 SY-8, 03 LV): a signer's log that cannot be fetched for the replay of a copy below its mark is
// reported as that failure and not as a broken chain; a served log that does not follow the copy still is one. Neither
// changes the copy or the state, and the next sync succeeds.
func TestReplayBelowMark(t *testing.T) {
	for _, org := range []bool{false, true} {
		bob, id, signer, edit := belowMark(t, org)
		var length func() uint64
		var syncLog func() error
		if org {
			length = func() uint64 { l, _ := bob.e.Org(id.ID); return l.Len() }
			syncLog = func() error { _, err := bob.e.SyncOrg(bob.w.ctx, id.ID); return err }
		} else {
			length = func() uint64 { return bob.e.VaultLog(id.ID).Len() }
			syncLog = func() error { return bob.e.SyncVaultLog(bob.w.ctx, id.ID) }
		}
		n, before := length(), bob.e.State()
		mark, _ := lookupHWM(append(before.Logs.Vaults, before.Logs.Orgs...), id.ID)
		if mark.HWM.Seq < n {
			t.Fatalf("org %v: the mark %d is not above the copy of %d entries", org, mark.HWM.Seq, n)
		}
		fails := func(want, not error) {
			t.Helper()
			err := syncLog()
			if !errors.Is(err, want) || errors.Is(err, not) {
				t.Fatalf("org %v: got %v, want %v", org, err, want)
			}
			if length() != n || bob.e.State().Counter != before.Counter {
				t.Fatalf("org %v: a failed sync changed the copy or the state", org)
			}
		}
		good := edit.Transport
		edit.Transport = &faulty{Transport: good, hook: failOn("GetLog", signer)}
		fails(errBoom, logs.ErrChain)
		edit.Transport = good
		edit.log = func(l logs.LogID, raw [][]byte) [][]byte {
			if l == id {
				return raw[2:] // the last entry of the copy and the one after it are missing
			}
			return raw
		}
		fails(logs.ErrChain, errBoom)
		edit.log = nil
		ok(t, syncLog())
	}
}
