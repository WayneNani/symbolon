package sync_test

import (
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
	_, err = loaded.LoadVaultKeys(w.ctx, bob.d, v)
	ok(t, err)
	ft.hook = failOn("GetVaultEnvelopes")
	_, err = loaded.MergeHandover(w.ctx, raw)
	ok(t, err)
	// A head whose vault log fails to fetch (not a refusal) fails the merge.
	headsOnly := sync.Handover{Heads: h.Heads, MinVersion: h.MinVersion}
	_, err = fresh(failOn("GetLog", v)).MergeHandover(w.ctx, headsOnly.Encode())
	want(t, err, errBoom)
	// A replica without keys (a verifier) loads none: the head cannot be accepted.
	e, err := bob.open(func(c *sync.Config) {
		c.Store = sync.NewMemStore()
		c.Account = sync.NewLogReplica(acct(bob))
	})
	ok(t, err)
	_, err = e.SyncAccount(w.ctx)
	ok(t, err)
	_, err = e.MergeHandover(w.ctx, headsOnly.Encode())
	want(t, err, sync.ErrNoKey)

	// After a rotation the vault has two epochs: an engine without any key of it loads them all.
	ok(t, f.a.e.RotateVault(w.ctx, f.a.d, v))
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
