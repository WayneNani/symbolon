package sync_test

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// waitingVaults is alice with two devices and two vaults of hers; the first one waits for the anchor of bob, who granted
// carol there and rotated his account since (03 AN-1).
func waitingVaults(t *testing.T) (f *fam, b, phone *dev, waits, other logs.ID) {
	t.Helper()
	f = newFam(t)
	a := f.a
	b = f.join(t, "bob")
	c := f.join(t, "carol")
	phone = a.pair("phone")
	waits, other = a.sharedVault(t), a.sharedVault(t)
	a.grant(t, waits, logs.RoleAdmin, b)
	b.mustRead(t, waits, 1)
	b.grant(t, waits, logs.RoleRead, c)
	a.mustRead(t, waits, 1)
	rotate(t, b)
	want(t, phone.e.SyncVaultLog(f.w.ctx, waits), logs.ErrAnchorPending)
	phone.reopen()
	return f, b, phone, waits, other
}

// TestGossipWaitingVault (07 XC-2): a vault that waits is left out of the comparison of own devices and named; the other
// vaults are compared. The record does not count as seen, so the vault is compared once it waits no more: a fork of its
// heads is found then, one of its log at once.
func TestGossipWaitingVault(t *testing.T) {
	for _, tc := range []struct {
		name    string
		forge   func(p *gossipPayload, waits, other logs.ID)
		now     error // while the vault waits
		then    error // once bob anchored it
		holders int   // devices that report it
	}{
		{"honest", func(*gossipPayload, logs.ID, logs.ID) {}, nil, nil, 2},
		{"its heads", func(p *gossipPayload, waits, _ logs.ID) {
			p.Heads[slices.IndexFunc(p.Heads, func(h sync.HeadRef) bool { return h.Vault == waits })].Hash[0] ^= 1
		}, nil, sync.ErrFork, 1},
		{"its log", func(p *gossipPayload, waits, _ logs.ID) {
			p.Logs.Vaults[slices.IndexFunc(p.Logs.Vaults, func(h sync.LogHWM) bool { return h.ID == waits })].HWM.Hash[0] ^= 1
		}, sync.ErrFork, sync.ErrFork, 1},
		{"another vault", func(p *gossipPayload, _, other logs.ID) {
			p.Logs.Vaults[slices.IndexFunc(p.Logs.Vaults, func(h sync.LogHWM) bool { return h.ID == other })].HWM.Hash[0] ^= 1
		}, sync.ErrFork, sync.ErrFork, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, b, phone, waits, other := waitingVaults(t)
			w, a := f.w, f.a
			ak, ep := a.d.AK(), a.d.AKEpoch()
			tablet := a.pair("tablet")
			_, err := phone.e.SyncAccount(w.ctx)
			ok(t, err)
			st := a.e.State()
			p := gossipPayload{Logs: st.Logs}
			for _, h := range st.Heads {
				p.Heads = append(p.Heads, sync.HeadRef{Vault: h.Vault, Seq: h.Seq, Hash: h.Hash})
			}
			tc.forge(&p, waits, other)
			for _, by := range []logs.ID{a.holder, tablet.holder}[:tc.holders] {
				craft(t, a, by, ep, 1, ak, p)
			}
			check := func() error { return phone.e.CheckGossip(w.ctx, ak, ep) }
			for range 2 {
				err := check()
				if tc.now != nil {
					want(t, err, tc.now)
					continue
				}
				ok(t, err)
				if got := phone.e.Uncompared(); !slices.Equal(got, []logs.ID{waits}) || !slices.Contains(phone.e.Unseen(), a.holder) {
					t.Fatalf("left out %v, unseen %v", got, phone.e.Unseen())
				}
				if _, has := phone.e.VaultState(other).Head(); !has {
					t.Fatal("the other vault was not compared")
				}
			}
			ok(t, b.e.RotateVault(w.ctx, b.d, waits)) // his anchor
			if tc.then != nil {
				want(t, check(), tc.then)
				return
			}
			ok(t, check())
			if len(phone.e.Uncompared()) != 0 || slices.Contains(phone.e.Unseen(), a.holder) {
				t.Fatalf("left out %v, unseen %v", phone.e.Uncompared(), phone.e.Unseen())
			}
		})
	}
}

// TestHandoverWaitingVault (07 HO-1): a device can be added while a vault waits. The handed-over position of the vault
// log is the new device's mark: a server that shows it less, once the vault waits no more, rolls it back.
func TestHandoverWaitingVault(t *testing.T) {
	f, b, _, waits, other := waitingVaults(t)
	w, a := f.w, f.a
	tablet := a.pair("tablet")
	if got := tablet.e.Uncompared(); !slices.Equal(got, []logs.ID{waits}) {
		t.Fatalf("left out %v", got)
	}
	mark, _ := lookupHWM(a.e.State().Logs.Vaults, waits)
	if got, _ := lookupHWM(tablet.e.State().Logs.Vaults, waits); got != mark {
		t.Fatalf("mark %v, want %v", got, mark)
	}
	if got, want := len(tablet.e.State().Peers), len(a.e.State().Peers); got != want {
		t.Fatalf("%d contacts handed over, want %d", got, want)
	}
	tablet.mustRead(t, other, 1)
	ok(t, b.e.RotateVault(w.ctx, b.d, waits))
	tablet.mustRead(t, waits, 1)

	h, err := sync.DecodeHandover(a.e.Handover())
	ok(t, err)
	_, err = tablet.e.MergeHandover(w.ctx, h.Encode())
	ok(t, err)
	if got := tablet.e.Uncompared(); len(got) != 0 {
		t.Fatalf("still left out %v", got)
	}
	rotate(t, b) // it waits again
	i := slices.IndexFunc(h.Logs.Vaults, func(m sync.LogHWM) bool { return m.ID == waits })
	h.Logs.Vaults[i], _ = lookupHWM(tablet.e.State().Logs.Vaults, waits)
	h.Logs.Vaults[i].HWM.Hash[0] ^= 1
	tablet.reopen()
	_, err = tablet.e.MergeHandover(w.ctx, h.Encode())
	want(t, err, sync.ErrFork)
}
