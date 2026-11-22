package sync_test

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

type gossipAD struct {
	Account   logs.ID `cbor:"account"`
	Authority logs.ID `cbor:"authority"`
	Epoch     uint64  `cbor:"epoch"`
	Counter   uint64  `cbor:"counter"`
}

type gossipPayload struct {
	Logs  sync.Logs      `cbor:"logs"`
	Heads []sync.HeadRef `cbor:"heads"`
	Time  uint64         `cbor:"time"`
}

// craft seals a gossip record as the device authority would and stores it.
func craft(t testing.TB, x *dev, authority logs.ID, epoch, counter uint64, ak crypto.Secret, p any) {
	t.Helper()
	ad, err := cbor.Marshal(gossipAD{Account: x.d.Log().Account(), Authority: authority, Epoch: epoch, Counter: counter})
	ok(t, err)
	pt, err := cbor.Marshal(p)
	ok(t, err)
	ct, err := crypto.CAEADSeal(ak, "state-gossip", ad, pt)
	ok(t, err)
	rec := sync.GossipRecord{Authority: authority, Epoch: epoch, Counter: counter, Sealed: ct}
	ok(t, x.tr.PutGossip(x.w.ctx, rec.Encode()))
}

func TestPublishGossip(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	ak, ep := x.d.AK(), x.d.Log().Epoch().Epoch
	if u := x.e.Unseen(); len(u) != 1 || u[0] != y.holder {
		t.Fatalf("unseen %v", u)
	}
	_, err := x.e.PublishGossip(w.ctx, ak[:5], ep)
	want(t, err, sync.ErrInvalid)
	did, err := x.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	if !did {
		t.Fatal("first upload skipped")
	}
	if did, _ := x.e.PublishGossip(w.ctx, ak, ep); did {
		t.Fatal("second upload within the interval")
	}
	ok(t, y.e.CheckGossip(w.ctx, ak, ep))
	if u := y.e.Unseen(); len(u) != 0 {
		t.Fatalf("unseen after gossip %v", u)
	}
	ok(t, y.e.CheckGossip(w.ctx, ak, ep)) // counter already seen
	w.clock += sync.UnseenAfter
	if u := y.e.Unseen(); len(u) != 1 || u[0] != x.holder {
		t.Fatalf("unseen after a week %v", u)
	}
	// After the interval x uploads again with a newer head; y fetches up to it.
	x.write(logs.NewID(), login("new"))
	did, err = x.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	if !did {
		t.Fatal("upload after the interval skipped")
	}
	ok(t, y.e.CheckGossip(w.ctx, ak, ep))
	if a, b := x.e.State().Heads[0].Hash, y.e.State().Heads[0].Hash; a != b {
		t.Fatal("y did not reach x's head")
	}
	w.clock += sync.GossipInterval
	x.withFaults(failOn("PutGossip"))
	_, err = x.e.PublishGossip(w.ctx, ak, ep)
	want(t, err, errBoom)
	y.withFaults(failOn("GetGossip"))
	want(t, y.e.CheckGossip(w.ctx, ak, ep), errBoom)
}

func TestCheckGossip(t *testing.T) {
	type env struct {
		w    *world
		x, y *dev
		pk   logs.ID
		ak   crypto.Secret
		ep   uint64
		base gossipPayload
	}
	setup := func(t *testing.T) *env {
		w := newWorld(t)
		x := w.create("laptop")
		x.write(logs.NewID(), login("a"))
		x.write(logs.NewID(), login("b"))
		y := x.pair("phone")
		pk := logs.NewID()
		out, err := x.d.AddPasskey(bytes.Repeat([]byte{1}, 32), pk, []byte("c"), true, "key")
		ok(t, err)
		ok(t, x.e.Publish(w.ctx, out))
		_, err = y.e.Sync(w.ctx)
		ok(t, err)
		st := y.e.State()
		return &env{w: w, x: x, y: y, pk: pk, ak: x.d.AK(), ep: x.d.Log().Epoch().Epoch,
			base: gossipPayload{Logs: st.Logs, Heads: []sync.HeadRef{{Vault: x.vault, Seq: st.Heads[0].Seq, Hash: st.Heads[0].Hash}}}}
	}
	other := logs.Hash{0xee}
	cases := []struct {
		name string
		run  func(t *testing.T, e *env)
		err  error
	}{
		{"malformed", func(t *testing.T, e *env) { ok(t, e.x.tr.PutGossip(e.w.ctx, []byte{0xff})) }, nil},
		{"own", func(t *testing.T, e *env) { craft(t, e.y, e.y.holder, e.ep, 1, e.ak, rollbackAccount(e.base)) }, nil},
		{"unknown", func(t *testing.T, e *env) { craft(t, e.y, logs.NewID(), e.ep, 1, e.ak, rollbackAccount(e.base)) }, nil},
		{"passkey", func(t *testing.T, e *env) { craft(t, e.y, e.pk, e.ep, 1, e.ak, rollbackAccount(e.base)) }, nil},
		{"epoch", func(t *testing.T, e *env) { craft(t, e.y, e.x.holder, e.ep+1, 1, e.ak, rollbackAccount(e.base)) }, nil},
		{"key", func(t *testing.T, e *env) {
			craft(t, e.y, e.x.holder, e.ep, 1, bytes.Repeat([]byte{9}, 32), rollbackAccount(e.base))
		}, nil},
		{"payload", func(t *testing.T, e *env) {
			p := e.base
			p.Logs.Vaults = []sync.LogHWM{{ID: logs.ID{2}}, {ID: logs.ID{1}}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, nil},
		{"seen", func(t *testing.T, e *env) {
			craft(t, e.y, e.x.holder, e.ep, 5, e.ak, e.base)
			ok(t, e.y.e.CheckGossip(e.w.ctx, e.ak, e.ep))
			craft(t, e.y, e.x.holder, e.ep, 5, e.ak, rollbackAccount(e.base))
		}, nil},
		{"same", func(t *testing.T, e *env) { craft(t, e.y, e.x.holder, e.ep, 1, e.ak, e.base) }, nil},
		{"zero-account", func(t *testing.T, e *env) {
			p := e.base
			p.Logs.Account = logs.LogRef{}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, nil},
		{"account-rollback", func(t *testing.T, e *env) { craft(t, e.y, e.x.holder, e.ep, 1, e.ak, rollbackAccount(e.base)) },
			sync.ErrRollback},
		{"account-fork", func(t *testing.T, e *env) {
			p := e.base
			p.Logs.Account.Hash = other
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, sync.ErrFork},
		{"vault-log-rollback", func(t *testing.T, e *env) {
			p := e.base
			p.Logs.Vaults = []sync.LogHWM{{ID: e.x.vault, HWM: logs.LogRef{Seq: 9, Hash: other}}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, sync.ErrRollback},
		{"vault-log-fork", func(t *testing.T, e *env) {
			p := e.base
			p.Logs.Vaults = []sync.LogHWM{{ID: e.x.vault, HWM: logs.LogRef{Seq: 0, Hash: other}}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, sync.ErrFork},
		{"head-rollback", func(t *testing.T, e *env) {
			p := e.base
			p.Heads = []sync.HeadRef{{Vault: e.x.vault, Seq: 7, Hash: other}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, sync.ErrRollback},
		{"head-unknown-vault", func(t *testing.T, e *env) {
			p := e.base
			p.Heads = []sync.HeadRef{{Vault: logs.NewID(), Seq: 0, Hash: other}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, sync.ErrRollback},
		{"head-fork", func(t *testing.T, e *env) {
			p := e.base
			p.Heads[0].Hash = other
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, sync.ErrFork},
		{"head-older", func(t *testing.T, e *env) {
			p := e.base
			p.Heads = []sync.HeadRef{{Vault: e.x.vault, Seq: 0, Hash: other}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		}, nil},
		{"account-fetch-fails", func(t *testing.T, e *env) {
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, rollbackAccount(e.base))
			e.y.withFaults(failOn("GetLog", e.x.d.Log().Account()))
		}, errBoom},
		{"vault-log-fetch-fails", func(t *testing.T, e *env) {
			p := e.base
			p.Logs.Vaults = []sync.LogHWM{{ID: e.x.vault, HWM: logs.LogRef{Seq: 9, Hash: other}}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
			e.y.withFaults(failOn("GetLog", e.x.vault))
		}, errBoom},
		{"heads-fetch-fails", func(t *testing.T, e *env) {
			p := e.base
			p.Heads = []sync.HeadRef{{Vault: e.x.vault, Seq: 7, Hash: other}}
			craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
			e.y.withFaults(failOn("GetHeads"))
		}, errBoom},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			c.run(t, e)
			before := e.y.e.State()
			err := e.y.e.CheckGossip(e.w.ctx, e.ak, e.ep)
			if c.err == nil {
				ok(t, err)
				return
			}
			want(t, err, c.err)
			if after := e.y.e.State(); after.Counter != before.Counter {
				t.Fatal("a rejected gossip check changed the state")
			}
		})
	}
}

// rollbackAccount reports an account-log position beyond what the server serves.
func rollbackAccount(p gossipPayload) gossipPayload {
	p.Logs.Account = logs.LogRef{Seq: p.Logs.Account.Seq + 5, Hash: logs.Hash{0xaa}}
	return p
}

// TestGossipRemovedDevice: a removed device cannot produce gossip under the new AK epoch (XC-3); a record that
// names it is ignored.
func TestGossipRemovedDevice(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), y.holder)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	ak, ep := x.d.AK(), x.d.Log().Epoch().Epoch
	craft(t, x, y.holder, ep, 1, ak, rollbackAccount(gossipPayload{Logs: x.e.State().Logs}))
	ok(t, x.e.CheckGossip(w.ctx, ak, ep))
	if u := x.e.Unseen(); len(u) != 0 {
		t.Fatalf("a removed device is reported unseen: %v", u)
	}
}

func FuzzDecodeGossipRecord(f *testing.F) {
	r := sync.GossipRecord{Authority: logs.ID{1}, Epoch: 1, Counter: 2, Sealed: []byte{3}}
	f.Add(r.Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := sync.DecodeGossipRecord(b); err == nil {
			if !bytes.Equal(r.Encode(), b) {
				t.Fatal("record does not re-encode")
			}
		}
	})
}

func TestDecodeGossipRecord(t *testing.T) {
	if _, err := sync.DecodeGossipRecord(make([]byte, sync.MaxGossipRecord+1)); err == nil {
		t.Fatal("oversized record accepted")
	}
	if _, err := sync.DecodeGossipRecord([]byte{0xff}); err == nil {
		t.Fatal("garbage accepted")
	}
}
