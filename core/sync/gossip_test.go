package sync_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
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

// TestClockAhead (07 XC-1, XC-4, 20 TL-3b): what a device recorded while its clock ran ahead counts as due once the
// clock is right again, instead of suspending the cross-check until the clock reaches it. A lead of at most
// tlog.MaxAhead is an ordinary correction.
func TestClockAhead(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	y.transparent()
	ak, ep := x.d.AK(), x.d.Log().Epoch().Epoch
	right := w.clock
	at := func(lead uint64) {
		t.Helper()
		w.clock = right + lead
		for _, d := range []*dev{x, y} {
			_, err := d.e.PublishGossip(w.ctx, ak, ep)
			ok(t, err)
		}
		ok(t, y.e.CheckGossip(w.ctx, ak, ep))
		y.mustSync()
		w.clock = right
	}
	for _, lead := range []uint64{tlog.MaxAhead, 30 * 24 * 3600} {
		far := lead > tlog.MaxAhead
		at(lead)
		if y.e.TransparencyDue() != far {
			t.Fatalf("lead %d: tree scan due: %v", lead, !far)
		}
		if got := len(y.e.Unseen()) == 1; got != far {
			t.Fatalf("lead %d: unseen: %v", lead, got)
		}
		sent, err := y.e.PublishGossip(w.ctx, ak, ep)
		ok(t, err)
		if sent != far {
			t.Fatalf("lead %d: published: %v", lead, sent)
		}
	}
}

// TestGossipOrgLogs (07 XC-2, HO-1): a position of an org log that another own device reports is compared like one of a
// vault log. A higher one is fetched; one the server does not serve is a rollback, another hash a fork. Without a pin,
// with a log the server refuses or one that waits for an anchor, it becomes the mark that the next sync must reach.
func TestGossipOrgLogs(t *testing.T) {
	type env struct {
		f    *fam
		b, c *dev        // bob's two devices; the second one has no pin for the org
		head logs.LogRef // the org log's end, one entry beyond b's copy
	}
	setup := func(t *testing.T) *env {
		f := newFam(t)
		b := f.join(t, "bob")
		_, err := b.e.SyncOrg(f.w.ctx, f.org.Org)
		ok(t, err)
		e := &env{f: f, b: b, c: b.pair("phone")}
		_ = f.join(t, "carol")
		o, _ := f.a.e.Org(f.org.Org)
		e.head = o.Head()
		return e
	}
	report := func(t *testing.T, e *env, x *dev, ref logs.LogRef) error {
		t.Helper()
		from := e.b.holder
		if x == e.b {
			from = e.c.holder
		}
		l := x.e.State().Logs
		l.Orgs = []sync.LogHWM{{ID: e.f.org.Org, HWM: ref}}
		counter := uint64(1)
		for _, g := range x.e.State().Gossip {
			if g.Authority == from {
				counter = g.Counter + 1
			}
		}
		craft(t, x, from, x.d.AKEpoch(), counter, x.d.AK(), gossipPayload{Logs: l, Heads: []sync.HeadRef{}})
		return x.e.CheckGossip(e.f.w.ctx, x.d.AK(), x.d.AKEpoch())
	}
	marked := func(t *testing.T, e *env, x *dev, ref logs.LogRef) {
		t.Helper()
		for _, h := range x.e.State().Logs.Orgs {
			if h.ID == e.f.org.Org && h.HWM == ref {
				return
			}
		}
		t.Fatalf("marks %+v, want %+v", x.e.State().Logs.Orgs, ref)
	}
	beyond := func(e *env) logs.LogRef { return logs.LogRef{Seq: e.head.Seq + 1, Hash: logs.Hash{1}} }

	t.Run("higher", func(t *testing.T) {
		e := setup(t)
		s := e.b.withSpy()
		_, err := e.b.e.SyncOrg(e.f.w.ctx, e.f.org.Org)
		ok(t, err)
		_ = e.f.join(t, "dave")
		o, _ := e.f.a.e.Org(e.f.org.Org)
		e.head = o.Head()
		old, _ := e.b.e.Org(e.f.org.Org)
		first := old.Head()
		ok(t, report(t, e, e.b, e.head))
		marked(t, e, e.b, e.head)
		s.getLog = func(id logs.LogID, _ uint64) error { // a position in the copy needs no fetch
			if id.ID == e.f.org.Org {
				return errBoom
			}
			return nil
		}
		ok(t, report(t, e, e.b, first))
		marked(t, e, e.b, e.head)
	})
	t.Run("fork", func(t *testing.T) {
		e := setup(t)
		o, _ := e.b.e.Org(e.f.org.Org)
		want(t, report(t, e, e.b, logs.LogRef{Seq: o.Head().Seq, Hash: logs.Hash{1}}), sync.ErrFork)
	})
	t.Run("rollback", func(t *testing.T) {
		e := setup(t)
		want(t, report(t, e, e.b, beyond(e)), sync.ErrRollback)
	})
	t.Run("fetch fails", func(t *testing.T) {
		e := setup(t)
		e.b.withFaults(failOn("GetLog", e.f.org.Org))
		want(t, report(t, e, e.b, beyond(e)), errBoom)
	})
	t.Run("refused", func(t *testing.T) {
		e := setup(t)
		s := e.b.withSpy()
		s.getLog = func(id logs.LogID, _ uint64) error {
			if id.ID == e.f.org.Org {
				return sync.ErrForbidden
			}
			return nil
		}
		ok(t, report(t, e, e.b, beyond(e)))
		marked(t, e, e.b, beyond(e))
		s.getLog = nil
		_, err := e.b.e.SyncOrg(e.f.w.ctx, e.f.org.Org)
		want(t, err, sync.ErrRollback)
	})
	t.Run("only invited", func(t *testing.T) { // OI-338
		e := setup(t)
		w, org := e.f.w, e.f.org.Org
		ok(t, e.b.e.JoinOrg(w.ctx, e.f.rejoin(t, e.b)))
		ok(t, report(t, e, e.b, beyond(e)))
		marked(t, e, e.b, beyond(e))
		fresh := w.device(e.c.d, e.c.tr, sync.JoinedRecovery) // knows the org only since now: its copy ends with the genesis
		ok(t, fresh.e.PinOrg(w.ctx, e.f.org))
		_, err := fresh.e.SyncOrg(w.ctx, org)
		ok(t, err)
		ok(t, report(t, e, fresh, beyond(e)))
		marked(t, e, fresh, beyond(e))
		ok(t, e.f.a.e.AddMember(w.ctx, e.f.a.d, org, acct(e.b)))
		for _, x := range []*dev{e.b, fresh} { // the mark that both keep is on no log
			_, err = x.e.SyncOrg(w.ctx, org)
			want(t, err, sync.ErrFork)
		}
	})
	t.Run("not pinned", func(t *testing.T) {
		e := setup(t)
		e.f.org.Org = logs.NewID() // an org only the other device knows
		ref := logs.LogRef{Seq: 3, Hash: logs.Hash{7}}
		ok(t, report(t, e, e.b, ref))
		marked(t, e, e.b, ref)
		want(t, report(t, e, e.b, logs.LogRef{Seq: 3, Hash: logs.Hash{1}}), sync.ErrFork)
	})
	t.Run("waits for an anchor", func(t *testing.T) {
		e := setup(t)
		w, a := e.f.w, e.f.a
		ok(t, a.e.SyncVaultLog(w.ctx, a.vault))
		out, err := a.d.Rotate(logs.ReasonScheduled, a.e.VaultLog(a.vault))
		ok(t, err)
		ok(t, a.e.Publish(w.ctx, out)) // alice's entries in the org log wait for her anchor
		_, err = e.b.e.SyncOrg(w.ctx, e.f.org.Org)
		want(t, err, logs.ErrAnchorPending)
		ok(t, report(t, e, e.b, e.head)) // the copy that was read holds the position
		marked(t, e, e.b, e.head)
		e.c.reopen() // no copy at all: the served log waits
		ok(t, report(t, e, e.c, e.head))
		marked(t, e, e.c, e.head)
		ok(t, report(t, e, e.c, beyond(e))) // the sync that ends the wait must hold it
		marked(t, e, e.c, beyond(e))
		e.b.reopen() // the same with a pin
		want(t, report(t, e, e.b, logs.LogRef{Seq: e.head.Seq, Hash: logs.Hash{1}}), sync.ErrFork)
	})
}

// TestHandoverOrgConflict (07 HO-1, HO-3): the position of an org that the other device pinned under another genesis
// names another log. The org is reported, and its position is neither compared nor kept.
func TestHandoverOrgConflict(t *testing.T) {
	f := newFam(t)
	b := f.join(t, "bob")
	h, err := sync.DecodeHandover(b.e.Handover())
	ok(t, err)
	before := b.e.State().Logs.Orgs
	h.Orgs[0].Org.Genesis = logs.Hash{1}
	h.Logs.Orgs = []sync.LogHWM{{ID: f.org.Org, HWM: logs.LogRef{Seq: 99, Hash: logs.Hash{2}}}}
	ids, err := b.e.MergeHandover(f.w.ctx, h.Encode())
	ok(t, err)
	if !slices.Equal(ids, []logs.ID{f.org.Org}) {
		t.Fatalf("conflicts %v", ids)
	}
	if got := b.e.State().Logs.Orgs; !slices.Equal(got, before) {
		t.Fatalf("marks %+v, had %+v", got, before)
	}
}
