package sync_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// serveCosig makes the transport serve one co-signature of the server's current head by k at time.
func serveCosig(t *testing.T, w *world, x *dev, tt *tl, k *crypto.AuthorityKeys, time uint64) {
	t.Helper()
	h, err := w.srv.Session(acct(x)).GetTreeHead(w.ctx)
	ok(t, err)
	c := tlog.Cosign(k, tlog.NewHead(origin, h.Size, h.Root), time)
	tt.head = func(x tlog.Served) tlog.Served {
		x.Cosigs = []tlog.ServedCosig{{Size: h.Size, Root: h.Root, Cosig: c.Encode()}}
		return x
	}
}

// TestRule_TL15_CosigAhead: a co-signature whose time lies more than 600 seconds after the holder's clock is neither
// kept nor counted, also on a device that just verified it (TL-10, where nothing else bounds its freshness); 600
// seconds ahead is accepted. Its head is still compared with the view: a co-signed split is an alarm whatever its
// time.
func TestRule_TL15_CosigAhead(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	ok(t, a.e.SetWitnesses([]crypto.Kid{k.Kid()}, 1))
	tt := a.transparent()
	for _, time := range []uint64{w.clock + tlog.MaxAhead + 1, 1 << 63, ^uint64(0)} {
		serveCosig(t, w, a, tt, k, time)
		st := a.mustSync()
		if st.Witnessed != 0 || st.Witnesses[0].Size != 0 || st.Witnesses[0].Time != 0 {
			t.Fatalf("time %d: co-signature kept %+v", time, st)
		}
		want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
	}
	serveCosig(t, w, a, tt, k, w.clock+tlog.MaxAhead)
	st := a.mustSync()
	if st.Witnessed == 0 || st.Witnesses[0].Time != w.clock+tlog.MaxAhead || st.Witnesses[0].Stale {
		t.Fatalf("600 seconds ahead refused: %+v", st)
	}
	ok(t, a.e.CheckOwn())

	// A split co-signed by a witness whose clock runs a day ahead.
	rotate(t, a)
	fake := tlog.Root([]tlog.Hash{{9}})
	c := tlog.Cosign(k, tlog.NewHead(origin, 1, fake), w.clock+sync.StaleAfter)
	tt.head = func(h tlog.Served) tlog.Served {
		h.Cosigs = []tlog.ServedCosig{{Size: 1, Root: fake, Cosig: c.Encode()}}
		return h
	}
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmSplit)
}

// TestRule_TL15_KeptAhead: a state written before TL-15 may keep a co-signature whose time lay more than 600 seconds
// after its verification. It counts as stale (TL-9) and not as fresh (TL-10), its size still counts for the witnessed
// size, and the witness's next valid co-signature of the same size replaces it although its time is earlier. One
// exactly 600 seconds ahead is a valid one: fresh, and not replaced by an earlier time.
func TestRule_TL15_KeptAhead(t *testing.T) {
	for _, ahead := range []uint64{tlog.MaxAhead + 1, sync.StaleAfter * 365, tlog.MaxAhead} {
		w := newWorld(t)
		a := w.create("a")
		k := w.witness()
		ok(t, a.e.SetWitnesses([]crypto.Kid{k.Kid()}, 1))
		tt := a.transparent()
		serveCosig(t, w, a, tt, k, w.clock)
		size := a.mustSync().Witnessed
		// The state as an older client wrote it.
		st := a.e.State()
		st.Tlog.Witnesses[0].Time = st.Tlog.Witnesses[0].Seen + ahead
		b, err := sync.SealState(a.key, st)
		ok(t, err)
		ok(t, a.store.Save(sync.StateFile, b))
		a.reopenWith(tt)
		w.clock++
		tt.head = func(h tlog.Served) tlog.Served { h.Cosigs = nil; return h }
		got := a.mustSync()
		valid := ahead == tlog.MaxAhead
		if got.Witnessed != size || got.Witnesses[0].Stale == valid {
			t.Fatalf("ahead %d: kept co-signature %+v", ahead, got)
		}
		if valid {
			ok(t, a.e.CheckOwn())
		} else {
			want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
		}
		// A day later it is stale for both reasons.
		w.clock += sync.StaleAfter
		if !a.e.Transparency().Witnesses[0].Stale {
			t.Fatalf("ahead %d: not stale a day later", ahead)
		}
		w.clock -= sync.StaleAfter
		// The witness co-signs the same head again, at its now correct clock.
		serveCosig(t, w, a, tt, k, w.clock)
		got = a.mustSync()
		if replaced := got.Witnesses[0].Time == w.clock; replaced == valid {
			t.Fatalf("ahead %d: replaced %v by an earlier time %+v", ahead, replaced, got)
		}
		if got.Witnesses[0].Stale || got.Witnessed != size {
			t.Fatalf("ahead %d: after the next co-signature %+v", ahead, got)
		}
		ok(t, a.e.CheckOwn())
	}
}

// TestRule_TL15_KeptAheadLater: a kept co-signature ahead of its verification is also replaced by a later time.
func TestRule_TL15_KeptAheadLater(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	ok(t, a.e.SetWitnesses([]crypto.Kid{k.Kid()}, 1))
	tt := a.transparent()
	serveCosig(t, w, a, tt, k, w.clock)
	a.mustSync()
	st := a.e.State()
	seen := st.Tlog.Witnesses[0].Seen
	st.Tlog.Witnesses[0].Time = seen + tlog.MaxAhead + 1
	b, err := sync.SealState(a.key, st)
	ok(t, err)
	ok(t, a.store.Save(sync.StateFile, b))
	a.reopenWith(tt)
	w.clock += 2
	serveCosig(t, w, a, tt, k, seen+tlog.MaxAhead+2)
	if got := a.mustSync().Witnesses[0]; got.Time != seen+tlog.MaxAhead+2 || got.Stale {
		t.Fatalf("not replaced by a later time: %+v", got)
	}
	ok(t, a.e.CheckOwn())
}
