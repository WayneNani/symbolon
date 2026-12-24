package sync_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// cosigners returns n classical co-signers w1, w2, … in ascending order.
func cosigners(n int) []tlog.Cosigner {
	out := make([]tlog.Cosigner, n)
	for i := range out {
		out[i] = memserver.NewCosigner(fmt.Sprintf("w%d", i+1), true).Cosigner
	}
	return out
}

// seen returns co-signers as the state keeps them.
func seen(cs ...tlog.Cosigner) []sync.CosignerSeen {
	var out []sync.CosignerSeen
	for _, c := range cs {
		out = append(out, sync.CosignerSeen{Name: c.Name(), Keys: c.Keys()})
	}
	return out
}

// counting counts the head requests of a transparency transport.
type counting struct {
	*tl
	heads int
}

func (c *counting) GetTreeHead(ctx context.Context, origin string) (tlog.Served, error) {
	c.heads++
	return c.tl.GetTreeHead(ctx, origin)
}

func TestTransparencyWitnessBounds(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	eight := cosigners(tlog.MaxWitnesses)
	ok(t, a.e.SetWitnesses(eight, 1, nil))
	if st := a.e.Transparency(); st.Threshold != 1 || len(st.Witnesses) != tlog.MaxWitnesses {
		t.Fatalf("status %+v", st)
	}
	// Given in descending order, stored sorted: the state reopens.
	ok(t, a.e.SetWitnesses([]tlog.Cosigner{eight[2], eight[1], eight[0]}, 2, nil))
	a.reopen()
	if st := a.e.Transparency(); st.Witnesses[0].Name() != "w1" || st.Threshold != 2 {
		t.Fatalf("after reopening %+v", st)
	}
	st := a.e.State()
	st.Tlog.Witnesses, st.Tlog.Threshold = seen(eight...), 1
	ok(t, decodeErr(st))
	// The handover's part: eight distinct witnesses with a smaller threshold are valid.
	_, err := sync.DecodeHandover(forgedHandoverSized(t, a, 1, tlog.Hash{}, eight, 1))
	ok(t, err)
}

func decodeErr(st *sync.ClientState) error {
	_, err := sync.DecodeState(st.Encode())
	return err
}

func TestTransparencyFailedOperationKeepsWitnesses(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "b")
	k := w.witness()
	a.requires(1, k)
	tt := a.transparent()
	w.cosign(k)
	a.mustSync()
	size := a.e.Transparency().Witnesses[0].Size
	// A sync that verifies a newer co-signature and then fails keeps the persisted witness state.
	rotate(t, b)
	w.cosign(k)
	fa := &faulty{Transport: a.tr, hook: failOn("GetLog", acct(b))}
	e, err := a.open(func(c *sync.Config) { c.Transport = fa; c.Transparency = tt })
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	want(t, err, errBoom)
	if got := e.Transparency().Witnesses[0].Size; got != size {
		t.Fatalf("witness size %d after a failed sync, want %d", got, size)
	}
	// A failed acknowledgement keeps them too.
	tt.errLeaves = errBoom
	want(t, e.AcceptTransparency(w.ctx), errBoom)
	if got := e.Transparency().Witnesses[0].Size; got != size {
		t.Fatalf("witness size %d after a failed accept", got)
	}
}

func TestTransparencyPinUnknownAccount(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	// A pin without a position of an account the tree does not know asks for nothing.
	a.resealState(func(s *sync.ClientState) {
		s.Peers = append(s.Peers, sync.Pin{Account: logs.AccountRef{Account: logs.ID{0xff}}, State: sync.PinSeen})
	})
	a.transparent()
	a.mustSync()
}

func TestTransparencyPagination(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	own := mustLeaves(t, w, uint64(a.d.Log().Len()))
	tree := append([][]byte(nil), own...)
	for i := range tlog.LeavesPage + 100 {
		tree = append(tree, tlog.NewLeaf(logs.ID{byte(i), byte(i >> 8), 1}, 0, tlog.Hash{1}).Encode())
	}
	tt.tree = tree
	widest := uint64(0)
	tt.leaves = func(start, end uint64, in [][]byte) [][]byte {
		widest = max(widest, end-start)
		return in
	}
	st := a.mustSync()
	if st.Size != uint64(len(tree)) || widest > tlog.LeavesPage {
		t.Fatalf("size %d, widest request %d", st.Size, widest)
	}
	// A second page larger than asked for is refused by the engine, not only by the view.
	e, err := a.open(func(c *sync.Config) {
		c.Store = sync.NewMemStore()
		c.Transparency = &tl{s: w.srv.Session(acct(a)), tree: tree, leaves: func(start, _ uint64, in [][]byte) [][]byte {
			if start > 0 {
				return append(in, in[0])
			}
			return in
		}}
	})
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	want(t, err, sync.ErrMalformed)
	// Short pages are followed up.
	e, err = a.open(func(c *sync.Config) {
		c.Store = sync.NewMemStore()
		c.Transparency = &tl{s: w.srv.Session(acct(a)), tree: tree, leaves: func(_, _ uint64, in [][]byte) [][]byte {
			return in[:1]
		}}
	})
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	ok(t, err)
	// A head of exactly the view limit is fetched (and fails on the missing leaves, not on the limit).
	e, err = a.open(func(c *sync.Config) {
		c.Store = sync.NewMemStore()
		c.Transparency = &tl{s: w.srv.Session(acct(a)), head: func(h tlog.Served) tlog.Served {
			h.Size = tlog.MaxViewLeaves
			return h
		}}
	})
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	if err == nil || errorsIs(err, tlog.ErrTooLarge) {
		t.Fatalf("head at the limit: %v", err)
	}
}

func TestTransparencyCosigDetails(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	a.requires(1, k)
	tt := a.transparent()
	w.cosign(k)
	// A co-signature of the view's own size needs no proof.
	tt.errProof = errBoom
	a.mustSync()
	tt.errProof = nil
	rotate(t, a)
	// The same head co-signed later replaces the time, earlier does not; a smaller size does not replace a larger one,
	// whatever its time.
	for _, tc := range []struct{ size, time, wantSize, wantTime uint64 }{
		{2, w.clock, 2, w.clock},
		{2, w.clock + 7, 2, w.clock + 7},
		{2, w.clock - 7, 2, w.clock + 7},
		{1, w.clock + 100, 2, w.clock + 7},
	} {
		tt.serves(w.record(k, tc.size, mustRoot(t, w, tc.size), tc.time))
		if got := a.mustSync().Witnesses[0]; got.Size != tc.wantSize || got.Time != tc.wantTime || got.Problem != nil {
			t.Fatalf("%+v: %+v", tc, got)
		}
	}
}

// TestRule_TL15_CosigAhead: a record with a line more than 600 seconds after the holder's clock is neither kept nor
// counted, also on a device that just verified it (TL-10, where nothing else bounds its freshness); 600 seconds ahead is
// accepted. Lines more than 300 seconds apart (CO-2) and a missing line (CO-1) do not count either. The checkpoint is still compared with the
// view: a co-signed split is an alarm whatever its time.
func TestRule_TL15_CosigAhead(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	a.requires(1, k)
	tt := a.transparent()
	root := mustRoot(t, w, 1)
	apart := func(root tlog.Hash) tlog.Record {
		n := w.srv.LogNote(1, root)
		early, err := tlog.ParseNote(k.Record(n, w.clock-tlog.MaxCosignSpread-1).Note, treeOrigin)
		ok(t, err)
		now, err := tlog.ParseNote(k.Record(n, w.clock).Note, treeOrigin)
		ok(t, err)
		n.Lines = append(n.Lines, early.Lines[1], now.Lines[2])
		return tlog.Record{Name: k.Name(), Note: n.Encode()}
	}
	fake := tlog.Root([]tlog.Hash{{9}})
	badLog := w.record(k, 1, root, w.clock)
	n, err := tlog.ParseNote(badLog.Note, treeOrigin)
	ok(t, err)
	n.Lines[0] = w.srv.LogNote(1, fake).Lines[0] // CO-4
	badLog.Note = n.Encode()
	for _, tc := range []struct {
		r   tlog.Record
		err error
	}{
		{w.record(k, 1, root, w.clock+tlog.MaxAhead+1), tlog.ErrAhead},
		{w.record(k, 1, root, 1<<63-1), tlog.ErrAhead},
		{apart(root), tlog.ErrSpread},
		{without(t, w.record(k, 1, root, w.clock), 2), tlog.ErrUncosigned},
		{without(t, w.record(k, 1, fake, w.clock), 2), tlog.ErrUncosigned}, // not compared
		{badLog, tlog.ErrMalformed},
	} {
		tt.serves(tc.r)
		st := a.mustSync()
		if got := st.Witnesses[0]; st.Witnessed != 0 || got.Size != 0 || got.Time != 0 || !errors.Is(got.Problem, tc.err) {
			t.Fatalf("%v: record kept %+v", tc.err, st)
		}
		want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
	}
	tt.serves(w.record(k, 1, root, w.clock+tlog.MaxAhead))
	st := a.mustSync()
	if st.Witnessed == 0 || st.Witnesses[0].Time != w.clock+tlog.MaxAhead || st.Witnesses[0].Stale {
		t.Fatalf("600 seconds ahead refused: %+v", st)
	}
	ok(t, a.e.CheckOwn())
	tt.serves(w.record(k, 1, root, w.clock+tlog.MaxAhead+1))
	if got := a.mustSync().Witnesses[0]; got.Time != w.clock+tlog.MaxAhead {
		t.Fatalf("replaced by a record that does not count: %+v", got)
	}

	// A split co-signed by a witness whose clock runs a day ahead, or with lines far apart.
	rotate(t, a)
	for _, r := range []tlog.Record{w.record(k, 1, fake, w.clock+sync.StaleAfter), apart(fake)} {
		tt.serves(r)
		_, err := a.tsync()
		a.alarmed(err, sync.AlarmSplit)
		tt.head = nil
		ok(t, a.e.AcceptTransparency(w.ctx))
	}
}

func mustRoot(t *testing.T, w *world, n uint64) tlog.Hash {
	t.Helper()
	return tlog.Root(treeHashes(mustLeaves(t, w, n)))
}

func errorsIs(err, target error) bool {
	for e := err; e != nil; {
		if e == target {
			return true
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}

func TestTransparencyBookkeeping(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "b")
	a2 := a.pair("a2")
	tt := a.transparent()
	a.mustSync()
	// The own tag is recorded as compared; the floor of a pairing is cleared once reached.
	tag := tlog.Tag(acct(a))
	if c, n := a.e.State().Tlog.View.Checked(tag); c != n || n == 0 {
		t.Fatalf("own tag checked %d of %d", c, n)
	}
	a2.transparent()
	_, err := a2.e.MergeHandover(w.ctx, a.e.Handover())
	ok(t, err)
	if a2.e.State().Tlog.Floor == nil {
		t.Fatal("no floor")
	}
	a2.mustSync()
	if a2.e.State().Tlog.Floor != nil {
		t.Fatal("floor kept after it was reached")
	}
	// Nothing new: neither the own log nor b's is fetched.
	fa := &faulty{Transport: a.tr, hook: func(op string, id logs.ID) error {
		if op == "GetLog" {
			return errBoom
		}
		return nil
	}}
	e, err := a.open(func(c *sync.Config) { c.Transport = fa; c.Transparency = tt })
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	ok(t, err)
	_ = b
	// Without witnesses no own leaf is pending, however long it waits.
	w.clock += 3 * sync.StaleAfter
	if st := a.mustSync(); st.OwnStale || a.e.State().Tlog.Pending != 0 {
		t.Fatal("own leaf pending without witnesses")
	}
}

func TestTransparencyOwnAppendedAfterHead(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a2 := a.pair("a2")
	a2.transparent()
	a2.mustSync()
	rotate(t, a)
	first := w.srv.Writes()
	rotate(t, a)
	// a2's head misses a's newest entry (appended after the head was fetched); fetching the own log brings both.
	a2.reopenWith(&tl{s: w.srv.Session(acct(a)).AsOf(first)})
	a2.mustSync()
	if a2.d.Log().Len() != a.d.Log().Len() {
		t.Fatal("a2 did not fetch the own log")
	}
}

func TestTransparencyPendingWitness(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	a.requires(1, k)
	a.transparent()
	w.cosign(k)
	a.mustSync()
	rotate(t, a)
	rotate(t, a) // the own newest leaf lies two above the witnessed size
	a.mustSync()
	w.clock += sync.StaleAfter
	if st := a.mustSync(); !st.OwnStale {
		t.Fatal("own leaf above the witnessed size not stale")
	}
}

func TestTransparencyGateScansOnce(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "b"), f.join(t, "c")
	ct := &counting{tl: &tl{s: w.srv.Session(acct(a))}}
	a.reopenWith(ct)
	v := a.sharedVault(t)
	ct.heads = 0
	a.grant(t, v, logs.RoleRead, b, c)
	if ct.heads != 1 {
		t.Fatalf("%d head requests for one grant", ct.heads)
	}
}

func TestTransparencyAlarmWrites(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	a.mustSync()
	before := a.e.State().Counter
	tt.head = func(h tlog.Served) tlog.Served { h.Root[0] ^= 1; return h }
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmSplit)
	if got := a.e.State().Counter; got != before+1 {
		t.Fatalf("counter %d after the alarm, want %d", got, before+1)
	}
	_, err = a.tsync()
	want(t, err, sync.ErrTransparency)
	if got := a.e.State().Counter; got != before+1 {
		t.Fatal("the same alarm was written again")
	}
	// CheckOwn without a transport, with a transparency state.
	e, err := a.open(func(c *sync.Config) {})
	ok(t, err)
	want(t, e.CheckOwn(), sync.ErrInvalid)
}

func TestTransparencyRecentEdges(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	a.requires(1, k)
	tt := a.transparent()
	a.mustSync()
	// The witness's clock runs ahead within the tolerance (TL-15): its co-signature is verified now and then not again
	// for a day.
	tt.serves(w.record(k, 1, mustRoot(t, w, 1), w.clock+tlog.MaxAhead))
	a.mustSync()
	ok(t, a.e.CheckOwn())
	tt.head = nil
	w.clock += sync.StaleAfter + 1
	a.mustSync()
	want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
	// A co-signature made more than a day ago, verified now.
	b := w.create("b")
	b.requires(1, k)
	bt := b.transparent()
	bt.serves(w.record(k, 2, mustRoot(t, w, 2), w.clock-sync.StaleAfter-1))
	b.mustSync()
	want(t, b.e.CheckOwn(), sync.ErrUnwitnessed)
}

func TestTransparencyGossipEdges(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a2 := a.pair("a2")
	// A record without a tree head (a's device has no transparency) at a device with a view.
	_, err := a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	t2 := a2.transparent()
	a2.mustSync()
	ok(t, a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	// A record with a larger head at a device with a transparency state but no transport: not compared.
	a.transparent()
	a.mustSync()
	w.create("x")
	a.mustSync()
	w.clock += sync.GossipInterval
	_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	e, err := a2.open(func(c *sync.Config) {})
	ok(t, err)
	ok(t, e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	// A head of the same size is compared without a new scan.
	a2.reopenWith(t2)
	a2.mustSync()
	w.clock += sync.GossipInterval
	_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	t2.errHead = errBoom
	ok(t, a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	t2.errHead = nil
	// A smaller head too (a2 scanned further than a).
	w.create("x2")
	a2.mustSync()
	w.clock += sync.GossipInterval
	_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	t2.errHead = errBoom
	ok(t, a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	t2.errHead = nil
	// A larger head: a2 scans, and is shown a tree that does not extend a's head.
	w.create("y")
	a.mustSync()
	w.clock += sync.GossipInterval
	_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	honest := mustLeaves(t, w, a.e.Transparency().Size)
	fake := append([][]byte(nil), honest[:a2.e.Transparency().Size]...)
	for len(fake) < len(honest) {
		fake = append(fake, tlog.NewLeaf(logs.ID{byte(len(fake)), 9}, 0, tlog.Hash{3}).Encode())
	}
	t2.tree = fake
	err = a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch())
	a2.alarmed(err, sync.AlarmSplit)
}

func TestTransparencyFloorKept(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a.transparent()
	a.mustSync()
	size := a.e.Transparency().Size
	a5 := a.pair("a5")
	_, err := a5.e.MergeHandover(w.ctx, forgedHandoverSized(t, a, size+100, tlog.Hash{2}, nil, 0))
	ok(t, err)
	// A smaller floor of another tree arrives later: the larger one is kept, so the alarm is the rollback.
	_, err = a5.e.MergeHandover(w.ctx, forgedHandoverSized(t, a, size, tlog.Hash{5}, nil, 0))
	ok(t, err)
	a5.transparent()
	_, err = a5.tsync()
	a5.alarmed(err, sync.AlarmRollback)
}

func TestTransparencySetWitnessesEffects(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k1, k2 := w.witness(), w.witness()
	a.requires(1, k1, k2)
	a.transparent()
	w.cosign(k1)
	if st := a.mustSync(); st.Witnessed != st.Size {
		t.Fatal("one of one required witness")
	}
	// Raising the threshold recomputes the witnessed size at once.
	a.requires(2, k1, k2)
	if st := a.e.Transparency(); st.Witnessed != 0 {
		t.Fatalf("witnessed %d with one of two co-signatures", st.Witnessed)
	}
	// A failing store reports the failure.
	e, err := a.open(func(c *sync.Config) { c.Store = failingStore{Store: a.store, save: errBoom} })
	ok(t, err)
	want(t, e.SetWitnesses(nil, 0, nil), errBoom)
}

func TestTransparencyAcceptResetsWitnesses(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	w.create("b")
	w.create("c")
	k := w.witness()
	a.requires(1, k)
	tt := a.transparent()
	w.cosign(k)
	a.mustSync()
	// The server shows a smaller tree that holds only a's entries; the user acknowledges it. The witness's
	// co-signature of the larger tree belongs to the dropped view: the state must stay valid (witnessed ≤ size).
	var own [][]byte
	for _, enc := range mustLeaves(t, w, a.e.Transparency().Size) {
		l, _ := tlog.DecodeLeaf(enc)
		if l.Account == tlog.Tag(acct(a)) {
			own = append(own, enc)
		}
	}
	tt.tree = own
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmRollback)
	ok(t, a.e.AcceptTransparency(w.ctx))
	if st := a.e.Transparency(); st.Witnessed > st.Size || st.Witnesses[0].Size != 0 {
		t.Fatalf("after accepting the smaller tree %+v", st)
	}
	a.transparent()
}

// TestTransparencyOrigin (CP-1): the origin follows from the server URL as the user typed it.
func TestTransparencyOrigin(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	w.cosign(k)
	var e *sync.Engine
	for server, wantErr := range map[string]error{origin + "/": nil, "https://other.example.org": sync.ErrGeneration, "no url": tlog.ErrMalformed} {
		var err error
		e, err = a.open(func(c *sync.Config) {
			c.Store, c.Server = sync.NewMemStore(), server
			c.Transparency = &tl{s: w.srv.Session(acct(a))}
		})
		ok(t, err)
		ok(t, e.SetWitnesses([]tlog.Cosigner{k.Cosigner}, 1, nil))
		st, err := e.SyncTransparency(w.ctx)
		if !errors.Is(err, wantErr) || (err == nil) != (st.Size > 0 && st.Witnessed == st.Size) {
			t.Fatalf("server %q: %v, %+v", server, err, st)
		}
	}
}

// TestTransparencyAfterSwitch (TL-7a): the server logged both branches of a forked account log (in an order that
// mixes them); after the user accepted the resolution the own account's positions of the fork are waived, so no
// alarm stays, and positions logged later are compared again.
func TestTransparencyAfterSwitch(t *testing.T) {
	w, x, y, offline, codes := forkedPair(t)
	acct := x.d.Log().Account()
	branch := w.srv
	// The server logs y's entry as well (it showed y the other branch).
	branch.LogLeaf(acct, offline.Account[0].Seq, offline.Account[0].Hash())
	tt := &tl{s: branch.Session(acct)}
	y.reopenWith(tt)
	want(t, y.e.AcknowledgeSwitch(w.ctx), sync.ErrInvalid) // no switch yet
	_, err := y.e.SyncTransparency(w.ctx)
	want(t, err, sync.ErrTransparency)
	resolve(t, w, x, offline.Account[0].Ref(), codes[0])
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	ok(t, y.e.AcknowledgeSwitch(w.ctx))
	st, err := y.e.SyncTransparency(w.ctx)
	ok(t, err)
	if st.Alarm != nil || st.Baseline != 0 || len(st.Conflicts) == 0 {
		t.Fatalf("after the switch %+v", st)
	}
	for _, c := range st.Conflicts { // the own account's conflicts are acknowledged by the switch, not by a baseline
		if !c.Acknowledged {
			t.Fatalf("unacknowledged conflict %+v", c)
		}
	}
	// Later entries of the accepted branch are compared again.
	out, err := x.d.AddCredential([]byte("later"), "later")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	_, err = y.e.SyncAccount(w.ctx)
	ok(t, err)
	_, err = y.e.SyncTransparency(w.ctx)
	ok(t, err)
	branch.LogLeaf(acct, y.d.Log().Len(), logs.Hash{1}) // the server logs a forged next entry
	_, err = y.e.SyncTransparency(w.ctx)
	want(t, err, sync.ErrTransparency)
	// An alarm of another kind is not reset by a switch (the honest tree would reset fine), even when it names the
	// own account (the rollback of TL-4c).
	ownTag := tlog.Tag(acct)
	for _, tag := range []*tlog.Hash{nil, &ownTag} {
		y.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = &sync.Alarm{Kind: sync.AlarmRollback, Tag: tag} })
		y.reopenWith(tt)
		counter := y.e.State().Counter
		want(t, y.e.AcknowledgeSwitch(w.ctx), sync.ErrTransparency)
		if a := y.e.Transparency().Alarm; a == nil || a.Kind != sync.AlarmRollback || a.At != 0 || y.e.State().Counter != counter {
			t.Fatalf("the alarm was touched: %+v", a)
		}
	}
	// A failing scan fails the acknowledgement and keeps the state, also when the server answers the next request.
	y.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = nil })
	tt.errHead = errBoom
	y.reopenWith(tt)
	counter := y.e.State().Counter
	want(t, y.e.AcknowledgeSwitch(w.ctx), errBoom)
	if y.e.State().Counter != counter {
		t.Fatal("a failed scan wrote the state")
	}
	tt.errHead = nil
	y.reopenWith(&failFirst{tl: tt})
	want(t, y.e.AcknowledgeSwitch(w.ctx), errBoom)
	if y.e.State().Counter != counter {
		t.Fatal("a failed scan wrote the state")
	}
	// Without a transport it does nothing.
	y.reopen()
	want(t, y.e.AcknowledgeSwitch(w.ctx), sync.ErrInvalid)
}

// TestTreeSyncNotSaved (07 CS-10): a transparency sync whose state write fails leaves the state in memory as it was,
// also when the tree has no new leaves and the sync therefore works on the stored view: the positions it compared do not
// count as compared.
func TestTreeSyncNotSaved(t *testing.T) {
	w, x, y, offline, codes := forkedPair(t)
	acct := x.d.Log().Account()
	w.srv.LogLeaf(acct, offline.Account[0].Seq, offline.Account[0].Hash())
	resolve(t, w, x, offline.Account[0].Ref(), codes[0])
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	// The acknowledgement stores the whole view (first write), then a sync without new leaves compares it (second).
	store := &onceStore{Store: y.store, failed: true}
	var stored []byte
	heads := 0
	tt := &tl{s: w.srv.Session(acct)}
	tt.head = func(h tlog.Served) tlog.Served {
		if heads++; heads == 2 {
			stored, store.failed = y.e.State().Encode(), false
		}
		return h
	}
	var err error
	y.e, err = y.open(func(c *sync.Config) { c.Transparency, c.Store = tt, store })
	ok(t, err)
	want(t, y.e.AcknowledgeSwitch(w.ctx), errBoom)
	if !bytes.Equal(y.e.State().Encode(), stored) {
		t.Fatal("a failed state write changed the state in memory")
	}
	y.mustSync()
}

// failFirst fails the first head request of a transparency transport.
type failFirst struct {
	*tl
	failed bool
}

func (f *failFirst) GetTreeHead(ctx context.Context, origin string) (tlog.Served, error) {
	if !f.failed {
		f.failed = true
		return tlog.Served{}, errBoom
	}
	return f.tl.GetTreeHead(ctx, origin)
}

// TestTransparencyAlarmRewritten (TL-7): an alarm found again is not written again; one that differs only in the
// account it names replaces the persisted one.
func TestTransparencyAlarmRewritten(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a.transparent()
	w.srv.LogLeaf(acct(a), 0, logs.Hash{9}) // a forged entry at a's genesis, logged last
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmConflict)
	a.alarmed(a.e.AcceptTransparency(w.ctx), sync.AlarmMismatch)
	found := *a.e.Transparency().Alarm
	if found.Tag == nil || *found.Tag != tlog.Tag(acct(a)) {
		t.Fatalf("alarm %+v", found)
	}
	counter := a.e.State().Counter
	a.alarmed(a.e.AcceptTransparency(w.ctx), sync.AlarmMismatch)
	if a.e.State().Counter != counter {
		t.Fatal("the same alarm was written again")
	}
	untagged := found
	untagged.Tag = nil
	a.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = &untagged })
	a.transparent()
	a.alarmed(a.e.AcceptTransparency(w.ctx), sync.AlarmMismatch)
	if got := a.e.Transparency().Alarm; got.Tag == nil || *got.Tag != *found.Tag {
		t.Fatalf("the alarm naming the account did not replace the one naming none: %+v", got)
	}
}

// TestTransparencySwitchKeepsPeerEvidence (TL-7a): accepting a fork resolution of the own account log acknowledges
// the own account's conflicts only. A conflict the server logged for a pinned peer stays an alarm after the switch, an
// alarm about a peer (or one that names no account) is not reset by a switch, the view is kept (the witnesses'
// co-signatures and a handed-over floor are still compared with it), and only the user's acknowledgement clears the
// peer's conflict.
func TestTransparencySwitchKeepsPeerEvidence(t *testing.T) {
	w, x, y, offline, codes := forkedPair(t)
	own := x.d.Log().Account()
	branch := w.srv
	branch.LogLeaf(own, offline.Account[0].Seq, offline.Account[0].Hash()) // both branches of the own log
	b := w.create("b")
	link(t, w, y, b)
	resolve(t, w, x, offline.Account[0].Ref(), codes[0])
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	_, err := y.e.Contact(w.ctx, acct(b))
	ok(t, err)
	k := w.witness()
	y.requires(1, k)
	tt := y.transparent()
	_, err = y.tsync()
	y.alarmed(err, sync.AlarmConflict) // the own fork
	if a := y.e.Transparency().Alarm; a.Tag == nil || *a.Tag != tlog.Tag(own) {
		t.Fatalf("the own alarm names %+v", a.Tag)
	}
	// The server logs another entry at b's genesis position (the one it shows someone else), then b's own again: the
	// view follows b's entry, only the conflict is left as evidence.
	branch.LogLeaf(acct(b), 0, logs.Hash{9})
	branch.LogLeaf(acct(b), 0, b.d.Log().Entries()[0].Hash())
	w.cosign(k)

	// The switch acknowledges the own conflict only: the checks after the scan find b's.
	y.alarmed(y.e.AcknowledgeSwitch(w.ctx), sync.AlarmConflict)
	st := y.e.Transparency()
	if st.Alarm.Tag == nil || *st.Alarm.Tag != tlog.Tag(acct(b)) {
		t.Fatalf("the peer alarm names %+v", st.Alarm.Tag)
	}
	// An alarm about b is not reset by a switch; nor is one that names no account (a state from before the tag).
	counter := y.e.State().Counter
	want(t, y.e.AcknowledgeSwitch(w.ctx), sync.ErrTransparency)
	if y.e.State().Counter != counter {
		t.Fatal("a refused switch acknowledgement wrote the state")
	}
	y.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = &sync.Alarm{Kind: sync.AlarmConflict} })
	y.reopenWith(tt)
	want(t, y.e.AcknowledgeSwitch(w.ctx), sync.ErrTransparency)

	// The user acknowledges b's conflict; a later switch acknowledgement keeps the view: the witness's co-signature
	// stays, and a handed-over floor is still compared with the view.
	ok(t, y.e.AcceptTransparency(w.ctx))
	if st := y.e.Transparency(); st.Witnesses[0].Size == 0 || st.Alarm != nil {
		t.Fatalf("after the user's acknowledgement %+v", st)
	}
	c := w.create("c") // not monitored: its conflict is evidence, not an alarm, and the switch does not acknowledge it
	branch.LogLeaf(acct(c), 0, logs.Hash{8})
	ok(t, y.e.AcknowledgeSwitch(w.ctx))
	st = y.e.Transparency()
	if st.Witnesses[0].Size == 0 || st.Alarm != nil {
		t.Fatalf("the switch dropped the witnesses' co-signatures %+v", st)
	}
	acked := map[tlog.Hash]bool{}
	for _, c := range st.Conflicts {
		acked[c.Tag] = c.Acknowledged
	}
	if len(acked) != 3 || !acked[tlog.Tag(own)] || !acked[tlog.Tag(acct(b))] || acked[tlog.Tag(acct(c))] {
		t.Fatalf("acknowledged conflicts %+v", st.Conflicts)
	}
	size := y.e.Transparency().Size
	y.resealState(func(s *sync.ClientState) { s.Tlog.Floor = &sync.TreeRef{Size: size, Root: tlog.Hash{1}} })
	y.reopenWith(tt)
	y.alarmed(y.e.AcknowledgeSwitch(w.ctx), sync.AlarmSplit)
}

// TestTransparencyGateVaultForkResolution: the rotation of a vault fork resolution seals TKs to the members, so the
// key gate runs (TL-8); a failure of it refuses the resolution.
func TestTransparencyGateVaultForkResolution(t *testing.T) {
	f, _, _, _, v := vaultForkFam(t)
	a := f.a
	a.reopenWith(&tl{s: f.w.srv.Session(acct(a)), errHead: errBoom})
	_, err := a.e.ResolveLogFork(f.w.ctx, a.d, vaultID(v), yesFork)
	want(t, err, errBoom)
}

func TestTransparencySwitchAlarmKinds(t *testing.T) {
	w, x, y, offline, codes := forkedPair(t)
	_ = x
	acct := y.d.Log().Account()
	resolve(t, w, x, offline.Account[0].Ref(), codes[0])
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	// A mismatch alarm (explained by the fork) is reset; so is a missing transparency state.
	y.resealState(func(s *sync.ClientState) { s.Tlog = nil })
	y.reopenWith(&tl{s: w.srv.Session(acct)})
	ok(t, y.e.AcknowledgeSwitch(w.ctx))
	own := tlog.Tag(acct)
	y.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = &sync.Alarm{Kind: sync.AlarmMismatch, Tag: &own} })
	y.reopenWith(&tl{s: w.srv.Session(acct)})
	ok(t, y.e.AcknowledgeSwitch(w.ctx))
	ok(t, y.e.AcknowledgeSwitch(w.ctx)) // no alarm
	// So is a split of the own account: the generation before held the other branch (20 CL-1).
	y.resealState(func(s *sync.ClientState) {
		s.Tlog.Former = []tlog.TagLog{{Tag: own, Entries: make([]byte, 32)}}
	})
	y.reopenWith(&tl{s: w.srv.Session(acct)})
	_, err := y.tsync()
	y.alarmed(err, sync.AlarmSplit)
	ok(t, y.e.AcknowledgeSwitch(w.ctx))
	y.mustSync()
	// A mismatch of another account, or of none named, is not explained by the fork.
	for _, tag := range []*tlog.Hash{{1}, nil} {
		y.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = &sync.Alarm{Kind: sync.AlarmMismatch, Tag: tag} })
		y.reopenWith(&tl{s: w.srv.Session(acct)})
		want(t, y.e.AcknowledgeSwitch(w.ctx), sync.ErrTransparency)
	}
}

// TestTransparencyQuietSync: a sync that finds nothing new writes no state (CS-4 counter); one that does, writes.
func TestTransparencyQuietSync(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a.transparent()
	a.mustSync()
	c := a.e.State().Counter
	a.mustSync()
	if a.e.State().Counter != c {
		t.Fatal("an unchanged sync wrote the state")
	}
	w.create("b")
	a.mustSync()
	if a.e.State().Counter != c+1 {
		t.Fatal("a sync with new leaves did not write once")
	}
}

func TestTransparencyDue(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	if !a.e.TransparencyDue() {
		t.Fatal("no scan yet, not due")
	}
	a.transparent()
	a.mustSync()
	if a.e.TransparencyDue() {
		t.Fatal("due right after a scan")
	}
	scanned := a.e.State().Tlog.Scanned
	// A scan before the interval passed is not recorded.
	w.clock += sync.ScanInterval - 1
	a.mustSync()
	if a.e.TransparencyDue() || a.e.State().Tlog.Scanned != scanned {
		t.Fatal("an early scan was recorded")
	}
	w.clock++
	if !a.e.TransparencyDue() {
		t.Fatal("not due after the interval")
	}
	a.mustSync()
	if a.e.TransparencyDue() || a.e.State().Tlog.Scanned != w.clock {
		t.Fatal("a due scan was not recorded")
	}
	// An alarm is due on every refresh.
	a.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = &sync.Alarm{Kind: sync.AlarmRollback} })
	a.reopen()
	if !a.e.TransparencyDue() {
		t.Fatal("an alarm is not due")
	}
}
