package sync_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// tl is the transparency transport of a test device: the honest memserver session, or a substitute tree, with
// switches for the lies of the tests.
type tl struct {
	s         *memserver.Session
	tree      [][]byte // a substitute tree (encoded leaves) instead of the server's
	head      func(tlog.Served) tlog.Served
	leaves    func(start, end uint64, in [][]byte) [][]byte
	proof     func([]tlog.Hash) []tlog.Hash
	errHead   error
	errLeaves error
	errProof  error
}

func (t *tl) GetTreeHead(ctx context.Context, origin string) (tlog.Served, error) {
	if t.errHead != nil {
		return tlog.Served{}, t.errHead
	}
	h, err := t.s.GetTreeHead(ctx, origin)
	if t.tree != nil {
		h = tlog.Served{Size: uint64(len(t.tree)), Root: tlog.Root(treeHashes(t.tree)), LogKey: h.LogKey}
	}
	if t.head != nil {
		h = t.head(h)
	}
	return h, err
}

func (t *tl) GetTreeLeaves(ctx context.Context, start, end uint64) ([][]byte, error) {
	if t.errLeaves != nil {
		return nil, t.errLeaves
	}
	var out [][]byte
	var err error
	if t.tree != nil {
		out = t.tree[start:min(end, uint64(len(t.tree)))]
	} else {
		out, err = t.s.GetTreeLeaves(ctx, start, end)
	}
	if t.leaves != nil {
		out = t.leaves(start, end, out)
	}
	return out, err
}

func (t *tl) GetConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error) {
	if t.errProof != nil {
		return nil, t.errProof
	}
	var p []tlog.Hash
	var err error
	if t.tree != nil {
		p, err = tlog.ConsistencyProof(treeHashes(t.tree)[:to], from)
	} else {
		p, err = t.s.GetConsistencyProof(ctx, from, to)
	}
	if t.proof != nil {
		p = t.proof(p)
	}
	return p, err
}

func treeHashes(enc [][]byte) []tlog.Hash {
	out := make([]tlog.Hash, len(enc))
	for i, b := range enc {
		l, err := tlog.DecodeLeaf(b)
		if err != nil {
			panic(err)
		}
		out[i] = l.Hash()
	}
	return out
}

// transparent reopens the device's engine with a transparency transport and returns it.
func (x *dev) transparent() *tl {
	x.w.t.Helper()
	t := &tl{s: x.w.srv.Session(acct(x))}
	x.reopenWith(t)
	return t
}

func (x *dev) reopenWith(t sync.TransparencyTransport) {
	x.w.t.Helper()
	e, err := x.open(func(c *sync.Config) { c.Transparency = t })
	ok(x.w.t, err)
	x.e = e
}

func (x *dev) tsync() (sync.TransparencyStatus, error) { return x.e.SyncTransparency(x.w.ctx) }

func (x *dev) mustSync() sync.TransparencyStatus {
	x.w.t.Helper()
	st, err := x.tsync()
	ok(x.w.t, err)
	return st
}

// alarmed checks that an operation failed with a transparency alarm of kind, and that the alarm was persisted.
func (x *dev) alarmed(err error, kind string) {
	x.w.t.Helper()
	want(x.w.t, err, sync.ErrTransparency)
	st := x.e.Transparency()
	if st.Alarm == nil || st.Alarm.Kind != kind {
		x.w.t.Fatalf("alarm %+v, want %s", st.Alarm, kind)
	}
}

// witness is a new witness allowed by the server: w1, w2, … (memserver.Cosigner).
func (w *world) witness() *memserver.Cosigner {
	k := memserver.NewCosigner(fmt.Sprintf("w%d", len(w.witnesses)+1), false)
	w.witnesses = append(w.witnesses, k.Cosigner)
	w.srv.SetTransparency(treeOrigin, w.witnesses...)
	return k
}

// cosign co-signs the server's current head with k at the world's clock.
func (w *world) cosign(k *memserver.Cosigner) {
	w.t.Helper()
	ok(w.t, k.Cosign(w.srv, w.clock))
}

// requires makes the device require k of the witnesses.
func (x *dev) requires(k uint64, ws ...*memserver.Cosigner) {
	x.w.t.Helper()
	var cs []tlog.Cosigner
	for _, w := range ws {
		cs = append(cs, w.Cosigner)
	}
	ok(x.w.t, x.e.SetWitnesses(cs, k, nil))
}

// record returns a head as k co-signs it at time, with a line of the log key.
func (w *world) record(k *memserver.Cosigner, size uint64, root tlog.Hash, time uint64) tlog.Record {
	return k.Record(w.srv.LogNote(size, root), time)
}

// without returns a record without the line at index i (0: the log's, then the co-signer's).
func without(t testing.TB, r tlog.Record, i int) tlog.Record {
	t.Helper()
	n, err := tlog.ParseNote(r.Note, treeOrigin)
	ok(t, err)
	n.Lines = slices.Delete(n.Lines, i, i+1)
	return tlog.Record{Name: r.Name, Note: n.Encode()}
}

// serves replaces the co-signers' records.
func (t *tl) serves(rs ...tlog.Record) {
	t.head = func(h tlog.Served) tlog.Served { h.Records = rs; return h }
}

func TestTransparencyOff(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	_, err := a.tsync()
	want(t, err, sync.ErrInvalid)
	want(t, a.e.AcceptTransparency(w.ctx), sync.ErrInvalid)
	want(t, a.e.CheckOwn(), sync.ErrInvalid)
	if st := a.e.Transparency(); st.On || st.Size != 0 {
		t.Fatalf("status %+v", st)
	}
	// SetWitnesses works without a transport (a local setting).
	a.requires(1, memserver.NewCosigner("w1", false))
	a.transparent()
	want(t, a.e.CheckOwn(), sync.ErrUnlogged) // before a sync the state holds only the setting
}

func TestTransparencyScan(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	b := w.create("b")
	link(t, w, a, b)
	_, err := a.e.Contact(w.ctx, acct(b))
	ok(t, err)
	a.transparent()
	want(t, a.e.CheckOwn(), sync.ErrInvalid) // no view yet
	st := a.mustSync()
	n := uint64(a.d.Log().Len() + b.d.Log().Len())
	if !st.On || st.Size != n || st.Alarm != nil || st.Threshold != 0 {
		t.Fatalf("status %+v, want size %d", st, n)
	}
	ok(t, a.e.CheckOwn())
	// The view survives a restart and grows incrementally; b's new entries are compared on the next sync.
	b.rotateAccount(t)
	a.transparent()
	st = a.mustSync()
	if st.Size != uint64(a.d.Log().Len()+b.d.Log().Len()) {
		t.Fatalf("size after b rotated: %d", st.Size)
	}
	st = a.mustSync() // nothing new
	if st.Size != uint64(a.d.Log().Len()+b.d.Log().Len()) {
		t.Fatal("size changed without leaves")
	}
}

// rotateAccount rotates the account's AK and identity (a new account-log entry).
func (x *dev) rotateAccount(t testing.TB) {
	t.Helper()
	rotate(t, x)
}

func TestTransparencyTransportFailures(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	tt.errHead = errBoom
	_, err := a.tsync()
	want(t, err, errBoom)
	want(t, a.e.AcceptTransparency(w.ctx), errBoom)
	tt.errHead = nil
	tt.errLeaves = errBoom
	_, err = a.tsync()
	want(t, err, errBoom)
	tt.errLeaves = nil
	tt.leaves = func(_, _ uint64, _ [][]byte) [][]byte { return nil }
	_, err = a.tsync()
	want(t, err, sync.ErrMalformed)
	tt.leaves = func(_, _ uint64, in [][]byte) [][]byte { return append(in, in[0]) }
	_, err = a.tsync()
	want(t, err, sync.ErrMalformed)
	// Short pages are followed up until the end.
	tt.leaves = func(_, _ uint64, in [][]byte) [][]byte { return in[:1] }
	a.mustSync()
	tt.leaves = nil
	// A head beyond the view limit is refused without an alarm.
	tt.head = func(h tlog.Served) tlog.Served { h.Size = tlog.MaxViewLeaves + 1; return h }
	_, err = a.tsync()
	want(t, err, tlog.ErrTooLarge)
	tt.head = nil
	// A leaf that does not decode is refused without an alarm.
	tt.leaves = func(_, _ uint64, in [][]byte) [][]byte { return [][]byte{{0xff}} }
	w.clock++
	rotate(t, a)
	_, err = a.tsync()
	want(t, err, tlog.ErrMalformed)
	if a.e.Transparency().Alarm != nil {
		t.Fatal("malformed leaves raised an alarm")
	}
}

func TestTransparencyRollbackAndSplit(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	a.mustSync()
	rotate(t, a)
	a.mustSync()
	size := a.e.Transparency().Size
	// The server serves an older tree: rollback, persisted, and every later sync stops at it.
	tt.s = w.srv.Session(acct(a)).AsOf(1)
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmRollback)
	tt.s = w.srv.Session(acct(a))
	_, err = a.tsync()
	want(t, err, sync.ErrTransparency)
	a.transparent()
	if st := a.e.Transparency(); st.Alarm == nil || st.Alarm.Size != size {
		t.Fatalf("alarm after restart %+v", st.Alarm)
	}
	// Acknowledging drops the view and scans again.
	ok(t, a.e.AcceptTransparency(w.ctx))
	if st := a.e.Transparency(); st.Alarm != nil || st.Size != size || st.Baseline != size {
		t.Fatalf("after accept %+v", st)
	}
	// The same size with another root.
	tt = a.transparent()
	tt.head = func(h tlog.Served) tlog.Served { h.Root[0] ^= 1; return h }
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmSplit)
}

func TestTransparencyAlarmPersistence(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	a.mustSync()
	// A failing store keeps the alarm out of the state: the next sync finds it again.
	tt.head = func(h tlog.Served) tlog.Served { h.Root[0] ^= 1; return h }
	e, err := a.open(func(c *sync.Config) {
		c.Transparency = tt
		c.Store = failingStore{Store: a.store, save: errBoom}
	})
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	want(t, err, sync.ErrTransparency)
	if e.Transparency().Alarm != nil {
		t.Fatal("alarm in memory although it was not saved")
	}
	// A second alarm does not replace the first.
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmSplit)
	first := *a.e.Transparency().Alarm
	tt.head = nil
	tt.s = w.srv.Session(acct(a)).AsOf(1)
	_, err = a.tsync()
	want(t, err, sync.ErrTransparency)
	if *a.e.Transparency().Alarm != first {
		t.Fatal("the alarm was replaced")
	}
}

func TestTransparencyWitnesses(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k1, k2 := w.witness(), w.witness()
	other := w.witness()
	for name, tc := range map[string]struct {
		cs []tlog.Cosigner
		k  uint64
		pq *uint64
	}{
		"too many":           {cosigners(tlog.MaxWitnesses + 1), 1, nil},
		"threshold too high": {[]tlog.Cosigner{k1.Cosigner}, 2, nil},
		"threshold 0":        {[]tlog.Cosigner{k1.Cosigner}, 0, nil},
		"the same twice":     {[]tlog.Cosigner{k1.Cosigner, k1.Cosigner}, 1, nil},
		"pq_min above k":     {[]tlog.Cosigner{k1.Cosigner, k2.Cosigner}, 1, new(uint64(2))},
		"none of the kind":   {[]tlog.Cosigner{memserver.NewCosigner("c", true).Cosigner}, 1, new(uint64(1))},
		"no name":            {[]tlog.Cosigner{{}}, 1, nil},
	} {
		if err := a.e.SetWitnesses(tc.cs, tc.k, tc.pq); !errors.Is(err, sync.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a.requires(2, k2, k1)
	tt := a.transparent()
	st := a.mustSync()
	if st.Witnessed != 0 || st.Threshold != 2 || len(st.Witnesses) != 2 || !st.Witnesses[0].Stale {
		t.Fatalf("status before co-signatures %+v", st)
	}
	want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
	w.cosign(k1)
	w.cosign(other) // not configured: ignored
	st = a.mustSync()
	if st.Witnessed != 0 {
		t.Fatal("one of two witnesses counted as two")
	}
	w.cosign(k2)
	st = a.mustSync()
	if st.Witnessed != st.Size || st.Witnesses[0].Stale {
		t.Fatalf("witnessed %d of %d", st.Witnessed, st.Size)
	}
	ok(t, a.e.CheckOwn())
	// A record that is malformed or signs another root changes nothing; the status names the reason.
	size := st.Size
	rotate(t, a)
	n, err := tlog.ParseNote(w.record(k1, size+1, mustRoot(t, w, size+1), w.clock).Note, treeOrigin)
	ok(t, err)
	n.Root[0] ^= 1
	n.Lines[0] = w.srv.LogNote(n.Size, n.Root).Lines[0]
	tt.head = func(h tlog.Served) tlog.Served {
		h.LogKey, h.Records = "", []tlog.Record{{Name: "w1", Note: n.Encode()}, {Name: "w2", Note: []byte{1}}}
		return h
	}
	st = a.mustSync()
	if st.Witnessed != size || !errors.Is(st.Witnesses[0].Problem, tlog.ErrSignature) || !errors.Is(st.Witnesses[1].Problem, tlog.ErrMalformed) {
		t.Fatalf("status %+v", st)
	}
	tt.head = nil
	// Removing a witness keeps the other's co-signature; dropping all switches witnesses off.
	a.requires(1, k1)
	if st := a.e.Transparency(); st.Witnessed == 0 || len(st.Witnesses) != 1 {
		t.Fatalf("after removing one %+v", st)
	}
	a.requires(0)
	ok(t, a.e.CheckOwn())
}

func TestTransparencyWitnessStale(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	a.requires(1, k)
	a.transparent()
	w.cosign(k)
	a.mustSync()
	ok(t, a.e.CheckOwn())
	rotate(t, a)
	st := a.mustSync()
	if st.OwnStale {
		t.Fatal("own leaf stale at once")
	}
	w.clock += sync.StaleAfter
	st = a.mustSync()
	if !st.OwnStale || !st.Witnesses[0].Stale {
		t.Fatalf("staleness %+v", st)
	}
	want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
	w.cosign(k)
	st = a.mustSync()
	if st.OwnStale || st.Witnesses[0].Stale {
		t.Fatalf("after a new co-signature %+v", st)
	}
	ok(t, a.e.CheckOwn())
	// A co-signature the witness made long ago (its clock), verified now, does not count as fresh for a recovery.
	w.clock++
	w.cosign(k)
	w.clock += sync.StaleAfter
	a.mustSync()
	want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
}

func TestTransparencyCosigSplit(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	a.requires(1, k)
	tt := a.transparent()
	a.mustSync()
	rotate(t, a)
	// A co-signed head of another tree of a smaller size: the consistency proof fails.
	fake := tlog.Root([]tlog.Hash{{9}})
	split := w.record(k, 1, fake, w.clock)
	tt.serves(split)
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmSplit)
	tt.head = nil
	ok(t, a.e.AcceptTransparency(w.ctx))
	// A co-signed head larger than the served tree: the server shows this holder an older tree.
	size := a.e.Transparency().Size
	tt.serves(w.record(k, size+5, mustRoot(t, w, size), w.clock))
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmRollback)
	tt.head = nil
	ok(t, a.e.AcceptTransparency(w.ctx))
	rotate(t, a)
	// A transport failure while fetching the proof is no alarm.
	tt.serves(split)
	tt.errProof = errBoom
	_, err = a.tsync()
	want(t, err, errBoom)
}

func TestTransparencyOwnLog(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	a.mustSync()
	// The server logs a second entry at a position of a's log (a fork shown to someone): conflict.
	w.srv.LogLeaf(acct(a), 0, logs.Hash{7})
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmConflict)
	// Acknowledged: the conflict lies below the baseline. The tag then follows the newest branch (the forged
	// entry), which does not match a's log.
	err = a.e.AcceptTransparency(w.ctx)
	a.alarmed(err, sync.AlarmMismatch)
	_ = tt
}

func TestTransparencyOwnUnlogged(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	rotate(t, a)
	tt := a.transparent()
	// The server's tree lacks a's newest entry, which a validated before: unlogged.
	enc, err := w.srv.Session(acct(a)).GetTreeLeaves(w.ctx, 0, uint64(a.d.Log().Len()))
	ok(t, err)
	tt.tree = enc[:len(enc)-1]
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmUnlogged)
}

func TestTransparencyOwnLonger(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a2 := a.pair("a2")
	a2.transparent()
	a2.mustSync()
	// a appends; a2's tree holds more of the own log than its copy: it fetches the log.
	rotate(t, a)
	a2.mustSync()
	if a2.d.Log().Len() != a.d.Log().Len() {
		t.Fatal("a2 did not fetch the logged entries")
	}
	// A server that logs an entry but does not serve it: rollback.
	w.srv.LogLeaf(acct(a), uint64(a.d.Log().Len()), logs.Hash{8})
	_, err := a2.tsync()
	a2.alarmed(err, sync.AlarmRollback)
	a2.alarmed(a2.e.AcceptTransparency(w.ctx), sync.AlarmRollback) // still served short after the reset
}

func TestTransparencyOwnMismatch(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	// A substitute tree whose leaf for a's genesis names another entry.
	tt.tree = [][]byte{tlog.NewLeaf(acct(a), 0, tlog.Hash{5}).Encode()}
	_, err := a.tsync()
	a.alarmed(err, sync.AlarmMismatch)
}

func TestTransparencyAccountSyncFailure(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a2 := a.pair("a2")
	a2.transparent()
	a2.mustSync()
	rotate(t, a)
	f := &faulty{Transport: a2.tr, hook: failOn("GetLog", acct(a))}
	e, err := a2.open(func(c *sync.Config) {
		c.Transport = f
		c.Transparency = &tl{s: w.srv.Session(acct(a))}
	})
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	want(t, err, errBoom)
}

func TestTransparencyPeers(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("a"), w.create("b")
	link(t, w, a, b)
	_, err := a.e.Contact(w.ctx, acct(b))
	ok(t, err)
	tt := a.transparent()
	a.mustSync()
	// b's log grows: compared on the next sync.
	rotate(t, b)
	a.mustSync()
	// A conflict in b's tag.
	w.srv.LogLeaf(acct(b), 0, logs.Hash{3})
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmConflict)
	_ = tt
}

func TestTransparencyPeerMismatchAndUnlogged(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("a"), w.create("b")
	link(t, w, a, b)
	_, err := a.e.Contact(w.ctx, acct(b))
	ok(t, err)
	tt := a.transparent()
	// The tree names another entry for b's genesis; a's own entries are logged correctly.
	honest, err := w.srv.Session(acct(a)).GetTreeLeaves(w.ctx, 0, uint64(a.d.Log().Len()+b.d.Log().Len()))
	ok(t, err)
	var tree [][]byte
	for _, enc := range honest {
		l, _ := tlog.DecodeLeaf(enc)
		if l.Account == tlog.Tag(acct(b)) {
			l.Entry[0] ^= 1
		}
		tree = append(tree, l.Encode())
	}
	tt.tree = tree
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmMismatch)

	// A tree without b's entries, which a validated before (its pin): unlogged.
	a2 := w.create("a2")
	link(t, w, a2, b)
	_, err = a2.e.Contact(w.ctx, acct(b))
	ok(t, err)
	tt2 := a2.transparent()
	var own [][]byte
	all, err := w.srv.Session(acct(a2)).GetTreeLeaves(w.ctx, 0, uint64(len(honest))+a2.d.Log().Len())
	ok(t, err)
	for _, enc := range all {
		l, _ := tlog.DecodeLeaf(enc)
		if l.Account == tlog.Tag(acct(a2)) {
			own = append(own, enc)
		}
	}
	tt2.tree = own
	_, err = a2.tsync()
	a2.alarmed(err, sync.AlarmUnlogged)
}

func TestTransparencyPeerUnreadable(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("a"), w.create("b")
	v := logs.NewID()
	ok(t, a.tr.CreateVault(w.ctx, v))
	w.srv.SetRole(v, acct(b), memserver.RoleRead)
	_, err := a.e.Contact(w.ctx, acct(b))
	ok(t, err)
	a.transparent()
	rotate(t, b)
	// b's log is fetched only when its logged sequence grew; a failure of the fetch fails the sync.
	f := &faulty{Transport: a.tr, hook: failOn("GetLog", acct(b))}
	e, err := a.open(func(c *sync.Config) {
		c.Transport = f
		c.Transparency = &tl{s: w.srv.Session(acct(a))}
	})
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	want(t, err, errBoom)
	// Without a shared vault the server no longer serves b's log to a: not compared.
	f.hook = func(op string, id logs.ID) error {
		if op == "GetLog" && id == acct(b) {
			return sync.ErrForbidden
		}
		return nil
	}
	_, err = e.SyncTransparency(w.ctx)
	ok(t, err)
	f.hook = func(op string, id logs.ID) error {
		if op == "GetLog" && id == acct(b) {
			return sync.ErrNotFound
		}
		return nil
	}
	_, err = e.SyncTransparency(w.ctx)
	ok(t, err)
}

func TestTransparencyGate(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "b")
	k := w.witness()
	tt := a.transparent()
	v := a.sharedVault(t)
	// Without witnesses: logged is enough (the view is brought up to date once per operation).
	b0 := f.join(t, "b0")
	a.grant(t, v, logs.RoleRead, b, b0)
	// With a witness: b's newest entry must be witnessed.
	a.requires(1, k)
	c := f.join(t, "c")
	err := a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}})
	want(t, err, sync.ErrUnwitnessed)
	w.cosign(k)
	a.grant(t, v, logs.RoleRead, c)
	// A rotation by b that the witness has not seen yet blocks the vault rotation's envelope to b.
	rotate(t, b)
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
	want(t, err, sync.ErrUnwitnessed)
	w.cosign(k)
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(c)})
	ok(t, err)
	// The tree names another entry for b: an alarm, and no key material after it.
	d := f.join(t, "d")
	honest, err := w.srv.Session(acct(a)).GetTreeHead(w.ctx, treeOrigin)
	ok(t, err)
	enc, err := w.srv.Session(acct(a)).GetTreeLeaves(w.ctx, 0, honest.Size)
	ok(t, err)
	var tree [][]byte
	for _, b2 := range enc {
		l, _ := tlog.DecodeLeaf(b2)
		if l.Account == tlog.Tag(acct(d)) {
			l.Entry[0] ^= 1
		}
		tree = append(tree, l.Encode())
	}
	a.requires(0)
	tt.tree = tree
	a.alarmed(a.e.AcceptTransparency(w.ctx), sync.AlarmMismatch) // d is pinned (an org member)
	err = a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(d), Role: logs.RoleRead}})
	want(t, err, sync.ErrTransparency)
}

func TestTransparencyGateUnloggedAndShort(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "b")
	tt := a.transparent()
	v := a.sharedVault(t)
	a.mustSync()
	// The tree stops before b's genesis: b's log is unlogged at the gate.
	enc, err := w.srv.Session(acct(a)).GetTreeLeaves(w.ctx, 0, a.e.Transparency().Size)
	ok(t, err)
	var tree [][]byte
	for _, x := range enc {
		l, _ := tlog.DecodeLeaf(x)
		if l.Account != tlog.Tag(acct(b)) {
			tree = append(tree, x)
		}
	}
	tt.tree = tree
	a.alarmed(a.e.AcceptTransparency(w.ctx), sync.AlarmUnlogged) // b is pinned (an org member)
	err = a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}})
	want(t, err, sync.ErrTransparency)
	// The tree holds an entry of b that the server does not serve: a rollback at the gate.
	tt.tree = nil
	ok(t, a.e.AcceptTransparency(w.ctx))
	w.srv.LogLeaf(acct(b), uint64(b.d.Log().Len()), logs.Hash{4})
	err = a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}})
	want(t, err, sync.ErrRollback)
	// A scan that fails inside the gate fails the grant.
	c := f.join(t, "c")
	tt.errHead = errBoom
	err = a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}})
	want(t, err, errBoom)
}

func TestTransparencyGateEmergency(t *testing.T) {
	s := newEmWorld(t, "t1", "t2")
	w := s.w
	tt := s.owner.transparent()
	tt.errHead = errBoom
	_, err := s.owner.e.SetupEmergency(w.ctx, s.owner.d, s.owner.em(), sync.EmergencyParams{Threshold: 2,
		Wait: emWait, Trustees: s.ids()})
	want(t, err, errBoom)
	tt.errHead = nil
	s.setup(t, 2)
	id := s.request(t, 0)
	t1, t2 := s.trustees[0], s.trustees[1]
	_, err = t2.e.EmergencyRequests(w.ctx, t2.em())
	ok(t, err)
	_ = t1
	w.clock += emWait
	tt2 := t2.transparent()
	tt2.errHead = errBoom
	want(t, t2.e.ApproveEmergency(w.ctx, t2.d, t2.em(), id), errBoom)
	tt2.errHead = nil
	ok(t, t2.e.ApproveEmergency(w.ctx, t2.d, t2.em(), id))
}

func TestTransparencyGossip(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a2 := a.pair("a2")
	a.transparent()
	tt2 := a2.transparent()
	a.mustSync()
	_, err := a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	// a2 has not scanned: it has no view yet, the record's head is not compared.
	ok(t, a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	a2.mustSync()
	// a scans a larger tree than a2 and gossips; a2 catches up before it compares.
	w.create("x")
	a.mustSync()
	w.clock += sync.GossipInterval
	_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	ok(t, a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	if a2.e.Transparency().Size != a.e.Transparency().Size {
		t.Fatal("a2 did not catch up")
	}
	// a2 is shown another tree than a: a2 detects the split through a's gossip (a smaller head whose consistency
	// proof into a2's view fails).
	w.clock += sync.GossipInterval
	w.create("y")
	a.mustSync()
	_, err = a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	w.create("z")
	a2.mustSync()
	tt2.proof = func(p []tlog.Hash) []tlog.Hash {
		p[0][0] ^= 1
		return p
	}
	err = a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch())
	a2.alarmed(err, sync.AlarmSplit)
	// Without a transparency transport the tree head is not compared.
	b := w.create("b")
	b2 := b.pair("b2")
	b.transparent()
	b.mustSync()
	_, err = b.e.PublishGossip(w.ctx, b.d.AK(), b.d.AKEpoch())
	ok(t, err)
	ok(t, b2.e.CheckGossip(w.ctx, b2.d.AK(), b2.d.AKEpoch()))
	// A scan failure while catching up fails the check.
	tt3 := b2.transparent()
	b2.mustSync()
	w.create("v")
	b.mustSync()
	w.clock += sync.GossipInterval
	_, err = b.e.PublishGossip(w.ctx, b.d.AK(), b.d.AKEpoch())
	ok(t, err)
	tt3.errHead = errBoom
	want(t, b2.e.CheckGossip(w.ctx, b2.d.AK(), b2.d.AKEpoch()), errBoom)
}

func TestTransparencyHandover(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	a.requires(1, k)
	a.transparent()
	a.mustSync()
	a2 := a.pair("a2")
	st := a2.e.Transparency()
	if st.Threshold != 1 || len(st.Witnesses) != 1 || !slices.Equal(st.Witnesses[0].Keys(), k.Keys()) {
		t.Fatalf("handed-over witnesses %+v", st)
	}
	a2.transparent()
	a2.mustSync() // the floor is reached and compared
	size := a.e.Transparency().Size
	// A floor of the same size does not replace the one of the pairing, nor do other witnesses replace the own.
	a3 := a.pair("a3")
	_, err := a3.e.MergeHandover(w.ctx, forgedHandoverSized(t, a, size, tlog.Hash{1}, cosigners(1), 1))
	ok(t, err)
	if !slices.Equal(a3.e.Transparency().Witnesses[0].Keys(), k.Keys()) {
		t.Fatal("own witnesses replaced")
	}
	w.create("x")
	a3.transparent()
	a3.mustSync()
	// A larger floor of another tree: split at the receiver's next scan.
	a4 := a.pair("a4")
	_, err = a4.e.MergeHandover(w.ctx, forgedHandoverSized(t, a, size+1, tlog.Hash{2}, nil, 0))
	ok(t, err)
	w.create("y")
	a4.transparent()
	_, err = a4.tsync()
	a4.alarmed(err, sync.AlarmSplit)
	// A floor beyond the served tree: rollback.
	a5 := a.pair("a5")
	_, err = a5.e.MergeHandover(w.ctx, forgedHandoverSized(t, a, size+100, tlog.Hash{2}, nil, 0))
	ok(t, err)
	a5.transparent()
	_, err = a5.tsync()
	a5.alarmed(err, sync.AlarmRollback)
}

func forgedHandoverSized(t *testing.T, a *dev, size uint64, root tlog.Hash, cs []tlog.Cosigner, k uint64) []byte {
	t.Helper()
	h, err := sync.DecodeHandover(a.e.Handover())
	ok(t, err)
	h.Tlog = &sync.HandoverTlog{Generation: 1, Head: sync.TreeRef{Size: size, Root: root}, Witnesses: []sync.HandoverCosigner{},
		Threshold: k}
	for _, c := range cs {
		h.Tlog.Witnesses = append(h.Tlog.Witnesses, sync.HandoverCosigner{Name: c.Name(), Keys: c.Keys()})
	}
	return h.Encode()
}

func TestTransparencyHandoverDecode(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a.transparent()
	a.mustSync()
	for name, b := range map[string][]byte{
		"too many witnesses": forgedHandoverSized(t, a, 1, tlog.Hash{}, cosigners(tlog.MaxWitnesses+1), 1),
		"unsorted":           forgedHandoverSized(t, a, 1, tlog.Hash{}, []tlog.Cosigner{cosigners(2)[1], cosigners(1)[0]}, 1),
		"threshold":          forgedHandoverSized(t, a, 1, tlog.Hash{}, cosigners(1), 2),
	} {
		if _, err := sync.DecodeHandover(b); !errors.Is(err, sync.ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A device without transparency hands over nothing of it.
	b := w.create("b")
	h, err := sync.DecodeHandover(b.e.Handover())
	ok(t, err)
	if h.Tlog != nil {
		t.Fatal("handover without a view carries one")
	}
}

func TestTransparencyStateDecode(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a.transparent()
	a.mustSync()
	for name, mod := range map[string]func(s *sync.ClientState){
		"generation": func(s *sync.ClientState) { s.Tlog.Generation = 0 },
		"view":       func(s *sync.ClientState) { s.Tlog.View.Root[0] ^= 1 },
		"witnesses": func(s *sync.ClientState) {
			s.Tlog.Witnesses, s.Tlog.Threshold = seen(cosigners(tlog.MaxWitnesses+1)...), 1
		},
		"unsorted": func(s *sync.ClientState) {
			s.Tlog.Witnesses, s.Tlog.Threshold = seen(cosigners(2)[1], cosigners(1)[0]), 1
		},
		"key":       func(s *sync.ClientState) { s.Tlog.Witnesses, s.Tlog.Threshold = []sync.CosignerSeen{{Name: "w1"}}, 1 },
		"pq_min":    func(s *sync.ClientState) { s.Tlog.PQMin = new(uint64(1)) },
		"former":    func(s *sync.ClientState) { s.Tlog.Former = []tlog.TagLog{{}, {}} },
		"threshold": func(s *sync.ClientState) { s.Tlog.Threshold = 1 },
		"witnessed": func(s *sync.ClientState) { s.Tlog.Witnessed = s.Tlog.View.Size + 1 },
		"alarm":     func(s *sync.ClientState) { s.Tlog.Alarm = &sync.Alarm{Kind: "other"} },
	} {
		st := a.e.State()
		mod(st)
		if _, err := sync.DecodeState(st.Encode()); !errors.Is(err, sync.ErrState) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	st := a.e.State()
	st.Tlog.Alarm = &sync.Alarm{Kind: sync.AlarmConflict}
	if _, err := sync.DecodeState(st.Encode()); err != nil {
		t.Fatal(err)
	}
}

func TestTransparencyCheckOwnAlarm(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	tt := a.transparent()
	a.mustSync()
	tt.s = w.srv.Session(acct(a)).AsOf(1)
	rotate(t, a)
	_, err := a.tsync()
	want(t, err, sync.ErrTransparency)
	want(t, a.e.CheckOwn(), sync.ErrTransparency)
}

func TestTransparencyEdges(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a2 := a.pair("a2")
	// A device with a transparency state but no scan gossips no tree head and hands over an empty floor.
	a.requires(0)
	_, err := a.e.PublishGossip(w.ctx, a.d.AK(), a.d.AKEpoch())
	ok(t, err)
	a2.transparent()
	ok(t, a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	_, err = a2.e.MergeHandover(w.ctx, a.e.Handover())
	ok(t, err)
	a2.mustSync() // the empty floor is not compared
	// The alarm's message names its kind and the sizes.
	tt := a2.transparent()
	tt.head = func(h tlog.Served) tlog.Served { h.Root[0] ^= 1; return h }
	_, err = a2.tsync()
	if err == nil || !contains(err.Error(), "split at tree size") {
		t.Fatalf("message %v", err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestTransparencyOwnFetchedMismatch(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	a2 := a.pair("a2")
	tt := a2.transparent()
	a2.mustSync()
	// a appends; the tree logs another hash for that position than the entry the server serves.
	rotate(t, a)
	h, err := w.srv.Session(acct(a)).GetTreeHead(w.ctx, treeOrigin)
	ok(t, err)
	enc, err := w.srv.Session(acct(a)).GetTreeLeaves(w.ctx, 0, h.Size)
	ok(t, err)
	last, _ := tlog.DecodeLeaf(enc[len(enc)-1])
	last.Entry[0] ^= 1
	tt.tree = append(enc[:len(enc)-1:len(enc)-1], last.Encode())
	_, err = a2.tsync()
	a2.alarmed(err, sync.AlarmMismatch)
}

func TestTransparencyFreshEngine(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	// A fresh state (a device that lost its state, a recovery) compares the whole own log: a tree without it is an
	// alarm although no high-water mark was persisted.
	e, err := a.open(func(c *sync.Config) {
		c.Store = sync.NewMemStore()
		c.Transparency = &tl{s: w.srv.Session(acct(a)), tree: [][]byte{}}
	})
	ok(t, err)
	_, err = e.SyncTransparency(w.ctx)
	want(t, err, sync.ErrTransparency)
	if st := e.Transparency(); st.Alarm == nil || st.Alarm.Kind != sync.AlarmUnlogged {
		t.Fatalf("alarm %+v", st.Alarm)
	}
}

func TestTransparencyPinWithoutPosition(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "b")
	_ = w
	// A pin without a validated position (zero seen) asks for nothing to be logged.
	a.resealState(func(s *sync.ClientState) {
		for i := range s.Peers {
			if s.Peers[i].Account.Account == acct(b) {
				s.Peers[i].Seen = logs.LogRef{}
			}
		}
		s.Copies = nil // a copy ends at the pin's position (07 CS-16)
	})
	a.transparent()
	a.mustSync()
}

// mustLeaves returns the server's first n encoded leaves.
func mustLeaves(t *testing.T, w *world, n uint64) [][]byte {
	t.Helper()
	enc, err := w.srv.Session(logs.ID{}).GetTreeLeaves(w.ctx, 0, n)
	ok(t, err)
	return enc
}
