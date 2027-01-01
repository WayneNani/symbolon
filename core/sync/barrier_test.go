package sync_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Barriers (04 HD-11, 03 VL-11). An honest server stores no entry that does not name the last head (04 SY-10), and an
// honest client sends none (HD-12). The server of these tests lies: it stores the entries unchecked (forges).

// forges puts a signed entry into the vault log at a server that does not compare its head with the chain, and syncs the
// log.
func (x *dev) forges(t *testing.T, v logs.ID, en *logs.Entry) {
	t.Helper()
	ok(t, x.w.srv.Session(acct(x)).AppendLog(x.w.ctx, vaultID(v), sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(),
		Bytes: en.Encode()}))
	ok(t, x.e.SyncVaultLog(x.w.ctx, v))
}

// lastHead names the last head that x accepted in vault v.
func (x *dev) lastHead(v logs.ID) logs.HeadBinding {
	h, some := x.e.VaultState(v).Head()
	if !some {
		return logs.NoHead()
	}
	return logs.BindHead(logs.HeadRef{Seq: h.Seq, Hash: logs.Hash(h.Hash)})
}

// demotes appends a set-role of y to read that names head, signed by x. The server keeps y's write access.
func (x *dev) demotes(t *testing.T, y *dev, v logs.ID, head logs.HeadBinding) {
	t.Helper()
	_, err := x.read(v)
	ok(t, err)
	x.forges(t, v, vaultEntry(t, v, lastEntry(x, v), x, logs.TypeSetRole,
		logs.VaultSetRoleBody{Principal: acct(y), Role: logs.RoleRead, Head: head}))
}

// barrierWorld is a vault of alice with one head that bob writes and carol reads.
func barrierWorld(t *testing.T) (a, b, c *dev, v logs.ID) {
	t.Helper()
	f, ms, v, _ := forkBase(t, logs.RoleWrite, logs.RoleRead)
	return f.a, ms[0], ms[1], v
}

// split serves the heads and blobs of another server: a server that shows two chains.
type split struct {
	sync.Transport
	heads sync.Transport
}

func (s *split) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	return s.heads.GetHeads(ctx, v, from)
}

func (s *split) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	return s.heads.GetBlobs(ctx, v, refs)
}

// splits lets x read the heads from h, reopened.
func (x *dev) splits(h sync.Transport) *split {
	s := &split{Transport: x.tr, heads: h}
	x.tr = s
	x.reopen()
	return s
}

// wantBarrier expects a violation of HD-11 of the kind and nothing of the vault accepted beyond head (nil: none), but
// the mark and the copy of the log kept at the last entry that by holds, also after a restart.
func (x *dev) wantBarrier(t *testing.T, err error, kind sync.Error, v logs.ID, by *dev, head *items.HeadRef) *items.BarrierError {
	t.Helper()
	want(t, err, kind)
	for _, other := range []error{sync.ErrFork, sync.ErrMissing, sync.ErrConflict, sync.ErrRollback} {
		if other != kind && errors.Is(err, other) {
			t.Fatalf("%v is %v too", err, other)
		}
	}
	var be *items.BarrierError
	if !errors.As(err, &be) {
		t.Fatalf("no details: %v", err)
	}
	x.wantKept(t, v, by, head)
	return be
}

func (x *dev) wantKept(t *testing.T, v logs.ID, by *dev, head *items.HeadRef) {
	t.Helper()
	got, some := x.e.VaultState(v).Head()
	if some != (head != nil) || (some && got != *head) {
		t.Fatalf("accepted head %v, want %v", got, head)
	}
	l := by.e.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	counter := x.e.State().Counter
	x.reopen()
	st := x.e.State()
	if st.Counter != counter || !slices.Contains(st.Logs.Vaults, sync.LogHWM{ID: v, HWM: last.Ref()}) {
		t.Fatalf("marks %v, want %v", st.Logs.Vaults, last.Ref())
	}
	i := slices.IndexFunc(st.Copies, func(c sync.LogCopy) bool { return c.Log == vaultID(v) })
	if i < 0 || !slices.Equal(st.Copies[i].Entries[len(st.Copies[i].Entries)-1], last.Encode()) {
		t.Fatal("the copy does not end at the mark")
	}
}

func accepted(x *dev, v logs.ID) *items.HeadRef {
	h, some := x.e.VaultState(v).Head()
	if !some {
		return nil
	}
	return &h
}

// TestBarrierInsert (HD-11 a): bob, demoted, and the server put a head for a position before the demotion after the
// named one. Everybody who holds the entry stops, bob's own client too, and does not forget the entry: a server that
// then withholds it is caught by the mark.
func TestBarrierInsert(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	old := accepted(c, v)
	a.demotes(t, b, v, a.lastHead(v))
	short := c.e.VaultLog(v).Len()
	_, err := b.tryWrite(v, logs.NewID(), login("inserted"))
	be := b.wantBarrier(t, err, sync.ErrFork, v, a, old)
	if be.Own || be.Empty || be.Head.Seq != 1 || be.Barrier.Seq != short || *be.Barrier.Head != *old {
		t.Fatalf("details %+v", be)
	}
	_, err = c.e.SyncVault(c.w.ctx, v)
	if be := c.wantBarrier(t, err, sync.ErrFork, v, a, old); be.Own {
		t.Fatalf("details %+v", be)
	}
	counter := c.e.State().Counter
	_, err = c.e.SyncVault(c.w.ctx, v)
	want(t, err, sync.ErrFork)
	if c.e.State().Counter != counter {
		t.Fatal("the same mark was written again")
	}
	c.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id != vaultID(v) {
			return out
		}
		return upTo(t, out, short)
	}})
	_, err = c.e.SyncVault(c.w.ctx, v)
	want(t, err, sync.ErrRollback)
}

// TestBarrierWithheld (HD-9, HD-11): while the server withholds the demotion, carol accepts bob's inserted head. Once she
// is shown the entry, her own accepted head contradicts it: ErrFork, and the accepted items stay readable.
func TestBarrierWithheld(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	before := a.lastHead(v)
	b.writeIn(v, logs.NewID(), login("inserted"))
	c.mustRead(t, v, 2)
	a.demotes(t, b, v, before)
	_, err := c.e.SyncVault(c.w.ctx, v)
	if be := c.wantBarrier(t, err, sync.ErrFork, v, a, accepted(b, v)); !be.Own {
		t.Fatalf("details %+v", be)
	}
	if n := len(c.e.VaultState(v).Triples()); n != 2 {
		t.Fatalf("%d items", n)
	}
}

// TestBarrierEmptyVault (VL-11 null): the first head of a vault, for a position before an entry that names the empty
// chain.
func TestBarrierEmptyVault(t *testing.T) {
	f := newFam(t)
	a, b := f.a, f.join(t, "bob")
	v, err := a.e.CreateVault(f.w.ctx, a.d, logs.VaultShared, nil)
	ok(t, err)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 0)
	a.demotes(t, b, v, logs.NoHead())
	_, err = b.tryWrite(v, logs.NewID(), login("inserted"))
	if be := b.wantBarrier(t, err, sync.ErrFork, v, a, nil); be.Barrier.Head != nil {
		t.Fatalf("details %+v", be)
	}
	_, err = a.e.SyncVault(f.w.ctx, v)
	if be := a.wantBarrier(t, err, sync.ErrFork, v, a, nil); be.Own {
		t.Fatalf("details %+v", be)
	}
}

// TestBarrierOtherHead (HD-11 b): the server shows alice and carol different heads at the same position; alice's entry
// names hers. Carol stops, whether or not she had accepted the other head before.
func TestBarrierOtherHead(t *testing.T) {
	for _, before := range []bool{false, true} {
		a, b, c, v := barrierWorld(t)
		old := accepted(c, v)
		other := c.w.srv.Clone()
		a.writeIn(v, logs.NewID(), login("alice's"))
		a.demotes(t, b, v, a.lastHead(v))
		a.writeIn(v, logs.NewID(), login("later")) // behind the named one: no matter for the rest of the chain
		b.w.restore(other, b)
		b.writeIn(v, logs.NewID(), login("bob's"))
		main := c.tr
		if before {
			c.tr = other.Session(acct(c))
			c.reopen()
			c.mustRead(t, v, 2)
			old = accepted(b, v)
		}
		c.tr = main
		c.splits(other.Session(acct(c)))
		_, err := c.e.SyncVault(c.w.ctx, v)
		if be := c.wantBarrier(t, err, sync.ErrFork, v, a, old); be.Own != before || be.Head != *accepted(b, v) {
			t.Fatalf("details %+v", be)
		}
	}
}

// cutting serves at most n heads and counts the fetches.
func (x *dev) cutting(n int) *int {
	fetched := 0
	x.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte {
		fetched++
		return out[:min(n, len(out))]
	}})
	return &fetched
}

// TestBarrierShortChain (HD-11 c): a chain that ends before the named head is withheld (ErrMissing), for a device that
// holds an older head and for a new one, also one that is served no head. The log did not move on, so the heads are
// fetched once more (the first ones may be older than the log, SY-11) and not again. The honest answer afterwards is
// accepted.
func TestBarrierShortChain(t *testing.T) {
	f, ms, v, _ := forkBase(t, logs.RoleWrite, logs.RoleRead)
	a, b, c, d := f.a, ms[0], ms[1], ms[2]
	a.writeIn(v, logs.NewID(), login("second"))
	a.demotes(t, b, v, a.lastHead(v))
	old := accepted(c, v)
	fetched := c.cutting(1)
	_, err := c.e.SyncVault(c.w.ctx, v)
	if be := c.wantBarrier(t, err, sync.ErrMissing, v, a, old); be.Empty || *be.Barrier.Head != *accepted(a, v) || *fetched != 2 {
		t.Fatalf("details %+v, %d fetches", be, *fetched)
	}
	ok(t, c.e.LoadIdentity(c.w.ctx, c.d))
	c.mustRead(t, v, 2)

	a.grant(t, v, logs.RoleRead, d)
	d.accepts(a)
	for n := range 2 {
		d.cutting(n)
		_, err := d.read(v)
		if be := d.wantBarrier(t, err, sync.ErrMissing, v, a, nil); be.Empty != (n == 0) {
			t.Fatalf("details %+v", be)
		}
	}
	d.mustRead(t, v, 2)
}

// TestBarrierCutHeads: alice names a head although bob had written another one that the server withheld from her. Bob
// stops and sees both; that is not prevented, but it is not silent.
func TestBarrierCutHeads(t *testing.T) {
	a, b, _, v := barrierWorld(t)
	b.writeIn(v, logs.NewID(), login("honest"))
	mine := accepted(b, v)
	a.demotes(t, b, v, a.lastHead(v))
	_, err := b.e.SyncVault(b.w.ctx, v)
	if be := b.wantBarrier(t, err, sync.ErrFork, v, a, mine); !be.Own || be.Head != *mine || be.Barrier.Head.Seq != 0 {
		t.Fatalf("details %+v", be)
	}
}

// moving is a hook for a device that reads the vault of a while it moves on: whenever the device fetches the heads, a
// writes a head for a new position of the log, and when it then fetches the log for it, a adds a head and an entry that
// names it. It stops after n rounds (n < 0: never) and counts the head fetches.
func moving(t *testing.T, a, d *dev, v logs.ID, n int, fetched *int) func(string, logs.ID) error {
	open := false
	return func(op string, id logs.ID) error {
		if id != v {
			return nil
		}
		switch op {
		case "GetHeads":
			*fetched++
			if n == 0 {
				return nil
			}
			n--
			appendVault(t, a, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(d), Role: logs.RoleWrite})
			_, err := a.read(v)
			ok(t, err)
			a.writeIn(v, logs.NewID(), login("new position"))
			open = true
		case "GetLog":
			if !open {
				return nil
			}
			open = false
			a.writeIn(v, logs.NewID(), login("named"))
			a.demotes(t, d, v, a.lastHead(v))
		}
		return nil
	}
}

// TestBarrierRefetch (docs/entwurf-kopfbindung.md, order 23): the log is fetched again because of a head and brings an
// entry that names a head written after the served ones. The heads are fetched again, at most five times; then the sync
// fails as a lost race, and the log is kept.
func TestBarrierRefetch(t *testing.T) {
	for _, tc := range []struct{ moves, fetches int }{{1, 2}, {5, 6}, {6, 6}, {-1, 6}} {
		a, d, c, v := barrierWorld(t)
		old := accepted(c, v)
		fetched := 0
		c.withFaults(moving(t, a, d, v, tc.moves, &fetched))
		_, err := c.e.SyncVault(c.w.ctx, v)
		if fetched != tc.fetches {
			t.Fatalf("%d moves: %d fetches", tc.moves, fetched)
		}
		if tc.moves == 1 || tc.moves == 5 {
			ok(t, err)
			c.wantKept(t, v, a, accepted(a, v))
			continue
		}
		want(t, err, sync.ErrConflict)
		if errors.Is(err, sync.ErrMissing) {
			t.Fatalf("a lost race is reported as withheld heads: %v", err)
		}
		c.wantKept(t, v, a, old)
		c.mustRead(t, v, 13)
	}
}

// TestBarrierRefetchFork: the log that is fetched again rules the served head out. More heads cannot heal that: they are
// not fetched again, and it is not reported as a race.
func TestBarrierRefetchFork(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	old := accepted(c, v)
	first := a.lastHead(v)
	fetched := 0
	c.withFaults(func(op string, id logs.ID) error {
		if id != v {
			return nil
		}
		switch op {
		case "GetHeads":
			fetched++
			appendVault(t, a, v, logs.TypeAnchor, logs.VaultAnchorBody{})
			b.mustRead(t, v, 1)
			b.writeIn(v, logs.NewID(), login("cut off"))
		case "GetLog":
			if fetched == 1 {
				e := vaultEntry(t, v, lastEntry(a, v), a, logs.TypeSetRole,
					logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleRead, Head: first})
				a.forges(t, v, e)
			}
		}
		return nil
	})
	_, err := c.e.SyncVault(c.w.ctx, v)
	if be := c.wantBarrier(t, err, sync.ErrFork, v, a, old); be.Own || fetched != 1 {
		t.Fatalf("details %+v, %d fetches", be, fetched)
	}
}

// TestBarrierWriteMoving: the head was uploaded, only the sync after it did not come to an end. That must not read as a
// lost race: the caller would write the change again.
func TestBarrierWriteMoving(t *testing.T) {
	a, d, c, v := barrierWorld(t)
	appendVault(t, a, v, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(c), Role: logs.RoleWrite})
	a.w.srv.SetRole(v, acct(c), "write")
	fl := c.withFaults(nil)
	c.mustRead(t, v, 1)
	s := c.seal(v, logs.NewID(), login("mine"))
	st, err := c.e.NextHead(v, c.d.Identity(), []*items.Sealed{s})
	ok(t, err)
	fl.hook = moving(t, a, d, v, -1, new(int))
	_, err = c.e.WriteHead(c.w.ctx, v, st, []*items.Sealed{s})
	if err == nil || errors.Is(err, sync.ErrConflict) || errors.Is(err, sync.ErrMissing) ||
		!strings.Contains(err.Error(), "the change was sent") {
		t.Fatalf("got %v", err)
	}
	fl.hook = nil
	_, err = c.e.LoadVaultKeys(c.w.ctx, c.d, v)
	ok(t, err)
	revs, err := c.e.SyncVault(c.w.ctx, v)
	ok(t, err)
	if !slices.ContainsFunc(revs, func(r *items.Revision) bool { return revTitle(t, r) == "mine" }) {
		t.Fatal("the head was not stored")
	}
}

// TestBarrierWrite: a device that has read the log but not the heads builds nothing on a head that the log rules out
// (ErrFork) or that is not the last one any more (ErrConflict: sync and write again). Nothing is uploaded.
func TestBarrierWrite(t *testing.T) {
	for _, kind := range []sync.Error{sync.ErrFork, sync.ErrConflict} {
		a, b, _, v := barrierWorld(t)
		w := a.w
		a2 := a.pair("phone")
		fl := a2.withFaults(nil)
		a2.mustRead(t, v, 1)
		if kind == sync.ErrFork {
			a2.writeIn(v, logs.NewID(), login("cut off"))
		} else {
			a.writeIn(v, logs.NewID(), login("not read yet"))
		}
		e := vaultEntry(t, v, lastEntry(a, v), a, logs.TypeSetRole,
			logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleRead, Head: a.lastHead(v)})
		a.forges(t, v, e)
		ok(t, a2.e.SyncVaultLog(w.ctx, v))
		fl.hook = func(op string, _ logs.ID) error {
			if strings.HasPrefix(op, "Put") {
				t.Errorf("%s sent", op)
			}
			return nil
		}
		_, err := a2.tryWrite(v, logs.NewID(), login("on top"))
		want(t, err, kind)
		if kind == sync.ErrConflict && errors.Is(err, sync.ErrMissing) {
			t.Fatalf("a chain that went on is reported as withheld: %v", err)
		}
	}
}

func lastEntry(x *dev, v logs.ID) *logs.Entry {
	l := x.e.VaultLog(v)
	last, _ := l.Entry(l.Len() - 1)
	return last
}

// TestBarrierHonest: with an entry that names a head in the log, writing, reading and later entries of the same kind go
// on as before.
func TestBarrierHonest(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	a.demotes(t, b, v, a.lastHead(v))
	a.writeIn(v, logs.NewID(), login("second"))
	c.mustRead(t, v, 2)
	appendVault(t, a, v, logs.TypeRevoke, logs.RevokeBody{Principal: acct(b), Head: a.lastHead(v)})
	a.mustRead(t, v, 2)
	c.mustRead(t, v, 2)
	c.reopen()
	c.mustRead(t, v, 2)
	bs, err := c.e.Authority().Barriers(items.ID(v))
	ok(t, err)
	if len(bs) != 2 || bs[0].Head.Seq != 0 || bs[1].Head.Seq != 1 || *bs[1].Head != *accepted(c, v) || bs[1].Seq != bs[0].Seq+1 {
		t.Fatalf("barriers %+v", bs)
	}
}

// TestBarrierUnknownVault: without a validated log nobody can say which heads count. That is an error, not "no barrier".
func TestBarrierUnknownVault(t *testing.T) {
	x := newWorld(t).create("alice")
	if bs, err := x.e.Authority().Barriers(items.ID(logs.NewID())); !errors.Is(err, sync.ErrInvalid) || bs != nil {
		t.Fatalf("%v, %v", bs, err)
	}
}

// TestBarrierNotSaved: a mark that cannot be stored is reported with the violation.
func TestBarrierNotSaved(t *testing.T) {
	a, b, c, v := barrierWorld(t)
	a.demotes(t, b, v, a.lastHead(v))
	_, err := b.tryWrite(v, logs.NewID(), login("inserted"))
	want(t, err, sync.ErrFork)
	mark := c.e.State().Counter
	e, err := c.open(func(cfg *sync.Config) { cfg.Store = failingStore{Store: cfg.Store, save: errBoom} })
	ok(t, err)
	c.e = e
	_, err = e.SyncVault(c.w.ctx, v)
	want(t, err, sync.ErrFork, errBoom)
	if e.State().Counter != mark {
		t.Fatal("the state changed")
	}
}

// TestBarrierRelease (AN-4, HD-11): alice wants to release the heads that wait, but the served chain does not reach a
// head that the log names. She is shown nothing to release, and the mark is kept.
func TestBarrierRelease(t *testing.T) {
	w, a, b, v := staleAfterSelfDemotion(t)
	a2 := a.pair("phone") // has not seen the entry yet
	ok(t, a2.e.AddTK(v.id, 0, v.tk))
	a.forges(t, v.id, vaultEntry(t, v.id, v.last(), a, logs.TypeRevoke, logs.RevokeBody{Principal: acct(b),
		Head: logs.BindHead(logs.HeadRef{Seq: 7})}))
	mark := lastEntry(a, v.id).Ref()
	r, err := a2.e.ReleasableVault(w.ctx, v.id)
	want(t, err, sync.ErrMissing)
	if len(r.Heads) != 0 {
		t.Fatalf("shown %+v", r.Heads)
	}
	a2.reopen()
	if st := a2.e.State(); !slices.Contains(st.Logs.Vaults, sync.LogHWM{ID: v.id, HWM: mark}) {
		t.Fatalf("marks %v", st.Logs.Vaults)
	}
}

// TestBarrierOwnHead (AN-2, 07 CS-13b): the chain up to the device's own head from before a rotation need not reach the
// named head, the whole chain must.
func TestBarrierOwnHead(t *testing.T) {
	a, b, _, v := barrierWorld(t)
	w := a.w
	y := a.pair("phone")
	y.mustRead(t, v, 1)
	fl := y.withFaults(nil)
	y.mustRead(t, v, 1)
	fl.hook = func(op string, _ logs.ID) error {
		if op == "PutHead" {
			fl.hook = failOn("GetLog")
			rotate(t, a)
		}
		return nil
	}
	_, err := y.tryWrite(v, logs.NewID(), login("crossed"))
	want(t, err, errBoom)
	fl.hook = nil
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	ok(t, y.e.LoadIdentity(w.ctx, y.d))
	own := y.e.State().Written[0]
	ok(t, a.e.SyncVaultLog(w.ctx, v))
	for _, tc := range []struct {
		seq  uint64
		hash logs.Hash
		kind error
	}{{1, logs.Hash(own.Hash), nil}, {2, logs.Hash{1}, sync.ErrMissing}} {
		e := vaultEntry(t, v, lastEntry(a, v), a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b),
			Role: logs.RoleRead, Head: logs.BindHead(logs.HeadRef{Seq: tc.seq, Hash: tc.hash})})
		a.forges(t, v, e)
		_, err := y.e.SyncVault(w.ctx, v)
		if tc.kind == nil {
			ok(t, err)
		} else {
			want(t, err, tc.kind)
		}
	}
}

// TestBarrierAfterDrop (FR-9, FR-10): the sync that drops the own entries of an abandoned account branch then meets
// heads that end too early. The drop is kept and reported once, with the head state it removes: the next sync does not
// find the divergence again.
func TestBarrierAfterDrop(t *testing.T) {
	for name, syncs := range map[string]func(e *sync.Engine, v logs.ID) error{
		"vault": func(e *sync.Engine, v logs.ID) error { _, err := e.SyncVault(t.Context(), v); return err },
		// The personal vault comes first; its drop is not kept, the next sync finds it again.
		"all": func(e *sync.Engine, _ logs.ID) error { _, err := e.Sync(t.Context()); return err },
	} {
		t.Run(name, func(t *testing.T) { barrierAfterDrop(t, syncs) })
	}
}

// lastVault sorts after every vault with a random id: a client state has to be sorted.
var lastVault = logs.ID(bytes.Repeat([]byte{0xff}, logs.IDSize))

func barrierAfterDrop(t *testing.T, syncs func(*sync.Engine, logs.ID) error) {
	t.Helper()
	w, x, y, v := accountForkWithAnchor(t)
	appendVault(t, x, v, logs.TypeRotate, x.rotates(v))
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	mine, other := sync.HeadRef{Vault: v, Seq: 1}, sync.HeadRef{Vault: lastVault, Seq: 1}
	y.resealState(func(st *sync.ClientState) { st.Written = []sync.HeadRef{mine, other} })
	y.cutting(0)
	want(t, syncs(y.e, v), sync.ErrMissing)
	drops := y.e.Dropped()
	if len(drops) != 1 || drops[0].Log != vaultID(v) || drops[0].Entries != 1 {
		t.Fatalf("drops %+v", drops)
	}
	if got := y.e.State().Written; !slices.Equal(got, []sync.HeadRef{other}) {
		t.Fatalf("own heads %v", got)
	}
	y.mustSyncFail(t, v, sync.ErrMissing)
	if n := len(y.e.Dropped()); n != 1 {
		t.Fatalf("%d drops", n)
	}
	y.wantKept(t, v, x, nil)
	y.mustRead(t, v, 2)
}

// rotates is a rotate of the vault that names x's last head, for a vault without other members.
func (x *dev) rotates(v logs.ID) logs.VaultRotateBody {
	_, epoch := x.e.Position(v)
	return logs.VaultRotateBody{Epoch: epoch + 1, TKCommit: logs.TKCommit(v, epoch+1, make([]byte, 32)),
		Envelopes: []logs.EnvelopeRef{}, Head: x.lastHead(v)}
}

func (x *dev) mustSyncFail(t *testing.T, v logs.ID, kind error) {
	t.Helper()
	_, err := x.e.SyncVault(x.w.ctx, v)
	want(t, err, kind)
}

// TestBarrierAfterDropMoving: the same when a later round of that sync accepts the heads. The drop is reported once.
func TestBarrierAfterDropMoving(t *testing.T) {
	w, x, y, v := accountForkWithAnchor(t)
	ok(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { return true }))
	fl := y.withFaults(nil)
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	before := len(y.e.Dropped())
	fl.hook = func(op string, id logs.ID) error {
		if op != "GetHeads" || id != v {
			return nil
		}
		appendVault(t, x, v, logs.TypeAnchor, logs.VaultAnchorBody{})
		x.mustRead(t, v, 2)
		x.writeIn(v, logs.NewID(), login("new position"))
		for epoch := range uint64(2) { // the drop removed the keys (FR-10); without them the heads end the sync first
			tk, err := x.e.Keys().TK(items.ID(v), epoch)
			ok(t, err)
			ok(t, y.e.AddTK(v, epoch, tk))
		}
		fl.hook = func(op string, id logs.ID) error {
			if op == "GetLog" && id == v {
				fl.hook = nil
				x.writeIn(v, logs.NewID(), login("named"))
				appendVault(t, x, v, logs.TypeRotate, x.rotates(v))
			}
			return nil
		}
		return nil
	}
	_, err = y.e.SyncVault(w.ctx, v)
	ok(t, err)
	if drops := y.e.Dropped(); len(drops) != before+1 || drops[before].Log != vaultID(v) {
		t.Fatalf("drops %+v after %d", drops, before)
	}
	y.wantKept(t, v, x, accepted(x, v))
}

// TestBarrierReleaseShownHeads (AN-4, HD-11): alice releases bob, whose head from before his rotation waits, with an
// anchor that names that head. It becomes usable, for alice and for a server that shows it later; a head that bob and
// the server insert after it for the old position does not.
func TestBarrierReleaseShownHeads(t *testing.T) {
	w, a, b, v := staleAfterSelfDemotion(t)
	r, err := a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	shown := r.Mark.Head
	pos := r.Log.Head().Seq - 1 // before bob's demotion
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	ok(t, err)
	_, err = a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	if h := a.lastHead(v.id); h != shown {
		t.Fatalf("accepted %+v", h)
	}
	at, _ := r.Log.Entry(pos)
	st, err := a.e.VaultState(v.id).NextHead(b.d.Identity(), items.LogRef{Seq: at.Seq, Hash: items.Hash(at.Hash())},
		b.e.Author(), nil)
	ok(t, err)
	a.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte {
		return append(out, (&sync.HeadRecord{Head: st.Head, Changes: []items.Triple{}}).Encode())
	}})
	_, err = a.e.SyncVault(w.ctx, v.id)
	want(t, err, sync.ErrFork)
	var be *items.BarrierError
	if !errors.As(err, &be) || be.Head.Seq != 1 {
		t.Fatalf("got %v", err)
	}
}
