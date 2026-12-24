package sync_test

import (
	"encoding/binary"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// plant adds leaves of n other accounts to the tree the device sees, on top of the server's.
func (x *dev) plant(tt *tl, n int) {
	x.w.t.Helper()
	h, err := tt.s.GetTreeHead(x.w.ctx, treeOrigin)
	ok(x.w.t, err)
	tree, err := tt.s.GetTreeLeaves(x.w.ctx, 0, h.Size)
	ok(x.w.t, err)
	for i := range n {
		tag := tlog.Hash{0xff}
		binary.BigEndian.PutUint32(tag[1:], uint32(i))
		tree = append(tree, tlog.Leaf{V: tlog.Version, Account: tag, Seq: 0, Entry: tag}.Encode())
	}
	tt.tree = tree
}

// encoded returns the size of the state without the copies of logs, as the reserve counts it.
func (x *dev) encoded() int {
	s := x.e.State()
	s.Copies, s.AccountLog = nil, nil
	return len(s.Encode())
}

// restarts checks that the stored state opens again.
func (x *dev) restarts() {
	x.w.t.Helper()
	_, err := x.open(func(*sync.Config) {})
	ok(x.w.t, err)
}

// TestTreeTooManyAccounts (20 TL-3, 07 CS-22): a tree with more accounts than a state can list stops only the scan. The
// device's state still opens, and the vaults sync.
func TestTreeTooManyAccounts(t *testing.T) {
	w := newWorld(t)
	a := w.create("alice")
	tt := a.transparent()
	a.mustRead(t, a.vault, 0)
	a.mustSync()
	size := a.e.Transparency().Size
	a.plant(tt, tlog.MaxViewTags)
	_, err := a.tsync()
	want(t, err, tlog.ErrTooLarge)
	if st := a.e.Transparency(); st.Size != size || st.Alarm != nil {
		t.Fatalf("the view changed: %+v", st)
	}
	a.restarts()
	a.write(logs.NewID(), login("still works"))
}

// TestStateReserve (07 CS-22): the view and the items of vaults other than the personal one leave the reserve free. A
// tree or a vault beyond it fails alone, also inside a gossip check; the personal vault may use the reserve; the state
// stays readable throughout.
func TestStateReserve(t *testing.T) {
	const reserve = 20000
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	for range 20 {
		a.writeIn(v, logs.NewID(), login("more"))
	}
	a.grant(t, v, logs.RoleRead, b)
	tt := b.transparent()
	b.mustRead(t, b.vault, 0)
	b.mustSync()

	// The vault does not fit: its keys and log do, its items do not.
	restore := sync.LimitState(b.encoded()+reserve+1500, reserve)
	defer func() { restore() }()
	_, err := b.read(v)
	want(t, err, sync.ErrStateTooLarge)
	if _, has := b.e.VaultState(v).Head(); has {
		t.Fatal("a head of a vault without room was accepted")
	}
	for _, h := range b.e.State().Heads {
		if h.Vault == v {
			t.Fatal("a vault without room was recorded")
		}
	}
	// Another device of bob names the vault's head in its gossip: not compared here, and no failure.
	c := b.pair("phone")
	st := b.e.State()
	ref := a.headOf(v)
	craft(t, b, c.holder, b.d.AKEpoch(), 1, b.d.AK(), gossipPayload{Logs: st.Logs, Heads: []sync.HeadRef{ref}})
	ok(t, b.e.CheckGossip(w.ctx, b.d.AK(), b.d.AKEpoch()))
	if got := b.headOf(v); got != (sync.HeadRef{}) {
		t.Fatalf("the gossip check recorded the vault without room: %+v", got)
	}
	// The personal vault goes on, into the reserve.
	for range 15 {
		b.write(logs.NewID(), login("own"))
	}
	b.restarts()

	// The tree does not fit either.
	size := b.e.Transparency().Size
	b.plant(tt, 40)
	_, err = b.tsync()
	want(t, err, tlog.ErrTooLarge)
	if got := b.e.Transparency().Size; got != size {
		t.Fatalf("view of %d leaves, had %d", got, size)
	}
	// A gossiped tree head beyond the view is not taken for a rollback.
	p := gossip{Logs: b.e.State().Logs, Heads: []sync.HeadRef{},
		Tlog: &sync.GossipTree{N: 1, TreeRef: sync.TreeRef{Size: uint64(len(tt.tree)), Root: tlog.Root(treeHashes(tt.tree))}}}
	craft(t, b, c.holder, b.d.AKEpoch(), 2, b.d.AK(), p)
	ok(t, b.e.CheckGossip(w.ctx, b.d.AK(), b.d.AKEpoch()))
	if got := b.e.Transparency().Size; got != size {
		t.Fatalf("the gossip check kept a view of %d leaves, had %d", got, size)
	}

	// With room, all of them are accepted.
	restore()
	b.mustRead(t, v, 21)
	b.mustSync()
	b.restarts()

	// What was accepted once stays usable when the room is gone: a sync without news needs none.
	restore = sync.LimitState(b.encoded()+reserve-1, reserve)
	_, err = b.read(v)
	ok(t, err)
	b.mustSync()

	// The copies of logs do not count: they give way when the state is written.
	st = b.e.State()
	if extra := len(st.Encode()) - b.encoded(); extra < 2000 {
		t.Fatalf("setup: copies of %d bytes", extra)
	}
	a.writeIn(v, logs.NewID(), login("one more"))
	restore()
	restore = sync.LimitState(b.encoded()+reserve+1000, reserve)
	b.mustRead(t, v, 22)
}

// headOf returns the reference of the head x accepted in a vault.
func (x *dev) headOf(v logs.ID) sync.HeadRef {
	for _, h := range x.e.State().Heads {
		if h.Vault == v {
			return sync.HeadRef{Vault: v, Seq: h.Seq, Hash: h.Hash}
		}
	}
	return sync.HeadRef{}
}

// TestStateTooLarge (07 CS-22): a state that does not fit loses the copies of other logs first, then the copy of the
// own account log; one that still does not fit is not written, and the stored one stays.
func TestStateTooLarge(t *testing.T) {
	w := newWorld(t)
	a := w.create("alice")
	_, err := a.e.Sync(w.ctx)
	ok(t, err)
	st := a.e.State()
	if len(st.Copies) == 0 || len(st.AccountLog) == 0 {
		t.Fatal("setup: no copies")
	}
	noCopies := *st
	noCopies.Copies = nil
	bare := noCopies
	bare.AccountLog = nil
	const file = 200 // more than the sealed file adds, less than either copy
	steps := []struct {
		name            string
		limit           int
		copies, account bool
		err             error
	}{
		{"fits", len(st.Encode()) + file, true, true, nil},
		{"without copies", len(noCopies.Encode()) + file, false, true, nil},
		{"without account copy", len(bare.Encode()) + file, false, false, nil},
		{"too large", len(bare.Encode()) - file, false, false, sync.ErrStateTooLarge},
	}
	for _, s := range steps {
		restore := sync.LimitState(s.limit, 0)
		before := a.e.State().Counter
		_, err := a.e.Sync(w.ctx)
		restore()
		if s.err != nil {
			want(t, err, s.err)
			if got := a.e.State().Counter; got != before {
				t.Fatalf("%s: the state changed", s.name)
			}
			a.restarts()
			continue
		}
		ok(t, err)
		got := a.e.State()
		if (len(got.Copies) > 0) != s.copies || (len(got.AccountLog) > 0) != s.account {
			t.Fatalf("%s: %d copies, account copy %d", s.name, len(got.Copies), len(got.AccountLog))
		}
		a.restarts()
	}
}

// TestSealStateList (07 CS-22): a list longer than a reader accepts is refused when it is written.
func TestSealStateList(t *testing.T) {
	s := sampleState(t)
	s.Revocations = make([]logs.ID, 65537)
	for i := range s.Revocations {
		binary.BigEndian.PutUint32(s.Revocations[i][:], uint32(i))
	}
	key := make([]byte, 32)
	_, err := sync.SealState(key, s)
	want(t, err, sync.ErrStateTooLarge)
	s.Revocations = s.Revocations[:65536]
	b, err := sync.SealState(key, s)
	ok(t, err)
	restore := sync.LimitState(len(b), 0) // the bound itself is allowed
	defer func() { restore() }()
	_, err = sync.SealState(key, s)
	ok(t, err)
	restore()
	restore = sync.LimitState(len(b)-1, 0)
	_, err = sync.SealState(key, s)
	want(t, err, sync.ErrStateTooLarge)
	_, err = sync.OpenState(key, s.Holder, b)
	ok(t, err)
}

// TestHeadAfterFailedOperation (07 CS-10): a head that an operation accepted before it failed is recorded by the next
// one, although the server then serves nothing new.
func TestHeadAfterFailedOperation(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	x.write(logs.NewID(), login("a"))
	st := y.e.State()
	craft(t, y, x.holder, y.d.AKEpoch(), 1, y.d.AK(), gossipPayload{Logs: st.Logs,
		Heads: []sync.HeadRef{{Vault: x.vault, Seq: x.headOf(x.vault).Seq, Hash: logs.Hash{1}}}})
	want(t, y.e.CheckGossip(w.ctx, y.d.AK(), y.d.AKEpoch()), sync.ErrFork)
	if y.headOf(x.vault) == x.headOf(x.vault) {
		t.Fatal("setup: the failed operation was recorded")
	}
	_, err := y.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	if y.headOf(x.vault) != x.headOf(x.vault) {
		t.Fatalf("head %+v, want %+v", y.headOf(x.vault), x.headOf(x.vault))
	}
}

// gossip is the plaintext of a gossip record (07 XC-5).
type gossip struct {
	Logs  sync.Logs        `cbor:"logs"`
	Heads []sync.HeadRef   `cbor:"heads"`
	Time  uint64           `cbor:"time"`
	Tlog  *sync.GossipTree `cbor:"tlog"`
}
