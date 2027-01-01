package sync_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// holding answers a log read from the answer that it gave before, as the client does during a sync (SY-11), until a read
// has to reach the server (sync.Again).
type holding struct {
	sync.Transport
	held map[string][][]byte
}

func (h *holding) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if sync.ReadsAgain(ctx) {
		return h.Transport.GetLog(ctx, id, from)
	}
	key := fmt.Sprint(id, from)
	if out, ok := h.held[key]; ok {
		return out, nil
	}
	out, err := h.Transport.GetLog(ctx, id, from)
	h.held[key] = out
	return out, err
}

// race opens x's engine again over a transport that holds the answers of log reads and runs other once, right before x's
// engine fetches the heads of vault v: what other writes is newer than every log copy of the operation.
func (x *dev) race(v logs.ID, other func()) {
	x.tr = &holding{Transport: x.tr, held: map[string][][]byte{}}
	x.withFaults(func(op string, id logs.ID) error {
		if f := other; op == "GetHeads" && id == v && f != nil {
			other = nil
			f()
		}
		return nil
	})
}

// counting opens x's engine again over a transport that rewrites served logs and counts the fetches of each.
func (x *dev) counting(edit func(id logs.LogID, n int, out [][]byte) [][]byte) map[logs.LogID]int {
	n := map[logs.LogID]int{}
	x.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		n[id]++
		return edit(id, n[id], out)
	}})
	return n
}

// upTo returns the served entries (a tail of the log) without those from seq end on.
func upTo(t testing.TB, out [][]byte, end uint64) [][]byte {
	t.Helper()
	return slices.DeleteFunc(slices.Clone(out), func(b []byte) bool {
		e, err := logs.Decode(b)
		ok(t, err)
		return e.Seq >= end
	})
}

// raceWorld is a vault of alice that bob reads and writes.
func raceWorld(t *testing.T) (f *fam, a, b *dev, v logs.ID) {
	f = newFam(t)
	a, b = f.a, f.join(t, "bob")
	v = a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	return f, a, b, v
}

// TestRaceVaultLog (04 SY-8): between bob's fetch of the vault log and of the heads an admin rotates the vault and
// writes a head under the new epoch. That is no rollback: the log is fetched again, with the new key.
func TestRaceVaultLog(t *testing.T) {
	f, a, b, v := raceWorld(t)
	c := f.join(t, "carol")
	a.grant(t, v, logs.RoleRead, c)
	b.race(v, func() {
		_, err := a.e.Revoke(f.w.ctx, a.d, v, []logs.ID{acct(c)})
		ok(t, err)
		a.writeIn(v, logs.NewID(), login("raced"))
	})
	b.mustRead(t, v, 2)
	if _, epoch := b.e.Position(v); epoch != 1 {
		t.Fatalf("epoch %d", epoch)
	}
}

// TestRacePeerLog: alice's account log grows after bob fetched it in the same operation, and her head names the new
// position.
func TestRacePeerLog(t *testing.T) {
	f, a, b, v := raceWorld(t)
	c := f.join(t, "carol")
	b.race(v, func() {
		a.pair("phone")
		_, err := a.e.SyncAccount(f.w.ctx)
		ok(t, err)
		a.writeIn(v, logs.NewID(), login("raced"))
	})
	a.grant(t, v, logs.RoleRead, c) // a new vault entry: bob fetches alice's log for it, before the heads
	_, err := b.e.LoadVaultKeys(f.w.ctx, b.d, v)
	ok(t, err)
	a.grant(t, v, logs.RoleRead, f.join(t, "dave"))
	_, err = b.e.SyncVault(f.w.ctx, v)
	ok(t, err)
	if n := len(b.e.VaultState(v).Triples()); n != 2 {
		t.Fatalf("%d items", n)
	}
}

// TestRaceOwnLog: another device of bob adds a device and writes a head. The own log is fetched again and its notice
// (AL-11) is kept.
func TestRaceOwnLog(t *testing.T) {
	f, _, b, v := raceWorld(t)
	b2 := b.pair("laptop")
	_, err := b.e.SyncAccount(f.w.ctx)
	ok(t, err)
	b2.mustRead(t, v, 1)
	b.race(v, func() {
		b2.pair("phone")
		_, err := b2.e.SyncAccount(f.w.ctx)
		ok(t, err)
		b2.writeIn(v, logs.NewID(), login("raced"))
	})
	b.mustRead(t, v, 2)
	n := b.e.Notices()
	if len(n) != 1 || n[0].Type != logs.TypeAddAuthority || n[0].Seq != b.d.Log().Len()-1 {
		t.Fatalf("notices %+v", n)
	}
}

// TestRaceGrantedIdentity: bob rotates his account on another device, and alice grants him a vault under the new
// identity. The device that has not synced its account since fetches its own log again: the grant is not malformed.
func TestRaceGrantedIdentity(t *testing.T) {
	f, a, b, _ := raceWorld(t)
	b2 := b.pair("laptop")
	ok(t, b.e.SyncVaultLog(f.w.ctx, b.vault))
	out, err := b.d.Rotate(logs.ReasonScheduled, b.e.VaultLog(b.vault))
	ok(t, err)
	ok(t, b.e.Publish(f.w.ctx, out))
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b)
	_, err = b2.e.AcceptOwner(f.w.ctx, a.d.Log().Ref())
	ok(t, err)
	_, err = b2.e.LoadVaultKeys(f.w.ctx, b2.d, v)
	ok(t, err)
	_, err = b2.e.SyncVault(f.w.ctx, v)
	ok(t, err)
}

// orgRace is two empty org vaults, in the order of Sync, that bob reads.
func orgRace(t *testing.T) (f *fam, a, b *dev, vs []logs.ID) {
	f = newFam(t)
	a, b = f.a, f.join(t, "bob")
	for range 2 {
		v, err := a.e.CreateVault(f.w.ctx, a.d, logs.VaultShared, &f.org.Org)
		ok(t, err)
		a.grant(t, v, logs.RoleRead, b)
		b.mustRead(t, v, 0)
		vs = append(vs, v)
	}
	slices.SortFunc(vs, func(x, y logs.ID) int { return slices.Compare(x[:], y[:]) })
	return f, a, b, vs
}

// TestRaceOrgLog: in a sync of two org vaults the org log and alice's log are fetched for the first one; an entry of
// the second one names later positions of both.
func TestRaceOrgLog(t *testing.T) {
	f, a, b, vs := orgRace(t)
	w := f.w
	c := f.join(t, "carol")
	a.grant(t, vs[0], logs.RoleRead, c) // bob fetches the org log and alice's for it
	b.race(vs[0], func() {
		a.pair("phone")
		_, err := a.e.SyncAccount(w.ctx)
		ok(t, err)
		d := f.join(t, "dave")
		a.grant(t, vs[1], logs.RoleRead, d)
	})
	_, err := b.e.Sync(w.ctx)
	ok(t, err)
	if o, _ := b.e.Org(f.org.Org); len(o.Members()) != 4 {
		t.Fatalf("%d members", len(o.Members()))
	}
}

// TestWithheldLog (04 SY-8): a server that keeps withholding the end of a log that a served head names gets the same
// alarm after one more fetch, not a loop, and nothing is accepted.
func TestWithheldLog(t *testing.T) {
	f, a, b, v := raceWorld(t)
	log := logs.LogID{Kind: logs.KindVault, ID: v}
	end := b.e.VaultLog(v).Len()
	a.grant(t, v, logs.RoleRead, f.join(t, "carol"))
	a.writeIn(v, logs.NewID(), login("new"))
	n := b.counting(func(id logs.LogID, _ int, out [][]byte) [][]byte {
		if id == log {
			return upTo(t, out, end)
		}
		return out
	})
	_, err := b.e.LoadVaultKeys(f.w.ctx, b.d, v)
	ok(t, err)
	before := b.e.State()
	clear(n)
	_, err = b.e.SyncVault(f.w.ctx, v)
	want(t, err, sync.ErrRollback, logs.ErrRollback, items.ErrRollback)
	var beyond *logs.BeyondError
	if !errors.As(err, &beyond) || beyond.Log != log {
		t.Fatalf("cause %v", err)
	}
	if n[log] != 2 {
		t.Fatalf("the vault log was fetched %d times", n[log])
	}
	if got := b.e.State(); got.Counter != before.Counter {
		t.Fatal("the state was written")
	}
}

// TestWithheldPeerLog: the same for the account log of the head's author.
func TestWithheldPeerLog(t *testing.T) {
	f, a, b, v := raceWorld(t)
	log := logs.LogID{Kind: logs.KindAccount, ID: acct(a)}
	end := a.d.Log().Len()
	a.pair("phone")
	_, err := a.e.SyncAccount(f.w.ctx)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("new"))
	n := b.counting(func(id logs.LogID, _ int, out [][]byte) [][]byte {
		if id == log {
			return upTo(t, out, end)
		}
		return out
	})
	_, err = b.e.SyncVault(f.w.ctx, v)
	want(t, err, sync.ErrRollback)
	if n[log] != 2 {
		t.Fatalf("alice's log was fetched %d times", n[log])
	}
}

// TestRollbackAtOnce (03 FR-2): a log that ends below the device's mark is a rollback on the first fetch; no fetch
// follows. The same when the log is fetched again because of a head.
func TestRollbackAtOnce(t *testing.T) {
	f, a, b, v := raceWorld(t)
	log := logs.LogID{Kind: logs.KindVault, ID: v}
	mark := b.e.VaultLog(v).Len()
	for _, short := range []int{1, 2} { // the fetch that is cut below the mark
		a.grant(t, v, logs.RoleRead, f.join(t, "carol"))
		a.writeIn(v, logs.NewID(), login("new"))
		n := b.counting(func(id logs.LogID, n int, out [][]byte) [][]byte {
			switch {
			case id != log:
				return out
			case n < short:
				return upTo(t, out, mark)
			default:
				return upTo(t, out, mark-1)
			}
		})
		_, err := b.e.SyncVault(f.w.ctx, v)
		want(t, err, sync.ErrRollback)
		if n[log] != short {
			t.Fatalf("cut at fetch %d: %d fetches", short, n[log])
		}
		var beyond *logs.BeyondError
		if errors.As(err, &beyond) { // the log itself is too short, not a reference into it
			t.Fatalf("cut at fetch %d: %v", short, err)
		}
	}
}

// raceFails is race where op for id fails after other ran.
func (x *dev) raceFails(v logs.ID, op string, id logs.ID, other func()) {
	raced := false
	x.withFaults(func(o string, got logs.ID) error {
		if o == "GetHeads" && got == v && !raced {
			raced = true
			other()
			return nil
		}
		if raced && o == op && got == id {
			return errBoom
		}
		return nil
	})
}

// TestRefetchFails: when a log cannot be fetched again, or the keys that came with it cannot be loaded, the sync fails
// with the reason. That is no rollback.
func TestRefetchFails(t *testing.T) {
	grown := func(x *dev) {
		x.pair("phone")
		_, err := x.e.SyncAccount(x.w.ctx)
		ok(t, err)
	}
	for _, name := range []string{"vault log", "vault keys", "own log", "author's log"} {
		t.Run(name, func(t *testing.T) {
			f, a, b, v := raceWorld(t)
			c := f.join(t, "carol")
			a.grant(t, v, logs.RoleRead, c)
			b2 := b.pair("laptop")
			b2.mustRead(t, v, 1)
			b.mustRead(t, v, 1)
			rotated := func() {
				_, err := a.e.Revoke(f.w.ctx, a.d, v, []logs.ID{acct(c)})
				ok(t, err)
				a.writeIn(v, logs.NewID(), login("raced"))
			}
			switch name {
			case "vault log":
				b.raceFails(v, "GetLog", v, rotated)
			case "vault keys":
				b.raceFails(v, "GetVaultEnvelopes", v, rotated)
			case "own log":
				b.raceFails(v, "GetLog", acct(b), func() {
					grown(b2)
					b2.writeIn(v, logs.NewID(), login("raced"))
				})
			default:
				a.grant(t, v, logs.RoleRead, f.join(t, "dave")) // bob fetches alice's log for it, before the heads
				b.raceFails(v, "GetLog", acct(a), func() {
					grown(a)
					a.writeIn(v, logs.NewID(), login("raced"))
				})
			}
			_, err := b.e.SyncVault(f.w.ctx, v)
			want(t, err, errBoom)
			if errors.Is(err, sync.ErrRollback) {
				t.Fatalf("a lost connection is reported as a rollback: %v", err)
			}
		})
	}
	t.Run("org log", func(t *testing.T) {
		f, a, b, vs := orgRace(t)
		b.raceFails(vs[0], "GetLog", f.org.Org, func() { a.grant(t, vs[1], logs.RoleRead, f.join(t, "dave")) })
		_, err := b.e.Sync(f.w.ctx)
		want(t, err, errBoom)
		if errors.Is(err, sync.ErrRollback) {
			t.Fatalf("a lost connection is reported as a rollback: %v", err)
		}
	})
}
