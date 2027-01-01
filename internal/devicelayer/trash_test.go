package devicelayer

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// purger is the server of a purge.
type purger struct {
	machineList
	dropped []logs.ID
	dropErr error
	accepts int // the calls of PurgeItem before dropErr
}

func (p *purger) PurgeItem(_ context.Context, _, item logs.ID, _ uint64) error {
	if p.dropped = append(p.dropped, item); len(p.dropped) <= p.accepts {
		return nil
	}
	return p.dropErr
}

const trashedAt = 1_800_000_000

// bin writes the items into a vault and returns what the trash of it shows.
func (w *world) bin(v logs.ID, list ...*items.Plain) []items.Triple {
	w.t.Helper()
	before := w.eng.VaultState(v).Triples()
	for _, p := range list {
		w.putPlain(w.eng, w.d, v, p)
	}
	return slices.DeleteFunc(w.eng.VaultState(v).Triples(), func(tr items.Triple) bool { return slices.Contains(before, tr) })
}

func trashedNote(title string) *items.Plain {
	return &items.Plain{Type: items.TypeNote, Title: title, Trashed: trashedAt}
}

// graves returns how many tombstones a vault has.
func (w *world) graves(v logs.ID) (n int) {
	w.t.Helper()
	for _, tr := range w.eng.VaultState(v).Triples() {
		rev, err := w.eng.Open(v, logs.ID(tr.Item))
		must(w.t, err)
		if rev.IsTombstone() {
			n++
		}
	}
	return n
}

// TestPurgeExpired (04 TR-3): all of it goes through one head; what another device changed since it was seen stays.
func TestPurgeExpired(t *testing.T) {
	w := newWorld(t)
	s, sleeps := w.sleepy()
	pv, conn := w.personal(), &purger{}
	list := w.bin(pv, trashedNote("one"), trashedNote("two"))
	before := headSeq(w, pv)
	n, err := s.PurgeExpired(w.ctx, conn, pv, list)
	if must(t, err); n != 2 || headSeq(w, pv) != before+1 || w.graves(pv) != 2 || len(conn.dropped) != 2 || len(sleeps.waits) != 0 {
		t.Fatalf("%d purged, %d heads, %d tombstones, %d dropped", n, headSeq(w, pv)-before, w.graves(pv), len(conn.dropped))
	}
	// Seen before somebody changed it: the whole head waits.
	if n, err := s.PurgeExpired(w.ctx, conn, pv, list); n != 0 || !errors.Is(err, ErrItemChanged) {
		t.Fatalf("%d purged, %v", n, err)
	}
	if headSeq(w, pv) != before+1 {
		t.Fatal("written over a change")
	}
}

// TestPurgeExpiredRace (04 TR-3): a lost race for the head is left to the next sync, without a wait or a second attempt. What the
// server took counts as purged, also if it was not read back or its older revisions are still there.
func TestPurgeExpiredRace(t *testing.T) {
	w := newWorld(t)
	s, sleeps := w.sleepy()
	pv, conn, tries := w.personal(), &purger{}, 0
	list := w.bin(pv, trashedNote("one"))
	w.tr.hook = func(m string) error {
		if m == "PutHead" {
			tries++
			return sync.ErrConflict
		}
		return nil
	}
	n, err := s.PurgeExpired(w.ctx, conn, pv, list)
	if n != 0 || !errors.Is(err, ErrNotSaved) || tries != 1 || len(sleeps.waits) != 0 || len(conn.dropped) != 0 {
		t.Fatalf("%d purged, %v after %d tries and %d waits", n, err, tries, len(sleeps.waits))
	}
	w.tr.hook = func(m string) error { // the head is stored, and the answer about it does not come
		if m == "GetHeads" {
			return errInjected
		}
		return nil
	}
	if n, err = s.PurgeExpired(w.ctx, conn, pv, list); n != 1 || !errors.Is(err, ErrSavedUnread) || len(conn.dropped) != 1 {
		t.Fatalf("not read back: %d purged, %v", n, err)
	}
	w.tr.hook, conn.dropErr = nil, errInjected
	_, err = w.eng.SyncVault(w.ctx, pv)
	must(t, err)
	list = w.bin(pv, trashedNote("two"), trashedNote("three"), trashedNote("four"))
	conn.dropped, conn.accepts = nil, 1 // the server fails at the second of three: all are deleted, and the third is not asked for
	n, err = s.PurgeExpired(w.ctx, conn, pv, list)
	if n != 3 || !errors.Is(err, ErrNotDropped) || w.graves(pv) != 4 || len(conn.dropped) != 2 {
		t.Fatalf("not dropped: %d purged, %v, %d tombstones, %d asked for", n, err, w.graves(pv), len(conn.dropped))
	}
}

// TestRestore (04 TR-2, 23 AG-5): an agent record is not restored.
func TestRestore(t *testing.T) {
	note, record := trashedNote("one"), agentRecord("agent", 1, trashedAt)
	must(t, Restore(note))
	if err := Restore(record); note.Trashed != 0 || !errors.Is(err, ErrAgentRestore) || record.Trashed != trashedAt {
		t.Fatalf("%v: %d and %d", err, note.Trashed, record.Trashed)
	}
}

// TestPurgeRights (04 TR-3, TR-6): a device that may not write, or an account that lost the right, asks the server nothing.
func TestPurgeRights(t *testing.T) {
	w := newWorld(t)
	s, conn := w.session(), &purger{}
	list := w.bin(w.shared, trashedNote("one"))
	s.Writable = func() error { return logs.ErrUnconfirmed }
	if _, err := s.PurgeExpired(w.ctx, conn, w.shared, list); !errors.Is(err, logs.ErrUnconfirmed) {
		t.Fatal(err)
	}
	if err := s.Purge(w.ctx, conn, w.shared, list[0]); !errors.Is(err, logs.ErrUnconfirmed) {
		t.Fatal(err)
	}
	s.Writable = func() error { return nil }
	rv, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, &w.bobOrg)
	must(t, err)
	must(t, w.bobEng.Grant(w.ctx, w.bobD, rv, []sync.Share{{Account: w.d.Log().Account(), Role: logs.RoleRead}}))
	_, err = w.eng.LoadVaultKeys(w.ctx, w.d, rv)
	must(t, err)
	_, err = w.eng.SyncVault(w.ctx, rv)
	must(t, err)
	if _, err := s.PurgeExpired(w.ctx, conn, rv, list); !errors.Is(err, ErrWriteLost) {
		t.Fatal(err)
	}
	if len(conn.dropped) != 0 {
		t.Fatal("dropped")
	}
}

// TestPurge (04 TR-4): by hand a lost race is repeated; what changed since it was shown stays.
func TestPurge(t *testing.T) {
	w := newWorld(t)
	s, sleeps := w.sleepy(func() error { delete(w.tr.fail, "PutHead"); return nil })
	pv, conn := w.personal(), &purger{}
	note, record := w.bin(pv, trashedNote("one"))[0], w.bin(pv, agentRecord("agent", 1, 0))[0]
	w.tr.fail["PutHead"] = sync.ErrConflict
	must(t, s.Purge(w.ctx, conn, pv, note))
	if len(sleeps.waits) != 1 || w.graves(pv) != 1 || len(conn.dropped) != 1 {
		t.Fatalf("%d waits, %d tombstones", len(sleeps.waits), w.graves(pv))
	}
	if err := s.Purge(w.ctx, conn, pv, note); !errors.Is(err, ErrItemChanged) {
		t.Fatal(err)
	}
	if err := s.Purge(w.ctx, conn, pv, items.Triple{Item: items.ID(logs.NewID())}); !errors.Is(err, ErrItemChanged) {
		t.Fatal(err)
	}
	conn.listErr = errInjected
	if err := s.Purge(w.ctx, conn, pv, record); !errors.Is(err, errInjected) || w.graves(pv) != 1 {
		t.Fatalf("purged while the machine goes on: %v", err)
	}
}

// TestTrash (04 TR-1): items go through one head; what is in the trash or gone by then needs nothing, and nothing at all no head.
func TestTrash(t *testing.T) {
	w := newWorld(t)
	x := w.desk(sync.NewMemStore(), false)
	pv := w.personal()
	ids := x.notes(pv, "a", "b")
	before := len(w.srv.Heads(pv))
	must(t, x.Trash(w.ctx, pv, ids[:1], w.now))
	must(t, x.Trash(w.ctx, pv, append(ids, logs.NewID()), w.now))
	must(t, x.Trash(w.ctx, pv, ids, w.now))
	x.wantLive(pv, "Mail")
	if got := len(w.srv.Heads(pv)) - before; got != 2 {
		t.Errorf("%d heads", got)
	}
}
