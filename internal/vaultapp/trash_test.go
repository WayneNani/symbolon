package vaultapp

import (
	"maps"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// trashed writes an item that was moved to the trash the given days ago, as another device.
func (w *world) trashed(o *other, v logs.ID, days uint64) {
	o.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "alt", Trashed: uint64(w.clock.Now().Unix()) - days*86400})
}

// inBin returns how many items the trash shows.
func (x *desk) inBin() int {
	x.w.t.Helper()
	l, err := x.b.ListTrash()
	must(x.w.t, err)
	return len(l)
}

// syncs syncs, and returns how many requests that took.
func (x *desk) syncs() int {
	x.w.t.Helper()
	before := x.w.net.calls
	_, err := x.b.SyncNow()
	must(x.w.t, err)
	return x.w.net.calls - before
}

// TestTrashExpires (04 TR-3): a sync deletes what has been in the trash for 30 days, each vault through one head, and asks the
// server nothing while nothing is due.
func TestTrashExpires(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	pv := f.phone.personal()
	without := x.syncs()
	f.trashed(f.phone, pv, 29)
	x.syncs()
	if got := x.syncs(); got != without || x.inBin() != 1 {
		t.Fatalf("%d requests instead of %d, %d in the trash", got, without, x.inBin())
	}
	f.trashed(f.phone, pv, 30)
	f.trashed(f.phone, pv, 31)
	f.trashed(f.bob, f.shared, 30)
	own, shared := f.heads(pv), f.heads(f.shared)
	x.syncs()
	if x.inBin() != 1 || f.heads(pv) != own+1 || f.heads(f.shared) != shared+1 {
		t.Fatalf("%d in the trash, %d and %d heads", x.inBin(), f.heads(pv)-own, f.heads(f.shared)-shared)
	}
	if got := x.syncs(); got != without {
		t.Fatalf("%d requests afterwards instead of %d", got, without)
	}
}

// TestTrashClocks (04 TR-3): the time of a clock that was never set deletes nothing by itself, nor does one in the future.
func TestTrashClocks(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "1970", Trashed: 1})
	w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "2100", Trashed: 4_102_444_800})
	heads := w.heads(pv)
	x.syncs()
	if x.inBin() != 2 || w.heads(pv) != heads {
		t.Fatalf("%d in the trash", x.inBin())
	}
}

// TestTrashNotWritable (04 TR-3, TR-6, HD-11; 07 CS-18): nothing is deleted by itself in a vault that one only reads, that
// stopped or that did not sync, and without a server.
func TestTrashNotWritable(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	pv := f.phone.personal()
	f.trashed(f.bob, f.teamVlt, 1) // read-only
	f.trashed(f.bob, f.shared, 0)  // stopped
	f.trashed(f.phone, pv, 0)
	x.syncs()
	f.contradicts(x, "Neu")
	x.syncs()
	s := x.app.s
	if !s.halted(f.shared) || x.inBin() != 3 {
		t.Fatalf("setup: %d in the trash", x.inBin())
	}
	f.clock.advance(items.TrashRetention * time.Second) // locks the app
	heads := func() int { return f.heads(pv) + f.heads(f.teamVlt) + f.heads(f.shared) }
	before := heads()

	f.net.signInErr = client.ErrUnavailable
	must(t, x.b.Unlock())
	if x.app.s.local == nil || x.inBin() != 3 || heads() != before {
		t.Fatalf("offline: %d in the trash", x.inBin())
	}
	overdue, err := x.b.ListTrash()
	must(t, err)
	for _, it := range overdue {
		if it.PurgeAt != "" {
			t.Errorf("the day it goes is over: %+v", it)
		}
	}
	f.net.signInErr = nil
	x.app.Lock()
	must(t, x.b.Unlock())
	if !x.app.s.halted(f.shared) || x.inBin() != 2 || heads() != before+1 {
		t.Fatalf("online: %d in the trash, %d heads", x.inBin(), heads()-before)
	}
}

// TestTrashUnconfirmed (04 TR-3; 07 UC-2): a sync of an unconfirmed device deletes nothing.
func TestTrashUnconfirmed(t *testing.T) {
	w, x := paired(t)
	unconfirm(t, x)
	w.trashed(w.phone, w.phone.personal(), 31)
	heads := w.heads(w.phone.personal())
	if x.syncs(); x.inBin() != 1 || w.heads(w.phone.personal()) != heads {
		t.Fatalf("%d in the trash", x.inBin())
	}
}

// TestTrashNotSynced (04 TR-3; 07 XC-2): in a vault that this sync did not bring up to date, or that waits for the comparison with
// other members, nothing is deleted by itself, nor before a re-anchoring or in a vault that takes no changes here.
func TestTrashNotSynced(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	w.trashed(w.phone, pv, 0)
	x.syncs()
	s, heads := x.app.s, w.heads(pv)
	v, _ := s.vault(pv)
	v.writable = false // its log still lets the account write (HD-11)
	s.purgeExpired(w.ctx, nil)
	for _, e := range s.entries {
		if inTrash(e) {
			e.plain.Trashed -= items.TrashRetention
		}
	}
	s.purgeExpired(w.ctx, nil)
	v.writable = true
	s.purgeExpired(w.ctx, []logs.ID{pv})
	s.reanchor = true
	s.purgeExpired(w.ctx, nil)
	if w.heads(pv) != heads {
		t.Fatal("purged")
	}
	s.reanchor = false
	if s.purgeExpired(w.ctx, nil); w.heads(pv) != heads+1 {
		t.Fatal("not purged")
	}
}

// TestTrashRace (04 TR-3): a lost race is silent and waits for the next sync.
func TestTrashRace(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	w.trashed(w.phone, pv, 30)
	sleeps := w.clock.sleeps
	w.net.onPutHead = func() {
		w.net.onPutHead = nil
		w.phone.put(pv, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "gleichzeitig"})
	}
	st, err := x.b.SyncNow()
	must(t, err)
	if st.State != "ok" || st.Problem != nil || x.inBin() != 1 || w.clock.sleeps != sleeps {
		t.Fatalf("status %+v, %d in the trash", st, x.inBin())
	}
	x.syncs()
	if x.inBin() != 0 {
		t.Fatal("not purged at the next sync")
	}
}

// TestTrashBatch (04 TR-3): more than one head holds waits for the next sync.
func TestTrashBatch(t *testing.T) {
	w, x := paired(t)
	pv := w.phone.personal()
	for range devicelayer.PurgeBatch + 1 {
		w.trashed(w.phone, pv, 30)
	}
	for _, left := range []int{1, 0} {
		heads := w.heads(pv)
		if x.syncs(); x.inBin() != left || w.heads(pv) != heads+1 {
			t.Fatalf("%d in the trash, want %d", x.inBin(), left)
		}
	}
}

// agentPlain is a record of a machine, as anybody who writes in a vault can store it.
func agentPlain(id logs.ID, trashed uint64) *items.Plain {
	return &items.Plain{Type: items.TypeAgent, Title: "claude-ci", Trashed: trashed, Agent: &items.AgentRecord{ID: items.ID(id),
		Kid: make([]byte, 32), Secrets: []items.AgentSecret{{Handle: "h", Item: items.ID{1}, Hosts: []string{"a.example.org"}}}}}
}

// TestTrashAgents (04 TR-3; 23 AG-5): no sync deletes an agent record by itself or ends a machine.
func TestTrashAgents(t *testing.T) {
	f := newFamily(t)
	x := f.desk()
	x.pair()
	id := f.agentMachine(t).Identity().ID()
	lives := func(when string) {
		t.Helper()
		heads := f.heads(f.shared)
		x.syncs()
		accepted, err := devicelayer.AcceptedMachines(f.ctx, x.app.s.conn)
		if must(t, err); !accepted[id] || x.inBin() != 1 || f.heads(f.shared) != heads {
			t.Fatalf("%s: accepted %v, %d in the trash", when, accepted[id], x.inBin())
		}
	}
	f.bob.put(f.shared, logs.NewID(), agentPlain(id, uint64(f.clock.Now().Unix())-31*86400))
	lives("no record of its own")
	f.phone.put(f.secrets, logs.NewID(), agentPlain(id, 0))
	f.net.noLogs = []logs.ID{f.secrets}
	lives("its own record not synced")
	if len(x.app.status.failed) != 1 {
		t.Fatalf("setup: failed %v", x.app.status.failed)
	}
}

// TestTrashAgentByHand (23 AG-5): the machine of this account ends when its own record goes to the trash, and never with the record
// of another member.
func TestTrashAgentByHand(t *testing.T) {
	for _, c := range []struct {
		name                 string
		own, failed, inTrash bool
	}{{"deleted, no own record", false, false, true}, {"deleted, own record", true, false, true},
		{"deleted, own record not synced", true, true, true}, {"moved and deleted, no own record", false, false, false},
		{"moved and deleted, own record", true, false, false}} {
		t.Run(c.name, func(t *testing.T) {
			f := newFamily(t)
			x := f.desk()
			x.pair()
			id := f.agentMachine(t).Identity().ID()
			lives := func() bool {
				_, ok := f.srv.Session(f.phone.d.Log().Account()).Machines()[id]
				return ok
			}
			own, foreign := key{f.secrets, logs.NewID()}, key{f.shared, logs.NewID()}
			if c.own {
				f.phone.put(own.vault, own.item, agentPlain(id, 0))
			}
			if c.failed {
				f.net.noLogs = []logs.ID{f.secrets}
			}
			trashed := uint64(0)
			if c.inTrash {
				trashed = uint64(f.clock.Now().Unix()) - 86400
			}
			f.bob.put(foreign.vault, foreign.item, agentPlain(id, trashed))
			x.syncs()
			if !c.inTrash {
				must(t, x.trash(itemID(foreign)))
			}
			must(t, x.b.PurgeItem(itemID(foreign)))
			if !lives() {
				t.Fatal("the machine ended")
			}
			if !c.own {
				return
			}
			f.net.noLogs = nil
			x.syncs()
			must(t, x.trash(itemID(own)))
			if lives() {
				t.Fatal("the machine of the account's own record goes on")
			}
		})
	}
}

// TestTrashDates (04 TR-3): the trash names a day only for what will be deleted by itself on it.
func TestTrashDates(t *testing.T) {
	w, x := paired(t)
	now := uint64(w.clock.Now().Unix())
	for _, p := range []*items.Plain{{Type: items.TypeNote, Title: "frisch", Trashed: now}, {Type: items.TypeNote, Title: "1970", Trashed: 1},
		agentPlain(logs.NewID(), now)} {
		w.phone.put(w.phone.personal(), logs.NewID(), p)
	}
	x.syncs()
	l, err := x.b.ListTrash()
	must(t, err)
	got := map[string]string{}
	for _, it := range l {
		got[it.Title] = it.PurgeAt
	}
	want := map[string]string{"frisch": iso(time.Unix(int64(now+items.TrashRetention), 0)), "1970": "", "claude-ci": ""}
	if !maps.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

// TestPurgeNotDropped (04 TR-5, OI-62): an item deleted by hand is gone also if the server keeps its older revisions, and the
// user gets an error.
func TestPurgeNotDropped(t *testing.T) {
	w, x := paired(t)
	w.trashed(w.phone, w.phone.personal(), 1)
	x.syncs()
	l, err := x.b.ListTrash()
	must(t, err)
	w.net.purgeErr = errInjected
	wantCode(t, x.b.PurgeItem(l[0].ID), CodeUnknown)
	if x.inBin() != 0 {
		t.Fatal("still in the trash")
	}
}
