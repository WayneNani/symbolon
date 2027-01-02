package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

var errCut = errors.New("connection lost")

// link is the connection of a device to memserver. It counts the requests, one for a plan as with the real client, and can
// break off for good before or after one of them.
type link struct {
	*memserver.Session
	requests []string
	cut      int                   // the request (from 1) at which the connection is lost, 0 for never
	answered bool                  // the server still does that request
	hook     func(op string) error // called before a request, if set; its error is the answer
	plan     bool                  // the requests belong to one that is counted
}

func request[T any](l *link, op string, do func() (T, error)) (T, error) {
	var none T
	if l.plan {
		return do()
	}
	l.requests = append(l.requests, op)
	n := len(l.requests)
	if l.cut > 0 && (n > l.cut || n == l.cut && !l.answered) {
		return none, errCut
	}
	if l.hook != nil {
		if err := l.hook(op); err != nil {
			return none, err
		}
	}
	v, err := do()
	if n == l.cut {
		return none, errCut
	}
	return v, err
}

func refusal(l *link, op string, do func() error) error {
	_, err := request(l, op, func() (struct{}, error) { return struct{}{}, do() })
	return err
}

func (l *link) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	return request(l, "GetLog", func() ([][]byte, error) { return l.Session.GetLog(ctx, id, from) })
}

func (l *link) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	return refusal(l, "AppendLog", func() error { return l.Session.AppendLog(ctx, id, e) })
}

func (l *link) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	return request(l, "GetVaultEnvelopes", func() ([]sync.Envelope, error) { return l.Session.GetVaultEnvelopes(ctx, v, after) })
}

func (l *link) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	return request(l, "GetHeads", func() (sync.HeadPage, error) { return l.Session.GetHeads(ctx, v, from) })
}

func (l *link) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	return request(l, "GetBlobs", func() ([]sync.BlobData, error) { return l.Session.GetBlobs(ctx, v, refs) })
}

func (l *link) PutBlobs(ctx context.Context, v logs.ID, b ...sync.BlobData) error {
	return refusal(l, "PutBlobs", func() error { return l.Session.PutBlobs(ctx, v, b...) })
}

func (l *link) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	return refusal(l, "PutHead", func() error { return l.Session.PutHead(ctx, v, h) })
}

func (l *link) PutChunk(ctx context.Context, v, item, att logs.ID, i uint64, c []byte) error {
	return refusal(l, "PutChunk", func() error { return l.Session.PutChunk(ctx, v, item, att, i, c) })
}

func (l *link) CommitAttachment(ctx context.Context, v, att logs.ID, n uint64) error {
	return refusal(l, "CommitAttachment", func() error { return l.Session.CommitAttachment(ctx, v, att, n) })
}

func (l *link) GetChunk(ctx context.Context, v, att logs.ID, i uint64) ([]byte, error) {
	return request(l, "GetChunk", func() ([]byte, error) { return l.Session.GetChunk(ctx, v, att, i) })
}

// plans sends the requests of a plan as one over l.
type plans struct {
	sync.Transport // of bundle
	bundle         *memserver.Ahead
	l              *link
}

func (p plans) Ahead(ctx context.Context, plan func(context.Context)) (func(), error) {
	return request(p.l, "plan", func() (func(), error) {
		p.l.plan = true
		defer func() { p.l.plan = false }()
		return p.bundle.Ahead(ctx, plan)
	})
}

// desk is a device of the phone's account with its session and connection.
type transferDesk struct {
	*Session
	w      *world
	link   *link
	bundle *memserver.Ahead // with plans
	store  sync.Store
	waits  int
	stops  int
}

// desk opens a device of the phone's account, with plans (04 SY-12) or with every request on its own, and syncs vaults.
func (w *world) desk(store sync.Store, bundled bool, vaults ...logs.ID) *transferDesk {
	w.t.Helper()
	x := &transferDesk{w: w, Session: w.session(), store: store, link: &link{Session: w.srv.Session(w.d.Log().Account())}}
	x.open(bundled, vaults...)
	x.Sleep = func(context.Context, time.Duration) error { x.waits++; return nil }
	return x
}

func (x *transferDesk) open(bundled bool, vaults ...logs.ID) {
	w := x.w
	w.t.Helper()
	cfg := sync.Config{Transport: x.link, Store: x.store, StateKey: bytes.Repeat([]byte{0x17}, 32), Account: w.d,
		Holder: w.d.Authority(), Server: "https://vault.example.org", Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: w.clock}
	if bundled {
		a := x.link.Ahead()
		x.bundle = a
		a.Transport = x.link
		p := plans{a, a, x.link}
		cfg.Transport, cfg.Ahead = p, p
	}
	e, err := sync.Open(cfg)
	must(w.t, err)
	x.Eng = e
	_, err = e.LoadKeyring(w.ctx, w.d)
	must(w.t, err)
	x.sync(append(vaults, w.personal())...)
	x.link.requests = nil
}

func (x *transferDesk) sync(vaults ...logs.ID) {
	x.w.t.Helper()
	for _, v := range vaults {
		must(x.w.t, x.SyncVault(x.w.ctx, v))
	}
}

// restart is the next start of the app with a working connection.
func (x *transferDesk) restart(vaults ...logs.ID) {
	x.w.t.Helper()
	x.link.cut, x.link.hook = 0, nil
	x.open(true, vaults...)
}

// add writes an item with the contents of its files.
func (x *transferDesk) add(v logs.ID, p items.Plain, files ...[]byte) logs.ID {
	x.w.t.Helper()
	id := logs.NewID()
	var list []file
	for i, b := range files {
		list = append(list, file{fmt.Sprintf("%d.bin", i), "application/octet-stream", uint64(len(b)),
			func() (io.Reader, error) { return bytes.NewReader(b), nil }})
	}
	must(x.w.t, x.WriteItem(x.w.ctx, v, id, withFiles(x.w.ctx, x.link.Session, v, p, list)))
	return id
}

func (x *transferDesk) notes(v logs.ID, titles ...string) []logs.ID {
	x.w.t.Helper()
	var ids []logs.ID
	for _, title := range titles {
		ids = append(ids, x.add(v, items.Plain{Type: items.TypeNote, Title: title}))
	}
	return ids
}

// step returns the transfer the user agrees to now.
func (x *transferDesk) step(from, to logs.ID, move bool, ids ...logs.ID) Transfer {
	return Transfer{From: from, To: to, Items: ids, Move: move, Shown: x.Audience(to), Chunks: x.link, Active: func() {}, Now: x.w.now,
		Stops: func(ctx context.Context, err error) bool {
			x.stops++
			_, ok := x.Eng.Contradicted(ctx, from, err)
			return ok && x.Eng.FetchAccepted(ctx, from) == 0
		}}
}

// run runs a step and returns the places.
func (x *transferDesk) run(t Transfer) (string, error) {
	x.w.t.Helper()
	out, err := x.Transfer(x.w.ctx, t)
	var places []string
	for i, o := range out {
		if o.Item != t.Items[i] {
			x.w.t.Fatalf("result %d is for another item", i)
		}
		name := [...]string{"source", "target", "both", "newer", "unknown", "gone"}[o.Place]
		if copied := slices.Contains([]Place{PlaceTarget, PlaceBoth, PlaceNewer, PlaceUnknown}, o.Place); copied == (o.Copy == logs.ID{}) {
			x.w.t.Errorf("%s: copy %v", name, o.Copy)
		}
		places = append(places, name)
	}
	return strings.Join(places, " "), err
}

// want runs a step and compares its places and error.
func (x *transferDesk) want(t Transfer, places string, want error) {
	x.w.t.Helper()
	got, err := x.run(t)
	if got != places || !errors.Is(err, want) || (err == nil) != (want == nil) {
		x.w.t.Errorf("%s, %v; want %s, %v", got, err, places, want)
	}
}

// live returns the live notes and files of a vault as the server serves them, sorted by title, with the sizes of their
// attachments, which are read and compared with what pattern gives.
func (x *transferDesk) live(v logs.ID) string {
	x.w.t.Helper()
	x.sync(v)
	var out []string
	for _, o := range x.Eng.OpenAll(v, x.Eng.VaultState(v).Triples()) {
		must(x.w.t, o.Err)
		p, err := o.Rev.Plain()
		must(x.w.t, err)
		if p.IsTombstone() || p.InTrash() {
			continue
		}
		name := p.Title
		for _, a := range p.Attachments {
			var b bytes.Buffer
			must(x.w.t, sync.DownloadAttachment(x.w.ctx, x.link.Session, v, o.Rev, &a, &b))
			if !bytes.Equal(b.Bytes(), pattern(b.Len())) {
				x.w.t.Errorf("%s: other data", p.Title)
			}
			name += fmt.Sprintf("+%d", b.Len())
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (x *transferDesk) wantLive(v logs.ID, want string) {
	x.w.t.Helper()
	if got := x.live(v); got != want {
		x.w.t.Errorf("live: %q, want %q", got, want)
	}
}

func pattern(n int) []byte { return bytes.Repeat([]byte("symbolon."), n/9+1)[:n] }

// revise writes the next revision of an item.
func (x *transferDesk) revise(v, item logs.ID, change func(*items.Plain)) {
	x.w.t.Helper()
	must(x.w.t, x.WriteItem(x.w.ctx, v, item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := cur.Plain()
		must(x.w.t, err)
		p.Attachments, err = k.CarryAttachments(cur, p.Attachments)
		change(p)
		return p, err
	}))
}

func toTrash(p *items.Plain)   { p.Trashed = 1 }
func purged(p *items.Plain)    { *p = items.Plain{Type: items.TypeTombstone} }
func corrected(p *items.Plain) { p.Title += "2" }

// bobTurns lets bob revise the item with a title in a vault.
func (w *world) bobTurns(v logs.ID, title string, change func(*items.Plain)) {
	w.t.Helper()
	w.bobReads(v)
	s := &Session{Eng: w.bobEng, D: w.bobD, Writable: func() error { return nil }}
	for _, o := range w.bobEng.OpenAll(v, w.bobEng.VaultState(v).Triples()) {
		if p, err := o.Rev.Plain(); err == nil && p.Title == title && p.Trashed == 0 {
			must(w.t, s.WriteItem(w.ctx, v, logs.ID(o.Rev.Header.Item), func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
				change(p)
				return p, nil
			}))
			return
		}
	}
	w.t.Fatalf("bob finds no %q", title)
}

// TestRule_MV9_Requests: a copy takes two requests and a move four, for one item as for a hundred; what is there already
// takes the sync alone. An attachment adds its chunks twice, the end of its upload and a second sync.
func TestRule_MV9_Requests(t *testing.T) {
	w := newWorld(t)
	x := w.desk(sync.NewMemStore(), true, w.secrets)
	pv := w.personal()
	var many []logs.ID
	for i := range 2*headItems + 3 {
		many = append(many, x.notes(pv, fmt.Sprint("note ", i))...)
	}
	file := x.add(pv, items.Plain{Type: items.TypeFile, Title: "file"}, pattern(2*items.ChunkSize+5), nil)
	plain := func(logs.ID) bool { return false }
	for _, c := range []struct {
		name  string
		items []logs.ID
		move  bool
		want  int
	}{
		{"copy one", many[:1], false, 2},
		{"copy it again", many[:1], false, 1},
		{"move one that is there", many[:1], true, 3},
		{"move one", many[1:2], true, 4},
		{"move a hundred", many[2:102], true, 4},
		{"move a hundred and one", many[102:], true, 8},
		{"move an attachment", []logs.ID{file}, true, 1 + 4 + 4 + 2 + 1 + 3},
	} {
		x.link.requests = nil
		for _, step := range Heads(c.items, plain) {
			if _, err := x.run(x.step(pv, w.secrets, c.move, step...)); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		if n := len(x.link.requests); n != c.want {
			t.Errorf("%s: %d requests, want %d: %v", c.name, n, c.want, x.link.requests)
		}
	}
}

// snapshot returns a device with a state of its own at a copy of the server.
func (w *world) snapshot(bundled bool, vaults ...logs.ID) *transferDesk {
	c := *w
	c.srv = w.srv.Clone()
	return c.desk(sync.NewMemStore(), bundled, vaults...)
}

// TestRule_MV2_BreaksOff: the connection is lost for good before or after any request of a move. What the step says is true,
// every item is live in at least one vault, and the same move after a restart ends with every item once, in the target. An
// attachment may be there twice, since nothing proves that two of them are equal (MV-4).
func TestRule_MV2_BreaksOff(t *testing.T) {
	w := newWorld(t)
	base := w.desk(sync.NewMemStore(), true, w.secrets)
	pv, to := w.personal(), w.secrets
	base.want(base.step(pv, to, true, base.notes(pv, "Mail")...), "target", nil) // one in the trash, a live one beside it
	plain := base.notes(pv, "a", "b")
	file := base.add(pv, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(items.ChunkSize))
	before, there := base.live(pv), base.live(to)
	for _, c := range []struct {
		items []logs.ID
		names []string
	}{{plain, []string{"a", "b"}}, {[]logs.ID{file}, []string{"f+1048576"}}} {
		for _, bundled := range []bool{true, false} {
			for _, answered := range []bool{false, true} {
				t.Run(fmt.Sprintf("%v, plans %t, answered %t", c.names, bundled, answered), func(t *testing.T) {
					t.Parallel()
					w := *w
					w.t = t
					for cut := 1; ; cut++ {
						x := w.snapshot(bundled, to)
						x.link.cut, x.link.answered = cut, answered
						out, err := x.Transfer(w.ctx, x.step(pv, to, true, c.items...))
						done := len(x.link.requests) < cut
						at := fmt.Sprintf("request %d of %v", cut, x.link.requests)
						if done != (err == nil) {
							t.Fatalf("%s: %v", at, err)
						}
						x.restart(to)
						source, target := strings.Fields(x.live(pv)), strings.Fields(x.live(to))
						for i, name := range c.names {
							in, moved := slices.Contains(source, name), slices.Contains(target, name)
							truth := map[Place]bool{PlaceSource: in && !moved, PlaceUnknown: in, PlaceBoth: moved, PlaceTarget: moved && !in}
							if !truth[out[i].Place] {
								t.Errorf("%s: place %d, in the source %t, in the target %t", at, out[i].Place, in, moved)
							}
						}
						_, err = x.Transfer(w.ctx, x.step(pv, to, true, c.items...))
						must(t, err)
						source, target = strings.Fields(x.live(pv)), strings.Fields(x.live(to))
						if len(source) != len(strings.Fields(before))-len(c.names) {
							t.Errorf("%s: in the source %v", at, source)
						}
						if len(c.names) == 1 {
							target = slices.Compact(target)
						}
						if want := slices.Sorted(slices.Values(append(strings.Fields(there), c.names...))); !slices.Equal(target, want) {
							t.Errorf("%s: in the target %v, want %v", at, target, want)
						}
						if done {
							t.Logf("broken off at %d requests", cut-1)
							return
						}
					}
				})
			}
		}
	}
}

// TestRule_MV2_Crossing: one device moves an item from A to B, the other one from B to A, each on a state in which both vaults
// hold it. Whoever gets to its source last brings its item back, also if there was no second one before the two moves.
func TestRule_MV2_Crossing(t *testing.T) {
	w := newWorld(t)
	a, b := w.personal(), w.secrets
	ids := w.desk(sync.NewMemStore(), true).notes(a, "a")
	for name, twin := range map[string]bool{"copied by the first": false, "there before": true} {
		t.Run(name, func(t *testing.T) {
			w := *w
			w.t = t
			x := w.snapshot(true, b)
			request := 3 // sync, copy, trash
			if twin {
				request = 2
				x.notes(b, "a")
				x.link.requests = nil
			}
			y := x.w.desk(sync.NewMemStore(), true, b)
			x.link.hook = at("plan", request, func() error {
				y.sync(b)
				i := slices.IndexFunc(y.Eng.OpenAll(b, y.Eng.VaultState(b).Triples()), func(o items.Opened) bool { return plainOf(o.Rev).Title == "a" })
				y.want(y.step(b, a, true, logs.ID(y.Eng.VaultState(b).Triples()[i].Item)), "target", nil)
				return nil
			})
			x.want(x.step(a, b, true, ids...), "source", ErrReplan)
			x.link.hook = nil
			x.wantLive(a, "Mail a")
			x.wantLive(b, "db")
			x.want(x.step(a, b, true, ids...), "target", nil)
		})
	}
}

// TestRule_MV2_Confirm: after the source went to the trash, the original comes back unless the target holds the copy for certain,
// and only as the step left it. What cannot be found out or brought back is said.
func TestRule_MV2_Confirm(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	id := w.desk(sync.NewMemStore(), true).add(pv, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	type scene struct {
		x, y *transferDesk
		turn func(v logs.ID, change func(*items.Plain)) // another device revises the file
	}
	for name, c := range map[string]struct {
		after        func(s scene) error // the trash of the source, before the next sync
		places       string
		want         error
		source, left string
		heads        int // that the source gets from the check
	}{
		"changed":          {func(s scene) error { s.turn(to, corrected); return nil }, "target", nil, "Mail", "db f2+5", 0},
		"trashed":          {func(s scene) error { s.turn(to, toTrash); return nil }, "source", ErrReplan, "Mail f+5", "db", 1},
		"purged":           {func(s scene) error { s.turn(to, purged); return nil }, "source", ErrReplan, "Mail f+5", "db", 1},
		"no answer":        {func(scene) error { return errInjected }, "unknown", errInjected, "Mail f+5", "db f+5", 1},
		"no answer at all": {func(s scene) error { s.x.link.cut = 1; return errCut }, "target", errCut, "Mail", "db f+5", 0},
		"source purged": {func(s scene) error {
			s.turn(to, toTrash)
			s.turn(pv, purged)
			return nil
		}, "gone", ErrReplan, "Mail", "db", 0},
		"source restored": {func(s scene) error {
			s.turn(to, toTrash)
			s.turn(pv, func(p *items.Plain) { p.Trashed, p.Title = 0, "g" })
			return nil
		}, "source", ErrReplan, "Mail g+5", "db", 0},
		"source restored and trashed again": {func(s scene) error {
			s.turn(to, toTrash)
			s.turn(pv, func(p *items.Plain) { p.Trashed = 0 })
			s.turn(pv, toTrash)
			return nil
		}, "gone", ErrReplan, "Mail", "db", 0},
		"source not writable": {func(s scene) error {
			s.turn(to, toTrash)
			s.x.w.srv.SetRole(pv, w.d.Log().Account(), "read")
			return nil
		}, "gone", ErrWriteLost, "Mail", "db", 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := *w
			w.t = t
			s := scene{x: w.snapshot(true, to)}
			s.y = s.x.w.desk(sync.NewMemStore(), true, to)
			s.turn = func(v logs.ID, change func(*items.Plain)) {
				s.y.sync(v)
				for _, o := range s.y.Eng.OpenAll(v, s.y.Eng.VaultState(v).Triples()) {
					if plainOf(o.Rev).Title == "f" {
						s.y.revise(v, logs.ID(o.Rev.Header.Item), change)
					}
				}
			}
			tr := s.x.step(pv, to, true, id)
			tr.Chunks = s.x.link.Session
			heads := 0
			s.x.link.hook = at("plan", 5, func() error { // sync, sync, copy, trash
				err := c.after(s)
				heads = len(s.x.w.srv.Heads(pv))
				return err
			})
			s.x.want(tr, c.places, c.want)
			if n := len(s.x.w.srv.Heads(pv)) - heads; n != c.heads {
				t.Errorf("%d heads in the source, want %d", n, c.heads)
			}
			s.x.link.hook, s.x.link.cut = nil, 0
			s.x.wantLive(pv, c.source)
			s.x.wantLive(to, c.left)
		})
	}
	// The head with the trash, or the one that brings the original back, is not read back.
	for _, unread := range []int{2, 3} {
		x := w.snapshot(false, to)
		y := x.w.desk(sync.NewMemStore(), true, to)
		heads, read := 0, 0
		x.link.hook = func(op string) error {
			if op == "PutHead" {
				heads++
			}
			if op != "GetHeads" || heads <= read || heads < 2 {
				return nil
			}
			if read = heads; heads == 2 {
				y.sync(to)
				for _, o := range y.Eng.OpenAll(to, y.Eng.VaultState(to).Triples()) {
					if plainOf(o.Rev).Title == "f" {
						y.revise(to, logs.ID(o.Rev.Header.Item), toTrash)
					}
				}
			}
			if heads == unread {
				return errInjected
			}
			return nil
		}
		x.want(x.step(pv, to, true, id), "source", ErrSavedUnread)
		x.link.hook = nil
		x.wantLive(pv, "Mail f+5")
	}
}

// sharedDesk is the phone with its own state, which knows the vault that bob shares with it.
func sharedDesk(t *testing.T) (*world, *transferDesk) {
	w := newWorld(t)
	x := w.desk(w.estore, false, w.shared)
	w.eng = x.Eng
	return w, x
}

// TestRule_MV2_OldState: a move that broke off before the source is repeated on a state in which the copy is still there,
// while somebody put it in the trash, purged or changed it. The step syncs first, so it writes a new copy.
func TestRule_MV2_OldState(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*items.Plain)
		want   string
	}{
		"trashed": {toTrash, "a geteilt"}, "purged": {purged, "a geteilt"}, "changed": {corrected, "a a2 geteilt"},
	} {
		t.Run(name, func(t *testing.T) {
			w, x := sharedDesk(t)
			id := x.notes(w.personal(), "a")
			heads := 0
			x.link.hook = func(op string) error {
				if op == "PutHead" {
					heads++
				}
				if heads == 2 {
					return errInjected
				}
				return nil
			}
			x.want(x.step(w.personal(), w.shared, true, id...), "both", errInjected)
			x.link.hook = nil
			w.bobTurns(w.shared, "a", c.change)
			x.want(x.step(w.personal(), w.shared, true, id...), "target", nil)
			x.wantLive(w.personal(), "Mail")
			x.wantLive(w.shared, c.want)
		})
	}
}

// TestRule_MV2_Server: a server that does not keep the copy, does not show it, goes back behind it or loses the vault's log
// before the source is trashed leaves the source alone.
func TestRule_MV2_Server(t *testing.T) {
	w := newWorld(t)
	ids := w.desk(sync.NewMemStore(), true).notes(w.personal(), "a", "b")
	for name, c := range map[string]struct {
		hook   func(x *transferDesk) func(op string) error
		places string
		want   error
	}{
		"forgets the head": {func(x *transferDesk) func(string) error {
			put, keep := false, uint64(len(x.w.srv.Heads(x.w.secrets)))
			return func(op string) error {
				if put = put || op == "PutHead"; put && op != "PutHead" {
					x.w.srv.LoseHeads(x.w.secrets, keep)
				}
				return nil
			}
		}, "unknown unknown", sync.ErrNotStored},
		"does not show it": {func(*transferDesk) func(string) error {
			put := false
			return func(op string) error {
				put = put || op == "PutHead"
				if put && op == "GetHeads" {
					return errInjected
				}
				return nil
			}
		}, "unknown unknown", ErrSavedUnread},
		"goes back": {func(x *transferDesk) func(string) error {
			n, keep := 0, uint64(len(x.w.srv.Heads(x.w.secrets)))
			return func(op string) error {
				if op != "PutHead" {
					return nil
				}
				if n++; n == 2 {
					x.w.srv.LoseHeads(x.w.secrets, keep)
					return sync.ErrConflict
				}
				return nil
			}
		}, "both both", sync.ErrRollback},
	} {
		x := w.snapshot(false, w.secrets)
		x.link.hook = c.hook(x)
		t.Log(name)
		x.want(x.step(w.personal(), w.secrets, true, ids...), c.places, c.want)
		x.link.hook = nil
		x.wantLive(w.personal(), "Mail a b")
	}
}

// at runs fn before the n-th request (from 1) for which op is asked, and answers it with the error of fn.
func at(op string, n int, fn func() error) func(string) error {
	return func(o string) error {
		if o == op {
			if n--; n == 0 {
				return fn()
			}
		}
		return nil
	}
}

// TestRule_MV8_Readers: nothing gets into a vault that somebody reads whom the user was not shown, however late the log
// names them: before the step, during an upload, after a lost race or after a rotation that this device completes. Nobody
// asks again for a reader who is gone.
func TestRule_MV8_Readers(t *testing.T) {
	type scene struct {
		w      *world
		x      *transferDesk
		v      logs.ID
		second *transferDesk // another device of the phone
		grant  func() error
	}
	scenes := map[string]func(s scene, tr *Transfer){
		"before the step": func(s scene, _ *Transfer) { must(s.w.t, s.grant()) },
		"during the upload": func(s scene, tr *Transfer) {
			tr.Items = []logs.ID{s.x.add(s.w.personal(), items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))}
			s.x.link.hook = at("PutChunk", 1, s.grant)
		},
		"with a lost race": func(s scene, _ *Transfer) {
			s.x.link.hook = at("PutHead", 1, func() error {
				s.second.sync(s.v)
				s.second.notes(s.v, "theirs")
				return s.grant()
			})
		},
	}
	for name, set := range scenes {
		for _, machine := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, a machine %t", name, machine), func(t *testing.T) {
				w := newWorld(t)
				s := scene{w: w, v: w.secrets}
				s.second = &transferDesk{w: w, Session: w.session()}
				s.grant = func() error {
					return w.eng.Grant(w.ctx, w.d, s.v, []sync.Share{{Account: w.bob, Role: logs.RoleRead}})
				}
				if machine {
					r := asking(t, "broker")
					s.grant = func() error {
						return w.session().GrantVault(w.ctx, &serverDesk{w: w}, VaultGrant{Request: r, Typed: r.Fingerprint(), Vault: s.v,
							Name: "broker", Now: w.now})
					}
				} else {
					var err error
					s.v, err = w.eng.CreateVault(w.ctx, w.d, logs.VaultShared, nil)
					must(t, err)
					must(t, w.session().SyncVault(w.ctx, s.v))
				}
				s.x = w.desk(sync.NewMemStore(), false, s.v)
				s.second.Sleep = s.x.Sleep
				s.second.link = s.x.link
				tr := s.x.step(w.personal(), s.v, true, s.x.notes(w.personal(), "a")...)
				set(s, &tr)
				heads := len(w.srv.Heads(s.v))
				s.x.want(tr, "source", ErrReplan)
				if strings.Contains(s.x.live(s.v), "a") || strings.Contains(s.x.live(s.v), "f") {
					t.Errorf("written; %d heads before, %d after", heads, len(w.srv.Heads(s.v)))
				}
				s.x.link.hook = nil
				tr = s.x.step(w.personal(), s.v, true, tr.Items...)
				if len(tr.Shown) != 1 {
					t.Fatalf("audience %v", tr.Shown)
				}
				s.x.want(tr, "target", nil)
			})
		}
	}

	t.Run("gone", func(t *testing.T) {
		w := newWorld(t)
		v := w.ownVault(logs.RoleWrite, 0)
		x := w.desk(sync.NewMemStore(), false, v)
		tr := x.step(w.personal(), v, false, x.notes(w.personal(), "a", "b")...)
		tr.Items = tr.Items[:1]
		_, err := w.session().RevokeFrom(w.ctx, v, []logs.ID{w.bob})
		must(t, err)
		x.want(tr, "target", nil)
		if tr = x.step(w.personal(), v, false, tr.Items...); len(tr.Shown) != 0 {
			t.Fatalf("audience %v", tr.Shown)
		}
	})
}

// TestRule_MV8_Removed (05 RV-7): who was removed from the target still counts as a reader while the key is the old one and
// this device cannot change it.
func TestRule_MV8_Removed(t *testing.T) {
	w, x := sharedDesk(t)
	id := x.notes(w.personal(), "a")
	tr := x.step(w.personal(), w.shared, false, id...)
	if !slices.Equal(tr.Shown, []logs.ID{w.bob}) {
		t.Fatalf("audience %v", tr.Shown)
	}
	w.bobReads(w.shared)
	carol := w.memberID()
	must(t, w.bobEng.Grant(w.ctx, w.bobD, w.shared, []sync.Share{{Account: carol, Role: logs.RoleRead}}))
	x.want(tr, "source", ErrReplan)
	w.bobReads(w.shared)
	must(t, w.bobEng.AppendVault(w.ctx, w.shared, []*logs.Entry{w.entry(w.bobEng, w.bobD, w.shared, logs.TypeRevoke,
		logs.RevokeBody{Principal: carol, Head: harness.EndOf(w.srv.Heads(w.shared), logs.NoHead())})}))
	x.want(tr, "source", ErrReplan)
	if tr = x.step(w.personal(), w.shared, false, id...); !slices.Equal(tr.Shown, []logs.ID{w.bob, carol}) {
		t.Fatalf("audience %v of %v, %v", tr.Shown, w.bob, carol)
	}
	x.want(tr, "target", nil)
}

// TestRule_MV4_Same: a live item with the same content counts as the copy, for one item of the step only. What is in the trash,
// what differs in the smallest thing and what has attachments does not count.
func TestRule_MV4_Same(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	base := w.desk(sync.NewMemStore(), true, to)
	twins := base.notes(pv, "a", "a")
	file := base.add(pv, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	for _, c := range []struct {
		name   string
		there  func(x *transferDesk)
		items  []logs.ID
		places string
		want   string
		left   string // in the source after a move
	}{
		{"none", func(*transferDesk) {}, twins, "target target", "a a db", "Mail f+5"},
		{"one", func(x *transferDesk) { x.notes(to, "a") }, twins, "target target", "a a db", "Mail f+5"},
		{"two", func(x *transferDesk) { x.notes(to, "a", "a") }, twins, "target target", "a a db", "Mail f+5"},
		{"one in the trash", func(x *transferDesk) { x.revise(to, x.notes(to, "a")[0], toTrash) }, twins[:1], "target", "a db", "Mail a f+5"},
		{"another", func(x *transferDesk) { x.add(to, items.Plain{Type: items.TypeNote, Title: "a", Notes: " "}) }, twins[:1], "target", "a a db", "Mail a f+5"},
		{"an attachment", func(x *transferDesk) { x.add(to, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5)) },
			[]logs.ID{file}, "target", "db f+5 f+5", "Mail a a"},
	} {
		for _, move := range []bool{false, true} {
			x := w.snapshot(true, to)
			c.there(x)
			t.Logf("%s, move %t", c.name, move)
			x.want(x.step(pv, to, move, c.items...), c.places, nil)
			x.wantLive(to, c.want)
			left := "Mail a a f+5"
			if move {
				left = c.left
			}
			x.wantLive(pv, left)
		}
	}
}

// TestRule_MV4_TwoDevices: two devices move the same item at the same time. Into one vault the slower one finds the copy and
// writes none; into two vaults it ends in both.
func TestRule_MV4_TwoDevices(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	other, err := w.eng.CreateVault(w.ctx, w.d, logs.VaultSecrets, nil)
	must(t, err)
	ids := w.desk(sync.NewMemStore(), true).notes(pv, "a")
	for _, c := range []struct {
		to     logs.ID
		move   bool // the other device gets to the source as well
		places string
		want   string
	}{{to, false, "target", ""}, {to, true, "gone", ""}, {other, true, "target", "a"}} {
		x := w.snapshot(false, to, other)
		y := x.w.desk(sync.NewMemStore(), true, to, other)
		x.link.hook = at("PutHead", 1, func() error {
			y.want(y.step(pv, c.to, c.move, ids...), "target", nil)
			return nil
		})
		x.want(x.step(pv, to, true, ids...), c.places, nil)
		x.wantLive(pv, "Mail")
		x.wantLive(to, "a db")
		x.wantLive(other, c.want)
	}
}

// TestRule_MV4_Again: a copy that was found and is gone after a lost race is written anew, and no longer counts if that fails.
func TestRule_MV4_Again(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	base := w.desk(sync.NewMemStore(), true, to)
	ids := base.notes(pv, "a", "b")
	old := base.notes(to, "a")[0]
	for _, c := range []struct {
		refused      error
		places       string
		want         error
		source, left string
	}{{nil, "target target", nil, "Mail", "a b db"}, {sync.ErrForbidden, "source source", ErrWriteLost, "Mail a b", "db"}} {
		x := w.snapshot(false, to)
		y := x.w.desk(sync.NewMemStore(), true, to)
		lost := false
		x.link.hook = func(op string) error {
			switch {
			case op != "PutHead":
				return nil
			case lost:
				return c.refused
			}
			lost = true
			y.revise(to, old, toTrash)
			return nil
		}
		x.want(x.step(pv, to, true, ids...), c.places, c.want)
		x.link.hook = nil
		x.wantLive(pv, c.source)
		x.wantLive(to, c.left)
	}
}

// TestRule_MV3_Changed: the source goes to the trash only as it was copied. Another device changes, trashes or purges it
// before the copy, so that the copy has what is there then, or between the two heads.
func TestRule_MV3_Changed(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	ids := w.desk(sync.NewMemStore(), true).notes(pv, "a", "b")
	for _, c := range []struct {
		name         string
		change       func(*items.Plain)
		head         int // the other device writes before this head of the step
		places       string
		source, want string
	}{
		{"changed after the copy", corrected, 2, "newer target", "Mail a2", "a b db"},
		{"changed after the copy, alone", corrected, 2, "newer", "Mail a2 b", "a db"},
		{"trashed after the copy", toTrash, 2, "target target", "Mail", "a b db"},
		{"purged after the copy", purged, 2, "target target", "Mail", "a b db"},
		{"unreadable after the copy", func(p *items.Plain) { p.Type = "later" }, 2, "newer target", " Mail", "a b db"},
		{"changed before the step", corrected, 0, "target target", "Mail", "a2 b db"},
		{"trashed before the step", toTrash, 0, "gone target", "Mail", "b db"},
		{"purged before the step", purged, 0, "gone target", "Mail", "b db"},
	} {
		x := w.snapshot(false, to)
		y := x.w.desk(sync.NewMemStore(), true, to)
		change := func() error { y.revise(pv, ids[0], c.change); return nil }
		if c.head == 0 {
			must(t, change())
		}
		x.link.hook = at("PutHead", c.head, change)
		t.Log(c.name)
		heads := len(x.w.srv.Heads(pv))
		x.want(x.step(pv, to, true, ids[:1+strings.Count(c.places, " ")]...), c.places, nil)
		if c.places == "newer" && len(x.w.srv.Heads(pv)) != heads+1 {
			t.Error("an empty head in the source")
		}
		x.wantLive(pv, c.source)
		x.wantLive(to, c.want)
	}
}

// TestRule_MV2_TargetChanged: between the two heads somebody changes, trashes or purges the copy, and a lost race in the
// source shows it to this device. The source stays.
func TestRule_MV2_TargetChanged(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	ids := w.desk(sync.NewMemStore(), true).notes(pv, "a", "b")
	for _, change := range []func(*items.Plain){corrected, toTrash, purged} {
		x := w.snapshot(false, to)
		y := x.w.desk(sync.NewMemStore(), true, to)
		x.link.hook = at("PutHead", 2, func() error {
			y.sync(to)
			for _, o := range y.Eng.VaultState(to).Triples() {
				if rev, err := y.Eng.Open(to, logs.ID(o.Item)); err == nil && plainOf(rev).Title == "a" {
					y.revise(to, logs.ID(o.Item), change)
				}
			}
			y.notes(pv, "theirs")
			return nil
		})
		x.want(x.step(pv, to, true, ids...), "source target", nil)
		x.wantLive(pv, "Mail a theirs")
	}
}

// TestRule_MV5_Attachments: every size arrives with its data. A chunk that the server withholds, or that is another one,
// leaves everything in the source, also the empty last one; so does a full quota.
func TestRule_MV5_Attachments(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	base := w.desk(sync.NewMemStore(), true, to)
	id := base.add(pv, items.Plain{Type: items.TypeFile, Title: "f"}, nil, pattern(5), pattern(items.ChunkSize), pattern(2*items.ChunkSize+1))
	sizes := "f+0+5+1048576+2097153"
	x := w.snapshot(true, to)
	x.want(x.step(pv, to, true, id), "target", nil)
	x.wantLive(pv, "Mail")
	x.wantLive(to, "db "+sizes)
	chunks := strings.Count(strings.Join(x.link.requests, " "), "GetChunk")
	if chunks != 1+1+2+3 {
		t.Fatalf("%d chunks read", chunks)
	}
	for n := 1; n <= chunks; n++ {
		x := w.snapshot(true, to)
		x.link.hook = at("GetChunk", n, func() error {
			if x.bundle.Open() {
				t.Error("the answers of the first sync are still held")
			}
			return sync.ErrForbidden
		})
		var source *SourceError
		if got, err := x.run(x.step(pv, to, true, id)); got != "source" || !errors.As(err, &source) || !errors.Is(err, sync.ErrForbidden) || x.waits != 0 {
			t.Errorf("chunk %d refused: %s, %v, %d waits", n, got, err, x.waits)
		}
		y := w.snapshot(true, to)
		tr := y.step(pv, to, true, id)
		tr.Chunks = &swapped{link: y.link, n: n}
		y.want(tr, "source", items.ErrIntegrity)
		for _, z := range []*transferDesk{x, y} {
			z.link.hook = nil
			z.wantLive(pv, "Mail "+sizes)
			z.wantLive(to, "db")
		}
	}
	x = w.snapshot(true, to)
	x.w.srv.SetQuota(memserver.Quota{Vault: 3 << 20, Account: 1 << 30})
	x.want(x.step(pv, to, true, id), "source", sync.ErrRateLimited)
	x.wantLive(pv, "Mail "+sizes)
	if x.waits != 0 {
		t.Error("waited for a full quota")
	}
}

// swapped serves the n-th chunk that is read (from 1) as another one.
type swapped struct {
	*link
	n int
}

func (s *swapped) GetChunk(ctx context.Context, v, att logs.ID, i uint64) ([]byte, error) {
	b, err := s.link.GetChunk(ctx, v, att, i)
	if s.n--; s.n == 0 {
		b = bytes.Repeat([]byte{1}, len(b))
	}
	return b, err
}

// TestRule_MV5_DuringUpload: what happens while the chunks are on their way counts as if it had happened before the step: a
// change or the end of the source, a write into the target, a removal whose rotation this device owes.
func TestRule_MV5_DuringUpload(t *testing.T) {
	w := newWorld(t)
	pv := w.personal()
	to := w.ownVault(logs.RoleWrite, 0)
	id := w.desk(sync.NewMemStore(), true, to).add(pv, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	for _, c := range []struct {
		name         string
		do           func(y *transferDesk) error
		places       string
		source, want string
		uploads      int
	}{
		{"changed", func(y *transferDesk) error { y.revise(pv, id, corrected); return nil }, "target", "Mail", "f2+5", 2},
		{"trashed", func(y *transferDesk) error { y.revise(pv, id, toTrash); return nil }, "gone", "Mail", "", 1},
		{"target written", func(y *transferDesk) error { y.notes(to, "theirs"); return nil }, "target", "Mail", "f+5 theirs", 1},
		{"removal", func(y *transferDesk) error {
			y.w.eng = y.Eng
			y.w.revokes(to)
			return nil
		}, "target", "Mail", "f+5", 1},
	} {
		x := w.snapshot(false, to)
		y := x.w.desk(sync.NewMemStore(), true, to)
		epoch := x.Eng.VaultLog(to).Epoch()
		x.link.hook = at("PutChunk", 1, func() error { return c.do(y) })
		t.Log(c.name)
		x.want(x.step(pv, to, true, id), c.places, nil)
		if n := strings.Count(strings.Join(x.link.requests, " "), "CommitAttachment"); n != c.uploads {
			t.Errorf("%d uploads, want %d", n, c.uploads)
		}
		if now := x.Eng.VaultLog(to).Epoch(); (now > epoch) != (c.name == "removal") {
			t.Errorf("epoch %d after %d", now, epoch)
		}
		x.wantLive(pv, c.source)
		x.wantLive(to, c.want)
	}
}

// TestRule_KS5_Active: every chunk counts as activity, for half an hour at most, so that a slow server does not keep the app
// unlocked.
func TestRule_KS5_Active(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		x := w.desk(sync.NewMemStore(), true, w.secrets)
		id := x.add(w.personal(), items.Plain{Type: items.TypeFile, Title: "f"}, pattern(2*items.ChunkSize))
		for wait, want := range map[time.Duration]int{time.Minute: 6, 7 * time.Minute: 4} {
			tr := x.step(w.personal(), w.secrets, false, id)
			active := 0
			tr.Active = func() { active++ }
			x.link.hook = func(op string) error {
				if strings.HasSuffix(op, "Chunk") {
					time.Sleep(wait)
				}
				return nil
			}
			x.want(tr, "target", nil)
			if active != want {
				t.Errorf("%v for a chunk: %d times active, want %d", wait, active, want)
			}
		}
	})
}

// TestRule_MV6_Rights: a move needs the right to write in both vaults and a copy only in the target, also if it is lost
// between the two heads.
func TestRule_MV6_Rights(t *testing.T) {
	w, x := sharedDesk(t)
	pv := w.personal()
	me := w.d.Log().Account()
	own := x.notes(pv, "a", "b", "c")
	theirs := x.notes(w.shared, "x", "y")
	x.want(x.step(w.shared, pv, true, theirs[0]), "target", nil)
	lower := func() error { w.bobSetsRole(w.shared, me, logs.RoleRead); return nil }

	x.link.hook = at("PutHead", 2, lower) // of the source
	x.want(x.step(w.shared, pv, true, theirs[1]), "both", ErrWriteLost)
	x.link.hook = nil
	var source *SourceError
	if got, err := x.run(x.step(w.shared, pv, true, theirs[1])); got != "source" || !errors.As(err, &source) || !errors.Is(err, ErrWriteLost) {
		t.Errorf("a move out of a vault that is only read: %s, %v", got, err)
	}
	x.want(x.step(w.shared, pv, false, theirs[1]), "target", nil)
	x.want(x.step(pv, w.shared, false, own[0]), "source", ErrWriteLost)

	w.bobSetsRole(w.shared, me, logs.RoleWrite)
	w.srv.SetRole(w.shared, me, "write")
	n := 0
	x.link.hook = func(op string) error { // the access to the target ends with the copy, and a race makes the device look
		if op != "PutHead" {
			return nil
		}
		if n++; n == 2 {
			w.srv.SetRole(w.shared, me, "")
			return sync.ErrConflict
		}
		return nil
	}
	x.want(x.step(pv, w.shared, true, own[1]), "both", ErrWriteLost)
	x.link.hook = nil
	x.want(x.step(pv, w.shared, true, own[2]), "source", ErrWriteLost)
	if got := x.live(pv); got != "Mail a b c x y" {
		t.Errorf("live %q", got)
	}
}

// TestRule_MV6_Export (13 PO-6): what an org does not let out stays in its vaults, also if it decides so during an upload.
func TestRule_MV6_Export(t *testing.T) {
	w, x := sharedDesk(t)
	pv := w.personal()
	second, err := w.bobEng.CreateVault(w.ctx, w.bobD, logs.VaultShared, &w.bobOrg)
	must(t, err)
	must(t, w.bobEng.Grant(w.ctx, w.bobD, second, []sync.Share{{Account: w.d.Log().Account(), Role: logs.RoleWrite}}))
	other, err := w.eng.CreateVault(w.ctx, w.d, logs.VaultShared, &w.org)
	must(t, err)
	x.sync(second, other)
	id := x.add(w.shared, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	p := logs.DefaultPolicy()
	p.Export = false
	x.link.hook = at("PutChunk", 1, func() error {
		_, err := w.bobEng.SetPolicy(w.ctx, w.bobD, w.bobOrg, p)
		return err
	})
	x.want(x.step(w.shared, pv, false, id), "source", ErrExportForbidden)
	x.link.hook = nil
	x.wantLive(pv, "Mail")
	x.want(x.step(w.shared, other, false, id), "source", ErrExportForbidden)
	x.want(x.step(w.shared, second, true, id), "target", nil)
	x.want(x.step(pv, w.shared, false, x.notes(pv, "in")...), "target", nil)
}

// TestRule_MV6_Stopped (HD-11): from a vault whose changes contradict its log items are only copied, and only to where nobody
// else reads; if the user did not know, they are asked again.
func TestRule_MV6_Stopped(t *testing.T) {
	w, x := sharedDesk(t)
	pv, me := w.personal(), w.d.Log().Account()
	to := w.ownVault(logs.RoleRead, 0)
	x.sync(w.secrets)
	desk := &serverDesk{w: w}
	r := asking(t, "broker")
	must(t, w.session().GrantVault(w.ctx, desk, VaultGrant{Request: r, Typed: r.Fingerprint(), Vault: w.secrets, Name: "broker",
		Now: w.now}))
	x.sync(w.secrets, to)
	id := x.add(w.shared, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	named := harness.EndOf(w.srv.Heads(w.shared), logs.NoHead())
	w.bobWrites()
	x.sync(w.shared)
	en := w.entry(w.bobEng, w.bobD, w.shared, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: me, Role: logs.RoleRead, Head: named})

	stop := func() error {
		return w.srv.Session(w.bob).AppendLog(w.ctx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()})
	}
	x.link.hook = at("PutChunk", 1, stop) // during the upload
	x.want(x.step(w.shared, pv, false, id), "source", ErrReplan)
	x.link.hook = nil
	for _, c := range []struct {
		to      logs.ID
		move    bool
		stopped bool
		places  string
		want    error
	}{
		{pv, false, false, "source", ErrReplan},
		{pv, true, true, "source", ErrSourceStopped},
		{to, true, true, "source", ErrSourceStopped},
		{to, false, true, "source", ErrSourceStopped},
		{w.secrets, false, true, "source", ErrSourceStopped},
		{pv, false, true, "target", nil},
	} {
		tr := x.step(w.shared, c.to, c.move, id)
		tr.Stopped = c.stopped
		x.want(tr, c.places, c.want)
	}
	x.wantLive(pv, "Mail f+5")
	tr := x.step(w.shared, pv, false, id)
	tr.Stopped = true
	x.link.hook = at("GetHeads", 1, func() error { return errInjected }) // a target that fails as well
	x.want(tr, "source", errInjected)
	x.link.hook = nil
	tr.Stops = func(context.Context, error) bool { return false } // another fault
	var source *SourceError
	if _, err := x.run(tr); !errors.As(err, &source) || !errors.Is(err, sync.ErrFork) || !strings.Contains(err.Error(), source.Err.Error()) {
		t.Errorf("another fault: %v", err)
	}
	if x.waits != 0 {
		t.Errorf("waited %d times", x.waits)
	}

	// After a restart the server withholds the contents: nothing is read, so nothing is copied.
	x.open(false)
	x.link.hook = func(op string) error {
		if op == "GetBlobs" {
			return errInjected
		}
		return nil
	}
	tr.Stops = func(context.Context, error) bool { return true }
	x.want(tr, "source", ErrReplan)
}

// TestUnanswered: a refusal and a check before the request say that there is no head; everything else leaves it open.
func TestUnanswered(t *testing.T) {
	refusals := []error{sync.ErrForbidden, logs.ErrFork, items.ErrInvalid, account.ErrAKOutdated, errCut}
	for _, a := range refusals[:4] {
		for _, b := range refusals {
			if unanswered(fmt.Errorf("%w: %w", a, b)) {
				t.Errorf("open after %v, %v", a, b)
			}
		}
	}
	for _, err := range []error{errCut, context.Canceled, sync.ErrNotStored, &sync.SentError{Err: sync.ErrForbidden},
		&sync.SentError{Err: sync.ErrNotStored}} {
		if !unanswered(err) {
			t.Errorf("not open after %v", err)
		}
	}
}

// TestRule_MV2_Rotation (05 RV-7): a source whose rotation this device owes and cannot complete stays as it is.
func TestRule_MV2_Rotation(t *testing.T) {
	w := newWorld(t)
	v := w.ownVault(logs.RoleWrite, 1)
	x := w.desk(sync.NewMemStore(), false, v, w.secrets)
	id := logs.ID(x.Eng.VaultState(v).Triples()[0].Item)
	x.link.hook = at("PutHead", 1, func() error {
		x.link.hook = func(op string) error {
			if op == "AppendLog" {
				return errInjected
			}
			return nil
		}
		w.revokes(v)
		return x.SyncVault(w.ctx, v)
	})
	if got, err := x.run(x.step(v, w.secrets, true, id)); got != "both" || !errors.Is(err, sync.ErrRotationPending) || !errors.Is(err, errInjected) {
		t.Errorf("%s, %v", got, err)
	}
	x.link.hook = nil
	x.wantLive(v, "item 0")
	heads := 0
	x.link.hook = func(op string) error { // the answer to the source's head is the last one
		if op == "PutHead" {
			heads++
		} else if heads > 0 && op == "GetHeads" {
			return errInjected
		}
		return nil
	}
	x.want(x.step(v, w.secrets, true, id), "target", ErrSavedUnread)
	x.link.hook = nil
	x.wantLive(v, "")
}

// TestRule_MV8_Rotation (05 RV-7): nothing is written into a target whose rotation this device owes and cannot complete.
func TestRule_MV8_Rotation(t *testing.T) {
	w := newWorld(t)
	v := w.ownVault(logs.RoleWrite, 0)
	x := w.desk(sync.NewMemStore(), false, v)
	id := x.add(w.personal(), items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	tr := x.step(w.personal(), v, true, id)
	w.revokes(v)
	x.link.hook = at("AppendLog", 1, func() error { return errInjected })
	x.link.requests = nil
	x.want(tr, "source", sync.ErrRotationPending)
	if slices.Contains(x.link.requests, "PutChunk") {
		t.Error("uploaded before the rotation")
	}
}

// revokes takes bob out of a vault of the phone and breaks off before the rotation.
func (w *world) revokes(v logs.ID) {
	w.t.Helper()
	_, err := w.eng.SyncVault(w.ctx, v)
	must(w.t, err)
	must(w.t, w.eng.AppendVault(w.ctx, v, []*logs.Entry{w.entry(w.eng, w.d, v, logs.TypeRevoke,
		logs.RevokeBody{Principal: w.bob, Head: harness.EndOf(w.srv.Heads(v), logs.NoHead())})}))
}

// TestRule_MV7_Fixed: records, agents, items that this client does not read and those in the trash stay where they are. No plan
// names the first three, so the user is asked again.
func TestRule_MV7_Fixed(t *testing.T) {
	w := newWorld(t)
	x := w.desk(sync.NewMemStore(), true, w.secrets)
	pv := w.personal()
	a := x.notes(pv, "a")[0]
	for _, p := range []items.Plain{*NewRecord(TagContact, "bob", nil), {Type: "later", Title: "l"}} {
		x.want(x.step(pv, w.secrets, true, a, x.add(pv, p)), "source source", ErrReplan)
	}
	ids := []logs.ID{x.add(pv, items.Plain{Type: items.TypeNote, Title: "t", Trashed: 5}), x.add(pv, items.Plain{Type: items.TypeTombstone})}
	x.want(x.step(pv, w.secrets, true, append(ids, a, logs.NewID())...), "gone gone target gone", nil)
	x.wantLive(w.secrets, "a db")
	if Movable(nil) || Movable(&items.Plain{Type: items.TypeAgent}) || !Movable(&items.Plain{Type: items.TypeLogin}) {
		t.Error("movable")
	}
}

// TestTrashed (04 TR-1): the time is at least 1, and an item whose attachments cannot be carried over is not written.
func TestTrashed(t *testing.T) {
	w := newWorld(t)
	x := w.desk(sync.NewMemStore(), true)
	pv := w.personal()
	id := x.add(pv, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	rev, err := x.Eng.Open(pv, id)
	must(t, err)
	key := x.Eng.VaultState(pv).NextRevisionKey(items.ID(id))
	p, err := trashed(0)(key, rev)
	if err != nil || p.Trashed != 1 || len(p.Attachments) != 1 {
		t.Fatalf("%+v, %v", p, err)
	}
	pos, epoch, tk, err := x.position(pv)
	must(t, err)
	_, err = items.Seal(key, tk, w.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.Eng.Author()}, p)
	must(t, err)
	if _, err := trashed(0)(key, rev); !errors.Is(err, items.ErrInvalid) {
		t.Errorf("a used key: %v", err)
	}
}

// TestTransferRefused: a step that makes no sense, a device that may not write, a plan that is outdated by an attachment and a
// server that does not answer change nothing.
func TestTransferRefused(t *testing.T) {
	w := newWorld(t)
	pv, to := w.personal(), w.secrets
	x := w.desk(sync.NewMemStore(), true, to)
	ids := x.notes(pv, "a")
	file := x.add(pv, items.Plain{Type: items.TypeFile, Title: "f"}, pattern(5))
	x.want(x.step(pv, pv, true, ids...), "source", sync.ErrInvalid)
	x.want(x.step(pv, to, true, ids[0], ids[0]), "source source", sync.ErrInvalid)
	many := []logs.ID{ids[0]}
	for range headItems {
		many = append(many, logs.NewID())
	}
	if _, err := x.Transfer(w.ctx, x.step(pv, to, true, many...)); !errors.Is(err, sync.ErrInvalid) {
		t.Errorf("too many: %v", err)
	}
	x.want(x.step(pv, to, true, ids[0], file), "source source", ErrReplan)
	x.Writable = func() error { return errInjected }
	x.want(x.step(pv, to, true, ids...), "source", errInjected)
	x.Writable = func() error { return nil }
	x.link.requests, x.link.hook = nil, at("plan", 1, func() error { return errInjected })
	x.want(x.step(pv, to, true, ids...), "source", errInjected)
	if len(x.link.requests) != 1 {
		t.Errorf("went on without the sync: %v", x.link.requests)
	}
	y := w.desk(sync.NewMemStore(), false, to)
	for n, v := range []logs.ID{to, pv} { // one of the two syncs fails
		y.link.hook = at("GetHeads", n+1, func() error { return errInjected })
		y.want(y.step(pv, to, true, ids...), "source", errInjected)
		if slices.Contains(y.link.requests, "PutHead") {
			t.Errorf("wrote without the sync of %v", v)
		}
	}
	x.Sleep = func(context.Context, time.Duration) error { return context.Canceled }
	x.link.hook = at("plan", 2, func() error { return sync.ErrConflict })
	x.want(x.step(pv, to, true, ids...), "source", context.Canceled)
	x.link.hook = nil
	x.wantLive(pv, "Mail a f+5")
	x.wantLive(to, "db")
}
