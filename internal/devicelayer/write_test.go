package devicelayer

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/importer"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/core/sync"
)

// note builds a note.
func note(title string) Build {
	return func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
		return &items.Plain{Type: items.TypeNote, Title: title}, nil
	}
}

// tryPut is one attempt of a write into v.
func (w *world) tryPut(v logs.ID) error {
	return w.session().put(w.ctx, v, []change{{item: logs.NewID(), build: note("written")}})
}

// sleeper records the waits of a session and runs a step in each.
type sleeper struct {
	waits []time.Duration
	steps []func() error
}

func (p *sleeper) sleep(_ context.Context, d time.Duration) error {
	p.waits = append(p.waits, d)
	if len(p.steps) < len(p.waits) {
		return nil
	}
	return p.steps[len(p.waits)-1]()
}

func (w *world) sleepy(steps ...func() error) (*Session, *sleeper) {
	p := &sleeper{steps: steps}
	s := w.session()
	s.Sleep = p.sleep
	return s, p
}

// bobWrites lets bob write into the vault he shares.
func (w *world) bobWrites() {
	w.t.Helper()
	w.bobReads(w.shared)
	w.putWith(w.bobEng, w.bobD, w.shared, "by bob")
}

func (w *world) titles(v logs.ID) int { return len(w.eng.VaultState(v).Triples()) }

// TestWriteRaces (04 SY-3): more than two lost races are no reason to give up, and the change is in the vault once.
func TestWriteRaces(t *testing.T) {
	w := newWorld(t)
	s, p := w.sleepy()
	races := 3
	err := s.write(w.ctx, w.shared, func() error {
		if races > 0 {
			races--
			w.bobWrites()
		}
		return w.tryPut(w.shared)
	})
	must(t, err)
	if !slices.Equal(p.waits, writePauses[:3]) {
		t.Fatalf("waits %v", p.waits)
	}
	if n := w.titles(w.shared); n != 1+3+1 {
		t.Fatalf("%d items", n)
	}
}

// TestWriteGivesUp: when the others win every time, the error says that nothing was saved.
func TestWriteGivesUp(t *testing.T) {
	w := newWorld(t)
	s, p := w.sleepy()
	n := 0
	err := s.write(w.ctx, w.shared, func() error { n++; w.bobWrites(); return w.tryPut(w.shared) })
	if !errors.Is(err, ErrNotSaved) || !errors.Is(err, sync.ErrConflict) {
		t.Fatalf("got %v", err)
	}
	if n != 1+len(writePauses) || !slices.Equal(p.waits, writePauses) {
		t.Fatalf("%d attempts, waits %v", n, p.waits)
	}
}

// TestWriteLoweredAtServer (05 RV-9): the role is lowered at the server, and the log follows while the write waits. With
// the entry in the log nothing is tried any more. A removal that broke off is tried to the end and says the same.
func TestWriteLoweredAtServer(t *testing.T) {
	lower := func(w *world, role string) { w.srv.SetRole(w.shared, w.d.Log().Account(), role) }
	t.Run("restored", func(t *testing.T) {
		w := newWorld(t)
		s, p := w.sleepy()
		p.steps = []func() error{func() error { return nil }, func() error { lower(w, "write"); return nil }}
		lower(w, "read")
		must(t, s.write(w.ctx, w.shared, func() error { return w.tryPut(w.shared) }))
		if len(p.waits) != 2 || w.titles(w.shared) != 2 {
			t.Fatalf("waits %v, %d items", p.waits, w.titles(w.shared))
		}
	})
	t.Run("demoted", func(t *testing.T) {
		w := newWorld(t)
		v := w.bobVault(logs.RoleWrite)
		demote := func() error { w.bobSetsRole(v, w.d.Log().Account(), logs.RoleRead); return nil }
		s, p := w.sleepy(demote)
		w.srv.SetRole(v, w.d.Log().Account(), "read")
		n := 0
		err := s.write(w.ctx, v, func() error { n++; return w.tryPut(v) })
		if !errors.Is(err, ErrWriteLost) || n != 1 || len(p.waits) != 1 {
			t.Fatalf("got %v after %d attempts, waits %v", err, n, p.waits)
		}
		// Known from the start: nothing is tried.
		if err := s.write(w.ctx, v, func() error { n++; return nil }); !errors.Is(err, ErrWriteLost) || n != 1 {
			t.Fatalf("got %v after %d attempts", err, n)
		}
	})
	t.Run("removed", func(t *testing.T) {
		for _, refusal := range []error{sync.ErrForbidden, sync.ErrNotFound} {
			w := newWorld(t)
			s, p := w.sleepy()
			w.tr.fail["GetLog:vault"] = refusal
			n := 0
			err := s.write(w.ctx, w.shared, func() error { n++; return sync.ErrForbidden })
			if !errors.Is(err, ErrWriteLost) || !errors.Is(err, refusal) || n != 1 || len(p.waits) != len(writePauses) {
				t.Fatalf("got %v after %d attempts, waits %v", err, n, p.waits)
			}
		}
	})
}

// TestWriteKeyPending (05 RV-9): the vault was rotated, and the new key is not there yet.
func TestWriteKeyPending(t *testing.T) {
	w := newWorld(t)
	hold := false
	w.tr.hook = func(m string) error {
		if m == "GetVaultEnvelopes" && hold {
			return sync.ErrNoKey
		}
		return nil
	}
	must(t, w.bobEng.RotateVault(w.ctx, w.bobD, w.shared))
	hold = true
	s, p := w.sleepy()
	err := s.write(w.ctx, w.shared, func() error { return w.tryPut(w.shared) })
	if !errors.Is(err, ErrKeyPending) || !errors.Is(err, sync.ErrNoKey) || len(p.waits) != len(writePauses) {
		t.Fatalf("got %v, waits %v", err, p.waits)
	}
	s, _ = w.sleepy(func() error { hold = false; return nil })
	must(t, s.write(w.ctx, w.shared, func() error { return w.tryPut(w.shared) }))
}

// TestWriteCancelled: the wait ends with ctx, and nothing is tried after it.
func TestWriteCancelled(t *testing.T) {
	w := newWorld(t)
	s, _ := w.sleepy(func() error { return context.Canceled })
	n := 0
	err := s.write(w.ctx, w.shared, func() error { n++; return sync.ErrConflict })
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotSaved) || n != 1 {
		t.Fatalf("got %v after %d attempts", err, n)
	}
}

// TestWriteSavedUnread: a change that the server took is not repeated, whatever kept it from being read back, also if the
// reason would pass, and the error says that it is saved.
func TestWriteSavedUnread(t *testing.T) {
	w := newWorld(t)
	for _, cause := range []error{sync.ErrForbidden, sync.ErrConflict, errInjected} {
		s, p := w.sleepy()
		n := 0
		err := s.write(w.ctx, w.shared, func() error { n++; return &sync.SentError{Err: cause} })
		if !errors.Is(err, ErrSavedUnread) || !errors.Is(err, cause) || n != 1 || p.waits != nil {
			t.Fatalf("got %v after %d attempts, waits %v", err, n, p.waits)
		}
	}
	// A repetition that is saved after a lost race says so as well.
	s, _ := w.sleepy()
	n := 0
	err := s.write(w.ctx, w.shared, func() error {
		if n++; n == 1 {
			return sync.ErrConflict
		}
		return &sync.SentError{Err: errInjected}
	})
	if !errors.Is(err, ErrSavedUnread) || n != 2 {
		t.Fatalf("got %v after %d attempts", err, n)
	}
}

// TestUnread: in a row of writes only a failure ends the row, and a later write that was read back settles the earlier ones.
func TestUnread(t *testing.T) {
	saved := fmt.Errorf("%w: %w", ErrSavedUnread, errInjected)
	var u Unread
	if err := u.Next(saved); err != nil || !errors.Is(u.Err, ErrSavedUnread) {
		t.Fatalf("got %v, kept %v", err, u.Err)
	}
	if err := u.Next(nil); err != nil || u.Err != nil {
		t.Fatalf("got %v, kept %v", err, u.Err)
	}
	if err := u.Next(errInjected); err != errInjected || u.Err != nil {
		t.Fatalf("got %v, kept %v", err, u.Err)
	}
}

// TestWriteNotRepeated: a rotation that lost its own races and any other error end the
// write at once, also if they match an error that would pass.
func TestWriteNotRepeated(t *testing.T) {
	w := newWorld(t)
	for _, want := range []error{
		fmt.Errorf("%w: %w", sync.ErrRotationPending, &sync.RaceError{Err: sync.ErrConflict}),
		errInjected,
	} {
		s, p := w.sleepy()
		n := 0
		err := s.write(w.ctx, w.shared, func() error { n++; return want })
		if err != want || n != 1 || p.waits != nil {
			t.Fatalf("got %v after %d attempts, waits %v", err, n, p.waits)
		}
	}
	// The same from a sync between the attempts.
	s, _ := w.sleepy(func() error { w.tr.fail["GetLog:vault"] = errInjected; return nil })
	if err := s.write(w.ctx, w.shared, func() error { return sync.ErrConflict }); !errors.Is(err, errInjected) ||
		errors.Is(err, ErrNotSaved) {
		t.Fatalf("got %v", err)
	}
}

// TestWritePersonal: the own vault takes changes without a role in a mirror.
func TestWritePersonal(t *testing.T) {
	w := newWorld(t)
	s, p := w.sleepy()
	must(t, s.write(w.ctx, w.personal(), func() error { return w.tryPut(w.personal()) }))
	if p.waits != nil {
		t.Fatalf("waits %v", p.waits)
	}
}

// TestWriteItem (04 SY-3): the next revision builds on the accepted one, and what fails before the head writes nothing.
func TestWriteItem(t *testing.T) {
	w := newWorld(t)
	s := w.session()
	pv, item := w.personal(), logs.NewID()
	must(t, s.WriteItem(w.ctx, pv, item, note("one")))
	must(t, s.WriteItem(w.ctx, pv, item, func(k *items.RevisionKey, cur *items.Revision) (*items.Plain, error) {
		p, err := cur.Plain()
		if err != nil || p.Title != "one" || k.Rev() != 1 {
			t.Errorf("revision %d on %+v, %v", k.Rev(), p, err)
		}
		return &items.Plain{Type: items.TypeNote, Title: "two"}, nil
	}))
	n := w.titles(pv)
	failing := func(*items.RevisionKey, *items.Revision) (*items.Plain, error) { return nil, errInjected }
	if err := s.WriteItem(w.ctx, pv, item, failing); err != errInjected {
		t.Errorf("build: %v", err)
	}
	invalid := func(*items.RevisionKey, *items.Revision) (*items.Plain, error) {
		return &items.Plain{Type: items.TypeNote, PwChanged: 1}, nil
	}
	if err := s.WriteItem(w.ctx, pv, logs.NewID(), invalid); !errors.Is(err, items.ErrInvalid) {
		t.Errorf("seal: %v", err)
	}
	if err := s.put(w.ctx, pv, []change{{item: item, build: note("a")}, {item: item, build: note("b")}}); !errors.Is(err, items.ErrInvalid) {
		t.Errorf("one item twice in a head: %v", err)
	}
	if got := w.titles(pv); got != n {
		t.Errorf("%d items, want %d", got, n)
	}
	// An accepted revision whose blob this device does not hold (restored from the state, not synced in this run).
	w.reopen()
	upload := func(*items.RevisionKey, *items.Revision) (*items.Plain, error) { return nil, errInjected }
	if err := w.session().put(w.ctx, pv, []change{{item: logs.NewID(), build: upload}}); !errors.Is(err, sync.ErrNoKey) {
		t.Errorf("built without the vault key: %v", err)
	}
	if _, err := w.session().seal(w.ctx, pv, nil); !errors.Is(err, sync.ErrNoKey) {
		t.Errorf("sealed without the vault key: %v", err)
	}
	_, err := w.eng.LoadKeyring(w.ctx, w.d)
	must(t, err)
	if err := w.session().put(w.ctx, pv, []change{{item: item, build: note("three")}}); err == nil {
		t.Error("written on a revision that does not open")
	}
}

// TestWriteRecord (04 IT-15, SY-3a): the record is looked up again in every attempt, so a change is applied to what another
// device wrote meanwhile; nothing to change or an error writes nothing.
func TestWriteRecord(t *testing.T) {
	w := newWorld(t)
	s, p := w.sleepy()
	pv := w.personal()
	item, n := logs.NewID(), 0
	must(t, s.WriteRecord(w.ctx, func() (logs.ID, *items.Plain, error) {
		n++
		delete(w.tr.fail, "PutHead")
		if n == 1 {
			w.tr.fail["PutHead"] = sync.ErrConflict
		}
		return item, NewRecord(TagFavorites, strconv.Itoa(n), nil), nil
	}))
	rev, err := w.eng.Open(pv, item)
	must(t, err)
	if got, err := rev.Plain(); err != nil || got.Title != "2" || n != 2 || len(p.waits) != 1 {
		t.Fatalf("record %+v, %v after %d attempts", got, err, n)
	}
	before := headSeq(w, pv)
	must(t, s.WriteRecord(w.ctx, func() (logs.ID, *items.Plain, error) { return item, nil, nil }))
	if err := s.WriteRecord(w.ctx, func() (logs.ID, *items.Plain, error) { return item, nil, errInjected }); !errors.Is(err, errInjected) {
		t.Fatalf("got %v", err)
	}
	if headSeq(w, pv) != before {
		t.Fatal("a head for no change")
	}
}

// TestWriteImport (11 IE-19): the items are written in heads of headItems, those with attachments before them. A head
// that was only not read back does not end the import: a later one settles it, else the error says that it is saved.
func TestWriteImport(t *testing.T) {
	list := func(n int, atts ...importer.Attachment) []importer.Item {
		out := []importer.Item{{Plain: &items.Plain{Type: items.TypeLogin, Title: "first",
			Attachments: []items.AttachmentRef{{Name: "not uploaded"}},
			Fields:      []items.Field{{Kind: items.KindPassword, Value: "p"}}}, Attachments: atts}}
		for range n - 1 {
			out = append(out, importer.Item{Plain: &items.Plain{Type: items.TypeNote, Title: "imported"}})
		}
		return out
	}
	for _, c := range []struct {
		name   string
		list   []importer.Item
		heads  uint64
		unread bool // the first head is not read back
		want   error
	}{
		{"none", nil, 0, false, nil},
		{"one head", list(headItems), 1, false, nil},
		{"two heads", list(headItems + 1), 2, false, nil},
		{"an attachment", list(2, importer.Attachment{Name: "a.txt", MediaType: "text/plain", Data: []byte("abc")}), 2, false, nil},
		{"settled", list(headItems + 1), 2, true, nil},
		{"unread", list(1), 1, true, ErrSavedUnread},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			s, _ := w.sleepy()
			pv := w.personal()
			before, n := headSeq(w, pv), w.titles(pv)
			sent := false
			w.tr.hook = func(m string) error {
				sent = sent || m == "PutHead"
				if c.unread && sent && m == "GetHeads" {
					c.unread = false
					return errInjected
				}
				return nil
			}
			conn := w.srv.Session(w.d.Log().Account())
			if err := s.WriteImport(w.ctx, conn, pv, c.list, 77); !errors.Is(err, c.want) {
				t.Fatalf("got %v", err)
			}
			_, err := w.eng.SyncVault(w.ctx, pv)
			must(t, err)
			if h, got := headSeq(w, pv)-before, w.titles(pv)-n; h != c.heads || got != len(c.list) {
				t.Fatalf("%d heads, %d items", h, got)
			}
			for _, tr := range w.eng.VaultState(pv).Triples() {
				r, err := w.eng.Open(pv, logs.ID(tr.Item))
				must(t, err)
				p, err := r.Plain()
				must(t, err)
				if p.Title == "first" && (p.PwChanged != 77 || len(p.Attachments) != len(c.list[0].Attachments)) {
					t.Fatalf("item %+v", p)
				}
			}
		})
	}
	w := newWorld(t)
	bad := list(1, importer.Attachment{MediaType: "text/plain", Data: []byte("abc")}) // no name
	if err := w.session().WriteImport(w.ctx, w.srv.Session(w.d.Log().Account()), w.personal(), bad, 1); err == nil {
		t.Fatal("an attachment without a name was written")
	}
}

func headSeq(w *world, v logs.ID) uint64 { h, _ := w.eng.VaultState(v).Head(); return h.Seq }

// TestSSHKeyItem (09 SA-1): the passphrase is a field of its own, only if there is one; the title is in NFC.
func TestSSHKeyItem(t *testing.T) {
	for pass, want := range map[string][]string{"": {"private", "public"}, "geheim": {"private", "public", "geheim"}} {
		p := SSHKeyItem("Schlu\u0308ssel", "private", "public", pass)
		var got []string
		for _, f := range p.Fields {
			got = append(got, f.Value)
		}
		if !p.Valid() || p.Type != items.TypeSSHKey || p.Title != "Schlüssel" || !slices.Equal(got, want) {
			t.Errorf("%q: %+v", pass, p)
		}
	}
}

// TestSubmissionItem (18 §5): the item of a submission; empty values give no field.
func TestSubmissionItem(t *testing.T) {
	form := requestlink.Form{Purpose: "WLAN", Fields: []requestlink.Field{{Name: "ssid"}, {Name: "none"},
		{Name: "key", Concealed: true}}}
	id, at := logs.ID{0xab}, time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("", 3600))
	want := &items.Plain{Type: items.TypeLogin, Title: "WLAN",
		Notes: "Received through request link ab000000 on 2026-01-02T02:04:05Z. The sender is not confirmed.",
		Fields: []items.Field{{Kind: items.KindText, Label: "ssid", Value: "x"},
			{Kind: items.KindHidden, Label: "key", Value: "y"}}}
	if got := SubmissionItem(id, form, at, []string{"x", "", "y"}, ""); !reflect.DeepEqual(got, want) {
		t.Errorf("item %+v", got)
	}
	want.Title = "\u00fc"
	if got := SubmissionItem(id, form, at, []string{"x", "", "y"}, "u\u0308"); !reflect.DeepEqual(got, want) {
		t.Errorf("titled item %+v", got)
	}
}
