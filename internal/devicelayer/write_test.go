package devicelayer

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// tryPut is one attempt of a write into v, as the CLI and the apps make it.
func (w *world) tryPut(v logs.ID) error {
	k := w.eng.VaultState(v).NextRevisionKey(items.ID(logs.NewID()))
	pos, epoch := w.eng.Position(v)
	tk, err := w.eng.Keys().TK(items.ID(v), epoch)
	if err != nil {
		return err
	}
	s, err := items.Seal(k, tk, w.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: w.eng.Author()},
		&items.Plain{Type: items.TypeNote, Title: "written"})
	must(w.t, err)
	step, err := w.eng.NextHead(v, w.d.Identity(), []*items.Sealed{s})
	if err != nil {
		return err
	}
	_, err = w.eng.WriteHead(w.ctx, v, step, []*items.Sealed{s})
	return err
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
	err := s.Write(w.ctx, w.shared, false, func() error {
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
	err := s.Write(w.ctx, w.shared, false, func() error { n++; w.bobWrites(); return w.tryPut(w.shared) })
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
		must(t, s.Write(w.ctx, w.shared, true, func() error { return w.tryPut(w.shared) }))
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
		err := s.Write(w.ctx, v, false, func() error { n++; return w.tryPut(v) })
		if !errors.Is(err, ErrWriteLost) || n != 1 || len(p.waits) != 1 {
			t.Fatalf("got %v after %d attempts, waits %v", err, n, p.waits)
		}
		// Known from the start: nothing is tried.
		if err := s.Write(w.ctx, v, false, func() error { n++; return nil }); !errors.Is(err, ErrWriteLost) || n != 1 {
			t.Fatalf("got %v after %d attempts", err, n)
		}
	})
	t.Run("removed", func(t *testing.T) {
		for _, refusal := range []error{sync.ErrForbidden, sync.ErrNotFound} {
			w := newWorld(t)
			s, p := w.sleepy()
			w.tr.fail["GetLog:vault"] = refusal
			n := 0
			err := s.Write(w.ctx, w.shared, true, func() error { n++; return nil })
			if !errors.Is(err, ErrWriteLost) || !errors.Is(err, refusal) || n != 0 || len(p.waits) != len(writePauses) {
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
	err := s.Write(w.ctx, w.shared, true, func() error { return w.tryPut(w.shared) })
	if !errors.Is(err, ErrKeyPending) || !errors.Is(err, sync.ErrNoKey) || len(p.waits) != len(writePauses) {
		t.Fatalf("got %v, waits %v", err, p.waits)
	}
	s, _ = w.sleepy(func() error { hold = false; return nil })
	must(t, s.Write(w.ctx, w.shared, true, func() error { return w.tryPut(w.shared) }))
}

// TestWriteCancelled: the wait ends with ctx, and nothing is tried after it.
func TestWriteCancelled(t *testing.T) {
	w := newWorld(t)
	s, _ := w.sleepy(func() error { return context.Canceled })
	n := 0
	err := s.Write(w.ctx, w.shared, false, func() error { n++; return sync.ErrConflict })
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
		err := s.Write(w.ctx, w.shared, false, func() error { n++; return &sync.SentError{Err: cause} })
		if !errors.Is(err, ErrSavedUnread) || !errors.Is(err, cause) || n != 1 || p.waits != nil {
			t.Fatalf("got %v after %d attempts, waits %v", err, n, p.waits)
		}
	}
	// A repetition that is saved after a lost race says so as well.
	s, _ := w.sleepy()
	n := 0
	err := s.Write(w.ctx, w.shared, false, func() error {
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
		err := s.Write(w.ctx, w.shared, false, func() error { n++; return want })
		if err != want || n != 1 || p.waits != nil {
			t.Fatalf("got %v after %d attempts, waits %v", err, n, p.waits)
		}
	}
	// The same from a sync between the attempts.
	s, _ := w.sleepy(func() error { w.tr.fail["GetLog:vault"] = errInjected; return nil })
	if err := s.Write(w.ctx, w.shared, false, func() error { return sync.ErrConflict }); !errors.Is(err, errInjected) ||
		errors.Is(err, ErrNotSaved) {
		t.Fatalf("got %v", err)
	}
}

// TestWritePersonal: the own vault takes changes without a role in a mirror.
func TestWritePersonal(t *testing.T) {
	w := newWorld(t)
	s, p := w.sleepy()
	must(t, s.Write(w.ctx, w.personal(), true, func() error { return w.tryPut(w.personal()) }))
	if p.waits != nil {
		t.Fatalf("waits %v", p.waits)
	}
}
