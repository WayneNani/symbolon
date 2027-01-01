package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// TestSnapshot: the calls of a snapshot see one state of the database, a refused one leaves the others alone, and what
// they wrote is stored with the snapshot or not at all.
func TestSnapshot(t *testing.T) {
	w := newWorld(t)
	a := w.signUp("alice")
	vaults := func(ctx context.Context) int {
		v, _, err := w.st.ListVaults(ctx, a.full, store.ID{}, 10)
		is(t, "ListVaults", err, nil)
		return len(v)
	}
	vault, lost := rid(), rid()
	err := w.st.Snapshot(w.ctx, a.full, func(ctx context.Context) error {
		if n := vaults(ctx); n != 0 {
			t.Errorf("%d vaults", n)
		}
		is(t, "a vault outside", w.st.CreateVault(w.ctx, a.full, rid()), nil)
		if n := vaults(ctx); n != 0 {
			t.Errorf("%d vaults in the snapshot after a write outside", n)
		}
		is(t, "a foreign log", w.st.AppendLog(ctx, a.full, store.KindAccount, rid(), store.LogAppend{EntryHash: rnd(32), Entry: []byte("e")}),
			store.ErrForbidden)
		fails(t, "another identity", w.st.CreateVault(ctx, a.with(store.VaultRead), rid()))
		_, err := w.st.ResolveAccount(ctx, "alice")
		fails(t, "no identity", err)
		return w.st.CreateVault(ctx, a.full, vault)
	})
	is(t, "snapshot", err, nil)
	if n := vaults(w.ctx); n != 2 {
		t.Errorf("%d vaults", n)
	}
	w.wantVault("the vault of the snapshot", a.full, vault, true)
	stop := errors.New("stop")
	err = w.st.Snapshot(w.ctx, a.full, func(ctx context.Context) error {
		return errors.Join(w.st.CreateVault(ctx, a.full, lost), stop)
	})
	is(t, "stopped", err, stop)
	w.wantVault("a vault of a stopped snapshot", a.full, lost, false)
	w.st.Close()
	fails(t, "a closed store", w.st.Snapshot(w.ctx, a.full, func(context.Context) error { return nil }))
}

// TestTogether (spec/04 SY-12): the writes of one request see what others commit meanwhile, and all are undone with one.
// Two that wait for each other, and one that waits too long, are lost races.
func TestTogether(t *testing.T) {
	w := newWorld(t)
	a := w.signUp("alice")
	vaults := [2]store.ID{rid(), rid()}
	for _, v := range vaults {
		is(t, "CreateVault", w.st.CreateVault(w.ctx, a.full, v), nil)
		is(t, "genesis", w.st.AppendLog(w.ctx, a.full, store.KindVault, v, store.LogAppend{EntryHash: rnd(32), Entry: []byte("g")}), nil)
	}
	head := func(ctx context.Context, st *store.Store, v store.ID) error {
		return st.PutHead(ctx, a.full, v, store.Head{HeadHash: rnd(32), Head: []byte("h")})
	}
	lost := rid()
	err := w.st.Together(w.ctx, a.full, func(ctx context.Context) error {
		is(t, "a write", w.st.CreateVault(ctx, a.full, lost), nil)
		is(t, "a write outside", head(w.ctx, w.st, vaults[0]), nil)
		return head(ctx, w.st, vaults[0])
	})
	is(t, "a position taken meanwhile", err, store.ErrConflict)
	w.wantVault("the vault of a lost race", a.full, lost, false)

	// Each holds what the other one needs.
	more := [2]store.ID{rid(), rid()}
	for _, v := range more {
		is(t, "CreateVault", w.st.CreateVault(w.ctx, a.full, v), nil)
		is(t, "genesis", w.st.AppendLog(w.ctx, a.full, store.KindVault, v, store.LogAppend{EntryHash: rnd(32), Entry: []byte("g")}), nil)
	}
	var first, both sync.WaitGroup
	first.Add(2)
	var errs [2]error
	for i := range errs {
		both.Go(func() {
			errs[i] = w.st.Together(w.ctx, a.full, func(ctx context.Context) error {
				err := head(ctx, w.st, more[i])
				first.Done()
				first.Wait()
				return errors.Join(err, head(ctx, w.st, more[1-i]))
			})
		})
	}
	both.Wait()
	if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs[:]...), store.ErrConflict) {
		t.Errorf("a deadlock: %v", errs)
	}

	hurried, err := store.Open(w.ctx, w.db.AppURL+"&lock_timeout=50", false)
	is(t, "Open", err, nil)
	defer hurried.Close()
	err = w.st.Together(w.ctx, a.full, func(ctx context.Context) error {
		is(t, "a write", head(ctx, w.st, vaults[1]), nil)
		is(t, "one that waits too long", head(w.ctx, hurried, vaults[1]), store.ErrConflict)
		return nil
	})
	is(t, "the one it waited for", err, nil)
}
