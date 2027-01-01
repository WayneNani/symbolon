package store_test

import (
	"context"
	"errors"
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
	err := w.st.Snapshot(w.ctx, func(ctx context.Context) error {
		if n := vaults(ctx); n != 0 {
			t.Errorf("%d vaults", n)
		}
		is(t, "a vault outside", w.st.CreateVault(w.ctx, a.full, rid()), nil)
		if n := vaults(ctx); n != 0 {
			t.Errorf("%d vaults in the snapshot after a write outside", n)
		}
		is(t, "no privilege", w.st.CreateVault(ctx, a.with(store.VaultRead), rid()), store.ErrForbidden)
		return w.st.CreateVault(ctx, a.full, vault)
	})
	is(t, "snapshot", err, nil)
	if n := vaults(w.ctx); n != 2 {
		t.Errorf("%d vaults", n)
	}
	_, err = w.st.VaultRole(w.ctx, a.full, vault)
	is(t, "the vault of the snapshot", err, nil)
	stop := errors.New("stop")
	err = w.st.Snapshot(w.ctx, func(ctx context.Context) error {
		return errors.Join(w.st.CreateVault(ctx, a.full, lost), stop)
	})
	is(t, "stopped", err, stop)
	_, err = w.st.VaultRole(w.ctx, a.full, lost)
	is(t, "a vault of a stopped snapshot", err, store.ErrNotFound)
}
