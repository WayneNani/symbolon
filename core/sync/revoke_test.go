package sync_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// revoker records RevokeAuthority calls and answers with the error set for an authority.
type revoker struct {
	calls []logs.ID
	errs  map[logs.ID]error
}

func (r *revoker) RevokeAuthority(_ context.Context, id logs.ID) error {
	r.calls = append(r.calls, id)
	return r.errs[id]
}

// TestRevokeRemoved (05 RV-5, 07 §2 revocations): staged revocations survive a restart and are decided by the
// validated account log: removed authorities are revoked (a "not found" answer counts as done, another refusal keeps
// the revocation for a later run), active and unknown ones are dropped without a request.
func TestRevokeRemoved(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y, z, v := x.pair("phone"), x.pair("tablet"), x.pair("watch")
	unknown := logs.NewID()

	counter := x.e.State().Counter
	ok(t, x.e.StageRevocations(nil))
	if x.e.State().Counter != counter {
		t.Fatal("staging nothing wrote the state")
	}
	ok(t, x.e.StageRevocations([]logs.ID{y.holder, z.holder, v.holder, unknown, y.holder}))
	if x.e.State().Counter != counter+1 {
		t.Fatal("staging is one state write (CS-4)")
	}
	if got := x.e.Revocations(); len(got) != 4 || !slices.IsSortedFunc(got, cmpID) {
		t.Fatalf("staged %v", got)
	}
	x.reopen()
	if len(x.e.Revocations()) != 4 {
		t.Fatal("staged revocations lost by a restart")
	}

	// y and z are removed; v stays active (its removal never landed).
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), y.holder, z.holder)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))

	r := &revoker{errs: map[logs.ID]error{y.holder: sync.ErrNotFound, z.holder: errBoom}}
	n, err := x.e.RevokeRemoved(w.ctx, r)
	want(t, err, errBoom)
	if n != 1 || !slices.Equal(x.e.Revocations(), []logs.ID{z.holder}) {
		t.Fatalf("revoked %d, pending %v", n, x.e.Revocations())
	}
	if slices.Contains(r.calls, v.holder) || slices.Contains(r.calls, unknown) {
		t.Fatalf("an authority the log does not show removed was revoked: %v", r.calls)
	}
	x.reopen()
	r = &revoker{}
	n, err = x.e.RevokeRemoved(w.ctx, r)
	ok(t, err)
	if n != 1 || !slices.Equal(r.calls, []logs.ID{z.holder}) || len(x.e.Revocations()) != 0 {
		t.Fatalf("resumed: %d %v %v", n, r.calls, x.e.Revocations())
	}
	n, err = x.e.RevokeRemoved(w.ctx, r)
	if err != nil || n != 0 || len(r.calls) != 1 {
		t.Fatalf("revoked again: %d %v %v", n, r.calls, err)
	}
}

// TestRevokeRemovedSaveFails: a failing state write fails staging, and a revocation whose progress cannot be
// written stays staged, in memory too (it is repeated; the server answers "not found" to a repeated one).
func TestRevokeRemovedSaveFails(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	fs := &failingStore{Store: x.store}
	cfg := x.config()
	cfg.Store = fs
	e, err := sync.Open(cfg)
	ok(t, err)
	x.e = e
	ok(t, e.StageRevocations([]logs.ID{y.holder}))
	ok(t, e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, e.VaultLog(x.vault), y.holder)
	ok(t, err)
	ok(t, e.Publish(w.ctx, out))
	fs.save = errBoom
	want(t, e.StageRevocations([]logs.ID{logs.NewID()}), errBoom)
	_, err = e.RevokeRemoved(w.ctx, &revoker{})
	want(t, err, errBoom)
	fs.save = nil
	if !slices.Equal(e.Revocations(), []logs.ID{y.holder}) {
		t.Fatalf("pending after the failed write: %v", e.Revocations())
	}
}

// TestDecodeStateRevocations: the staged revocations of a state are sorted ids without duplicates (07 §2).
func TestDecodeStateRevocations(t *testing.T) {
	s, err := sync.DecodeState(sampleState(t).Encode())
	ok(t, err)
	s.Revocations = []logs.ID{{1}, {2}}
	got, err := sync.DecodeState(encodeState(t, s))
	ok(t, err)
	if len(got.Revocations) != 2 {
		t.Fatalf("revocations %v", got.Revocations)
	}
	for _, bad := range [][]logs.ID{{{2}, {1}}, {{1}, {1}}} {
		s.Revocations = bad
		if _, err := sync.DecodeState(encodeState(t, s)); !errors.Is(err, sync.ErrState) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func cmpID(a, b logs.ID) int { return bytes.Compare(a[:], b[:]) }
