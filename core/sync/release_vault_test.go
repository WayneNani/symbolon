package sync_test

import (
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// demotedThenRotated builds the vault case of OI-297: bob, a vault admin, writes a head, sets his own role to role and
// then rotates his account. His set-role waits for his anchor (AN-1), which he may no longer append (SR-4): the vault
// log is stuck for alice as well.
func demotedThenRotated(t *testing.T, role logs.Role) (*world, *dev, *dev, *sharedVault) {
	t.Helper()
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	v.appendTo(t, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: acct(b), Role: logs.RoleAdmin})
	w.srv.SetRole(v.id, acct(b), "admin")
	b.writeIn(v.id, logs.NewID(), login("by bob, epoch 0 identity"))
	ok(t, b.e.SyncVaultLog(w.ctx, v.id))
	body := logs.VaultSetRoleBody{Principal: acct(b), Role: role}
	if role == logs.RoleRead {
		body.Head = served(t, w, v.id)
	}
	v.appendTo(t, b, logs.TypeSetRole, body)
	rotate(t, b)
	_, err := a.e.SyncVault(w.ctx, v.id)
	want(t, err, logs.ErrAnchorPending)
	return w, a, b, v
}

// TestReleaseVaultLog (OI-297, 03 AN-4, 05 RV-2b): the stuck vault log, what each side is shown, and the release by
// the remaining admin on the position shown; bob's earlier head is shown and anchored by the same release (04 HD-3).
func TestReleaseVaultLog(t *testing.T) {
	w, a, b, v := demotedThenRotated(t, logs.RoleRead)
	r, err := a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	if len(r.Objects) != 1 || r.Objects[0].Type != logs.TypeSetRole || r.Objects[0].Account != acct(b) ||
		r.Objects[0].Seq != v.last().Seq || !slices.Equal(r.Heads, []sync.WaitingHead{{Account: acct(b), Seq: 0}}) {
		t.Fatalf("releasable %+v %+v", r.Objects, r.Heads)
	}
	if !slices.Equal(r.Accounts(), []logs.ID{acct(b)}) || r.Mark.Log != v.last().Ref() || r.Mark.Head != b.lastHead(v.id) {
		t.Fatalf("accounts %v, mark %+v", r.Accounts(), r.Mark)
	}
	// The replayed log is usable up to the waiting set-role: bob is still an admin there.
	if role, _ := r.Log.RoleAt(acct(b), r.Log.Head()); role != logs.RoleAdmin || r.Log.Head().Seq >= r.Mark.Log.Seq {
		t.Fatalf("replayed log: bob %s, head %v", role, r.Log.Head())
	}
	// bob, a reader now, cannot release himself: refused before anything is sent.
	rb, err := b.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	before := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v.id}))
	_, err = b.e.ReleaseVault(w.ctx, b.d, v.id, rb)
	want(t, err, logs.ErrUnauthorised)
	if got := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v.id})); got != before {
		t.Fatal("bob's client uploaded a release")
	}
	// Only on the position shown.
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, sync.VaultRelease{Objects: r.Objects, Heads: r.Heads,
		Mark: sync.VaultMark{Log: logs.LogRef{Seq: r.Mark.Log.Seq}, Head: r.Mark.Head}})
	want(t, err, sync.ErrConflict)
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, sync.VaultRelease{Mark: r.Mark, Heads: r.Heads})
	want(t, err, sync.ErrConflict)
	for _, shown := range []sync.VaultRelease{{Mark: r.Mark}, {Heads: r.Heads}} {
		_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, shown)
		want(t, err, sync.ErrConflict)
	}
	ids, err := a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	ok(t, err)
	if !slices.Equal(ids, []logs.ID{acct(b)}) {
		t.Fatalf("released %v", ids)
	}
	// The vault is usable again with bob's head; bob stays a reader.
	revs, err := a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	if len(revs) != 1 {
		t.Fatalf("revisions %d", len(revs))
	}
	l := a.e.VaultLog(v.id)
	if role, _ := l.RoleAt(acct(b), l.Head()); role != logs.RoleRead {
		t.Fatalf("bob's role %s", role)
	}
	b.reopen()
	_, err = b.read(v.id)
	ok(t, err)
	// Nothing left to release; the mark names the accepted head.
	r, err = a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	if len(r.Objects) != 0 || len(r.Heads) != 0 || r.Mark.Head != a.lastHead(v.id) {
		t.Fatalf("releasable %+v %+v %+v", r.Objects, r.Heads, r.Mark)
	}
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	want(t, err, sync.ErrInvalid)
}

// TestReleaseVaultLogWriter (03 AN-4): bob keeps the right to write. The release of his set-role names him, which accepts
// his head as well, so the head is shown.
func TestReleaseVaultLogWriter(t *testing.T) {
	w, a, b, v := demotedThenRotated(t, logs.RoleWrite)
	r, err := a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	if len(r.Objects) != 1 || !slices.Equal(r.Heads, []sync.WaitingHead{{Account: acct(b), Seq: 0}}) {
		t.Fatalf("releasable %+v %+v", r.Objects, r.Heads)
	}
}

// TestReleaseVaultHeads (OI-297, 04 HD-3, review finding S2): bob rotated before he set his own role to read, so the
// log is usable, but his head from before the rotation waits for an anchor he can no longer write. The release
// shows it with the head's position and accepts it.
func TestReleaseVaultHeads(t *testing.T) {
	w, a, b, v := staleAfterSelfDemotion(t)
	r, err := a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	if _, has := a.e.VaultState(v.id).Head(); has {
		t.Fatal("setup: alice accepted a head")
	}
	// bob's head is the vault's first (seq 0); the mark names it.
	if len(r.Objects) != 0 || len(r.Heads) != 1 || r.Heads[0].Account != acct(b) || r.Heads[0].Seq != 0 ||
		r.Mark.Head != b.lastHead(v.id) || r.Mark.Log != v.last().Ref() {
		t.Fatalf("releasable %+v %+v %+v", r.Objects, r.Heads, r.Mark)
	}
	if !slices.Equal(r.Accounts(), []logs.ID{acct(b)}) {
		t.Fatalf("accounts %v", r.Accounts())
	}
	other := r
	other.Mark.Head = logs.NoHead()
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, other)
	want(t, err, sync.ErrConflict)
	other = r
	other.Heads = nil // the server withheld bob's rotation when the list was made
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, other)
	want(t, err, sync.ErrConflict)
	ids, err := a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	ok(t, err)
	if !slices.Equal(ids, []logs.ID{acct(b)}) {
		t.Fatalf("released %v", ids)
	}
	revs, err := a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	if len(revs) != 1 {
		t.Fatalf("revisions %d", len(revs))
	}
}

// TestReleaseVaultWriter (AN-4 (ii), 04 HD-3): a writer that rotated and has not written its anchoring head yet can
// still write it (AN-2): its waiting head is not shown, and there is nothing to release.
func TestReleaseVaultWriter(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	b.writeIn(v.id, logs.NewID(), login("by bob, epoch 0 identity"))
	rotate(t, b)
	_, err := a.e.SyncVault(w.ctx, v.id)
	want(t, err, logs.ErrAnchorPending)
	r, err := a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	if len(r.Objects) != 0 || len(r.Heads) != 0 || r.Mark.Head != b.lastHead(v.id) {
		t.Fatalf("releasable %+v %+v %+v", r.Objects, r.Heads, r.Mark)
	}
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	want(t, err, sync.ErrInvalid)
}

// TestReleaseVaultFailures: ReleasableVault and ReleaseVault fail closed on a missing identity, a failed fetch of the
// log or the heads, a head chain that does not verify, and a failed upload.
func TestReleaseVaultFailures(t *testing.T) {
	w, a, _, v := staleAfterSelfDemotion(t)
	r, err := a.e.ReleasableVault(w.ctx, v.id)
	ok(t, err)
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)
	_, err = a.e.ReleaseVault(w.ctx, noID, v.id, r)
	want(t, err, sync.ErrNoKey)
	a.withFaults(failOn("GetLog", v.id))
	_, err = a.e.ReleasableVault(w.ctx, v.id)
	want(t, err, errBoom)
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	want(t, err, errBoom)
	a.reopen()
	for n := 1; n <= 2; n++ { // for the end, and with the content
		a.withFaults(failNth("GetHeads", n))
		ok(t, a.e.SyncVaultLog(w.ctx, v.id))
		ok(t, a.e.AddTK(v.id, 0, v.tk)) // share gave alice the TK directly, a reopened engine has none
		_, err = a.e.ReleasableVault(w.ctx, v.id)
		want(t, err, errBoom)
	}
	// A chain whose last head is served twice does not link: nothing is shown.
	a.withRewriter(&rewriter{heads: func(out [][]byte) [][]byte { return append(out, out[len(out)-1]) }})
	ok(t, a.e.SyncVaultLog(w.ctx, v.id))
	ok(t, a.e.AddTK(v.id, 0, v.tk)) // share gave alice the TK directly, a reopened engine has none
	_, err = a.e.ReleasableVault(w.ctx, v.id)
	want(t, err, sync.ErrRollback)
	// The upload fails: nothing is released, a later run releases.
	a.withFaults(failOn("AppendLog", v.id))
	ok(t, a.e.SyncVaultLog(w.ctx, v.id))
	ok(t, a.e.AddTK(v.id, 0, v.tk)) // share gave alice the TK directly, a reopened engine has none
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	want(t, err, errBoom)
	a.reopen()
	ok(t, a.e.SyncVaultLog(w.ctx, v.id))
	ok(t, a.e.AddTK(v.id, 0, v.tk)) // share gave alice the TK directly, a reopened engine has none
	_, err = a.e.ReleaseVault(w.ctx, a.d, v.id, r)
	ok(t, err)
}

// TestReleaseVaultNoPosition: a holder without a mark for the vault log (it joined with a recovery code), to which the
// server serves no log, gets ErrNotFound, not an empty release.
func TestReleaseVaultNoPosition(t *testing.T) {
	f, _, codes := recoveryFam(t)
	w, a := f.w, f.a
	v := a.sharedVault(t)
	r := recoverByHistory(t, a, codes[0])
	r.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.ID == v {
			return nil
		}
		return out
	}})
	_, err := r.e.ReleasableVault(w.ctx, v)
	want(t, err, sync.ErrNotFound)
}
