package sync_test

import (
	"context"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// restoredPair: laptop and phone of one account talk to a server that is then restored from a backup taken before
// the laptop added a credential (28 W-B).
func restoredPair(t *testing.T) (w *world, x, y *dev, before uint64) {
	t.Helper()
	w = newWorld(t)
	x = w.create("laptop")
	y = x.pair("phone")
	x.route()
	y.route()
	_, err := x.e.Sync(w.ctx)
	ok(t, err)
	snap := w.srv.Clone()
	before = x.d.Log().Len()
	out, err := x.d.AddCredential([]byte("c"), "c")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	w.restore(snap, x, y)
	return w, x, y, before
}

// accountResult returns the result of the own account log and checks that every other log needed nothing.
func accountResult(t *testing.T, res []sync.Reuploaded) sync.Reuploaded {
	t.Helper()
	if len(res) == 0 || res[0].Log.Kind != logs.KindAccount {
		t.Fatalf("results: %+v", res)
	}
	for _, r := range res[1:] {
		if r.Err != nil || r.Uploaded != 0 {
			t.Fatalf("log %v: %+v", r.Log, r)
		}
	}
	return res[0]
}

// TestReuploadAfterRestore (28 RU-1…RU-4, end to end over memserver): the restored server is a rollback for the
// laptop; its re-upload appends the lost entry, the next sync validates it, the phone receives it, and a second
// re-upload has nothing to do.
func TestReuploadAfterRestore(t *testing.T) {
	w, x, y, before := restoredPair(t)
	mark := x.e.State().Logs.Account
	_, err := x.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrRollback)
	res, err := x.e.Reupload(w.ctx)
	ok(t, err)
	if r := accountResult(t, res); r.Err != nil || r.Uploaded != 1 || r.From != before {
		t.Fatalf("account log: %+v", r)
	}
	if x.e.State().Logs.Account != mark {
		t.Fatal("the re-upload moved the high-water mark")
	}
	if len(x.e.Revocations()) != 0 {
		t.Fatal("nothing was removed, nothing to revoke")
	}
	_, err = x.e.Sync(w.ctx)
	ok(t, err)
	n, err := y.e.SyncAccount(w.ctx)
	ok(t, err)
	if len(n) != 1 || n[0].Type != logs.TypeAddCredential {
		t.Fatalf("phone notices: %+v", n)
	}
	res, err = x.e.Reupload(w.ctx)
	ok(t, err)
	if r := accountResult(t, res); r.Err != nil || r.Uploaded != 0 || r.From != before+1 {
		t.Fatalf("second re-upload: %+v", r)
	}
}

// TestReuploadServerAhead: a served log that runs past the copy (another device appended after it) needs nothing.
func TestReuploadServerAhead(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	out, err := y.d.AddCredential([]byte("y"), "y")
	ok(t, err)
	ok(t, y.e.Publish(w.ctx, out))
	res, err := x.e.Reupload(w.ctx)
	ok(t, err)
	if r := accountResult(t, res); r.Err != nil || r.Uploaded != 0 {
		t.Fatalf("account log: %+v", r)
	}
}

// TestReuploadRevokesRemoved (RU-3, 05 RV-5): an authority removed after the backup is staged for the server-side
// revocation before the removal is uploaded again (the restored server still lets it sign in); one removed before
// the backup is not staged again. The laptop syncs the re-uploaded removal and rotation.
func TestReuploadRevokesRemoved(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	z := x.pair("tablet")
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), z.holder)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y := x.pair("phone")
	x.route()
	y.route()
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	snap := w.srv.Clone()
	before := x.d.Log().Len()
	out, err = x.d.AddCredential([]byte("c"), "c") // the removal is not the first entry uploaded
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), y.holder)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	w.restore(snap, x, y)
	res, err := x.e.Reupload(w.ctx)
	ok(t, err)
	if r := res[0]; r.Err != nil || r.Uploaded < 2 || r.From != before {
		t.Fatalf("account log: %+v", r)
	}
	staged := []logs.ID{y.holder}
	if !slices.Equal(x.e.Revocations(), staged) {
		t.Fatalf("staged: %v", x.e.Revocations())
	}
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
	res, err = x.e.Reupload(w.ctx) // nothing left: nothing staged again
	ok(t, err)
	if r := res[0]; r.Err != nil || r.Uploaded != 0 || !slices.Equal(x.e.Revocations(), staged) {
		t.Fatalf("second re-upload: %+v, staged %v", r, x.e.Revocations())
	}
}

// TestReuploadWholeLog (RU-2): a server that serves nothing of a log whose copy starts at its genesis gets the whole
// copy offered from seq 0 (here the honest backend holds it already: a repeated entry is no conflict).
func TestReuploadWholeLog(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.tr = emptyLogs{x.tr}
	x.reopen()
	res, err := x.e.Reupload(w.ctx)
	ok(t, err)
	if r := res[0]; r.Err != nil || r.From != 0 || r.Uploaded != int(x.d.Log().Len()) || len(x.e.Revocations()) != 0 {
		t.Fatalf("account log: %+v, staged %v", r, x.e.Revocations())
	}
}

// emptyLogs serves every log as empty.
type emptyLogs struct{ sync.Transport }

func (emptyLogs) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) { return nil, nil }

// TestReuploadForkUploadsNothing (RU-2): a restored server that holds another entry at a position of the copy is a
// fork: nothing is uploaded and the served log stays as it is.
func TestReuploadForkUploadsNothing(t *testing.T) {
	w, x, y, before := restoredPair(t)
	out, err := y.d.AddCredential([]byte("y"), "y")
	ok(t, err)
	ok(t, y.e.Publish(w.ctx, out))
	served := len(w.srv.Log(accountLog(x)))
	res, err := x.e.Reupload(w.ctx)
	ok(t, err)
	r := res[0]
	want(t, r.Err, sync.ErrFork)
	if r.From != before || r.Uploaded != 0 {
		t.Fatalf("fork: %+v", r)
	}
	if len(w.srv.Log(accountLog(x))) != served {
		t.Fatal("a fork was answered with an upload")
	}
}

// TestReuploadRefusals: failures of the fetch, the decoding and the append are reported per log; the append stops
// at the refused entry.
func TestReuploadRefusals(t *testing.T) {
	_, x, _, before := restoredPair(t)
	x.withFaults(failOn("GetLog"))
	res, err := x.e.Reupload(x.w.ctx)
	ok(t, err)
	for _, r := range res {
		want(t, r.Err, errBoom)
	}
	x.withFaults(failOn("AppendLog"))
	res, err = x.e.Reupload(x.w.ctx)
	ok(t, err)
	if r := res[0]; r.Uploaded != 0 || r.From != before {
		t.Fatalf("refused append: %+v", r)
	}
	want(t, res[0].Err, errBoom)
	x.tr = garbled{x.tr}
	x.reopen()
	res, err = x.e.Reupload(x.w.ctx)
	ok(t, err)
	want(t, res[0].Err, logs.ErrMalformed)
}

// garbled serves an undecodable entry for every log.
type garbled struct{ sync.Transport }

func (garbled) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) {
	return [][]byte{{0xff}}, nil
}

// TestReuploadTails (RU-1, RU-2): org and vault copies keep their last entries only. A copy that starts right after
// the served log's end is uploaded (the served entry before it must have the hash the copy names), one that starts
// later is a gap, one whose predecessor differs a fork; without the CS-13 copy the account log is a gap; the logs of
// pinned accounts are never uploaded.
func TestReuploadTails(t *testing.T) {
	f := newFam(t)
	a := f.a
	v, err := a.e.CreateVault(f.w.ctx, a.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = a.e.SyncVault(f.w.ctx, v)
	ok(t, err)
	a.route()
	snap := f.w.srv.Clone()
	served := len(snap.Log(orgID(f.org.Org)))
	b := f.join(t, "bob")
	f.join(t, "dave")
	a.grant(t, v, logs.RoleRead, b)
	_, err = a.e.SyncVault(f.w.ctx, v)
	ok(t, err)
	_, err = a.e.SyncOrg(f.w.ctx, f.org.Org)
	ok(t, err)
	f.w.restore(snap, a)
	pinned := false
	a.resealState(func(st *sync.ClientState) {
		st.AccountLog = nil
		for i, c := range st.Copies {
			switch c.Log {
			case vaultID(v):
				st.Copies[i].Entries = c.Entries[1:] // starts right after the served genesis
			case orgID(f.org.Org):
				st.Copies[i].Entries = c.Entries[served+1:] // starts after an entry the server lost
			}
			pinned = pinned || c.Log.Kind == logs.KindAccount
		}
	})
	if !pinned {
		t.Fatal("no pinned account log in the copies")
	}
	results := func() map[logs.LogID]sync.Reuploaded {
		res, err := a.e.Reupload(f.w.ctx)
		ok(t, err)
		want(t, res[0].Err, sync.ErrGap)
		got := map[logs.LogID]sync.Reuploaded{}
		for _, r := range res[1:] {
			if r.Log.Kind == logs.KindAccount {
				t.Fatalf("the log of a pinned account was uploaded: %+v", r)
			}
			got[r.Log] = r
		}
		return got
	}
	got := results()
	if r := got[vaultID(v)]; r.Err != nil || r.Uploaded == 0 || r.From != 1 {
		t.Fatalf("vault log: %+v", r)
	}
	if r := got[orgID(f.org.Org)]; r.From != uint64(served) {
		t.Fatalf("org log: %+v", r)
	}
	want(t, got[orgID(f.org.Org)].Err, sync.ErrGap)
	a.tr = swapLog{Transport: a.tr, from: vaultID(v), to: vaultID(a.vault)}
	a.reopen()
	got = results()
	if r := got[vaultID(v)]; r.From != 0 {
		t.Fatalf("vault log: %+v", r)
	}
	want(t, got[vaultID(v)].Err, sync.ErrFork)
}

// swapLog serves another log in place of one.
type swapLog struct {
	sync.Transport
	from, to logs.LogID
}

func (s swapLog) GetLog(ctx context.Context, id logs.LogID, seq uint64) ([][]byte, error) {
	if id == s.from {
		id = s.to
	}
	return s.Transport.GetLog(ctx, id, seq)
}

// TestReuploadStateFailures: a damaged account copy and a failed staging stop the re-upload before any upload.
func TestReuploadStateFailures(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.resealState(func(st *sync.ClientState) { st.AccountLog = [][]byte{{0xff}} })
	_, err := x.e.Reupload(w.ctx)
	want(t, err, sync.ErrState)

	w, x, _, _ = restoredPairRemoved(t)
	cfg := x.config()
	cfg.Store = failingStore{Store: x.store, save: errBoom}
	e, err := sync.Open(cfg)
	ok(t, err)
	served := len(w.srv.Log(accountLog(x)))
	_, err = e.Reupload(w.ctx)
	want(t, err, errBoom)
	if len(w.srv.Log(accountLog(x))) != served {
		t.Fatal("entries were uploaded before the revocation was staged")
	}
}

// restoredPairRemoved is restoredPair with the phone removed after the backup.
func restoredPairRemoved(t *testing.T) (w *world, x, y *dev, before uint64) {
	t.Helper()
	w = newWorld(t)
	x = w.create("laptop")
	y = x.pair("phone")
	x.route()
	y.route()
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	snap := w.srv.Clone()
	before = x.d.Log().Len()
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), y.holder)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	w.restore(snap, x, y)
	return w, x, y, before
}

func accountLog(x *dev) logs.LogID { return logs.LogID{Kind: logs.KindAccount, ID: acct(x)} }
