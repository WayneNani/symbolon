package harness_test

import (
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// fromSeq drops the served entries at seq k and later (entries of an account log fetched from genesis).
func fromSeq(k uint64) func(int, []byte) bool {
	return func(_ int, b []byte) bool {
		e, err := logs.Decode(b)
		return err == nil && e.Seq >= k
	}
}

// reuploadOf returns the account-log result of a re-upload and the laptop's state before it.
func reuploadOf(t *testing.T, x *device) (sync.Reuploaded, *sync.ClientState) {
	t.Helper()
	before := x.e.State()
	res, err := x.e.Reupload(x.n.ctx)
	noErr(t, err)
	if len(res) == 0 || res[0].Log.Kind != logs.KindAccount {
		t.Fatalf("results: %+v", res)
	}
	return res[0], before
}

// TestRule_RU_Reupload (28 W-B, RU-1…RU-5; 03 FR-2, FR-4; goals G1, G7): the laptop added a credential after the
// server's backup. Whatever the server does around a re-upload, the client's checks decide and its state never
// moves backwards:
//   - the server pretends to have lost the entry (it serves a prefix, but holds the entry): the re-upload is refused
//     at that position (sync.ErrConflict), and the sync stays a rollback with the state unchanged;
//   - the server serves another branch at the lost position: sync.ErrFork, nothing is uploaded;
//   - the restored server takes the upload but keeps serving the old prefix: still sync.ErrRollback, state unchanged;
//   - it serves the uploaded entry with a byte of its core altered: refused (malformed or fork), state unchanged;
//   - honest after the upload: the laptop syncs, and the tablet, which never saw the entry, receives it.
func TestRule_RU_Reupload(t *testing.T) {
	n := newNet(t)
	x := n.create("laptop")
	phone := x.pair("phone")
	tablet := x.pair("tablet")
	noErr(t, x.sync())
	noErr(t, phone.sync())
	noErr(t, tablet.sync())
	snap := n.back.Clone()
	k := x.d.Log().Len()
	out, err := x.d.AddCredential([]byte("c"), "c")
	noErr(t, err)
	noErr(t, x.e.Publish(n.ctx, out))
	acctSel := accountSel(x.d)

	// A pretended loss: the honest backend holds the entry.
	n.srv.Add(harness.Drop(acctSel, fromSeq(k)))
	_, err = x.e.SyncAccount(n.ctx)
	wantAny(t, "pretended loss", err, sync.ErrRollback)
	r, before := reuploadOf(t, x)
	wantAny(t, "pretended loss", r.Err, sync.ErrConflict)
	_, err = x.e.SyncAccount(n.ctx)
	wantAny(t, "pretended loss", err, sync.ErrRollback)
	unchanged(t, "pretended loss", before, x.e.State())
	n.srv.Reset()

	// Another branch at the lost position.
	branch := snap.Clone()
	n.srv.Add(harness.Fork([]string{"phone"}, branch))
	other, err := phone.d.AddCredential([]byte("p"), "p")
	noErr(t, err)
	noErr(t, phone.e.Publish(n.ctx, other))
	n.srv.Reset()
	n.srv.Add(harness.Fork([]string{"laptop"}, branch))
	since := len(n.srv.Calls())
	r, before = reuploadOf(t, x)
	wantAny(t, "fork", r.Err, sync.ErrFork)
	if r.From != k || r.Uploaded != 0 {
		t.Fatalf("fork: %+v", r)
	}
	if w := n.writesBy("laptop", since); len(w) != 0 {
		t.Fatalf("fork: the client wrote %v", w)
	}
	unchanged(t, "fork", before, x.e.State())
	n.srv.Reset()

	// The restored server takes the upload and keeps serving the old prefix.
	restored := snap.Clone()
	n.srv.Add(harness.Fork([]string{"laptop", "tablet"}, restored), harness.Drop(acctSel, fromSeq(k)))
	r, before = reuploadOf(t, x)
	if r.Err != nil || r.Uploaded != 1 || r.From != k {
		t.Fatalf("swallowed upload: %+v", r)
	}
	if got := len(restored.Log(logs.LogID{Kind: logs.KindAccount, ID: n.acct(x.d)})); got != int(k)+1 {
		t.Fatalf("restored server holds %d entries", got)
	}
	_, err = x.e.SyncAccount(n.ctx)
	wantAny(t, "swallowed upload", err, sync.ErrRollback)
	unchanged(t, "swallowed upload", before, x.e.State())
	n.srv.Reset()

	// The uploaded entry served altered.
	n.srv.Add(harness.Fork([]string{"laptop", "tablet"}, restored), harness.Flip(acctSel, -1, 12, 0x01))
	before = x.e.State()
	_, err = x.e.SyncAccount(n.ctx)
	wantAny(t, "altered", err, logs.ErrMalformed, sync.ErrFork)
	unchanged(t, "altered", before, x.e.State())
	n.srv.Reset()

	// Honest after the upload.
	n.srv.Add(harness.Fork([]string{"laptop", "tablet"}, restored))
	noErr(t, x.sync())
	notices, err := tablet.e.SyncAccount(n.ctx)
	noErr(t, err)
	if len(notices) != 1 || notices[0].Type != logs.TypeAddCredential {
		t.Fatalf("tablet notices: %+v", notices)
	}
}
