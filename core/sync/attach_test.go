package sync_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// attachTransport wraps a memserver session and fails or rewrites single calls.
type attachTransport struct {
	*memserver.Session
	failCommit bool
	chunkErr   error             // GetChunk fails with this error
	swap       map[uint64]uint64 // GetChunk serves chunk swap[i] for i
	fetched    []uint64          // the chunks GetChunk was asked for
}

func (a *attachTransport) CommitAttachment(ctx context.Context, v, att logs.ID, n uint64) error {
	if a.failCommit {
		return sync.ErrForbidden
	}
	return a.Session.CommitAttachment(ctx, v, att, n)
}

func (a *attachTransport) GetChunk(ctx context.Context, v, att logs.ID, i uint64) ([]byte, error) {
	if a.chunkErr != nil {
		return nil, a.chunkErr
	}
	a.fetched = append(a.fetched, i)
	if j, ok := a.swap[i]; ok {
		i = j
	}
	return a.Session.GetChunk(ctx, v, att, i)
}

// attach writes a file item with one attachment of data into the personal vault and returns the accepted revision.
func (x *dev) attach(t *testing.T, tr sync.AttachmentTransport, item logs.ID, data []byte) (*items.Revision, error) {
	t.Helper()
	k := x.e.VaultState(x.vault).NextRevisionKey(items.ID(item))
	ref, err := sync.UploadAttachment(x.w.ctx, tr, x.vault, k, "report.pdf", "application/pdf", uint64(len(data)),
		bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	pos, epoch := x.e.Position(x.vault)
	tk, err := x.e.Keys().TK(items.ID(x.vault), epoch)
	ok(t, err)
	s, err := items.Seal(k, tk, x.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()},
		&items.Plain{Type: items.TypeFile, Title: "report", Attachments: []items.AttachmentRef{*ref}})
	ok(t, err)
	st, err := x.e.NextHead(x.vault, x.d.Identity(), []*items.Sealed{s})
	ok(t, err)
	revs, err := x.e.WriteHead(x.w.ctx, x.vault, st, []*items.Sealed{s})
	ok(t, err)
	return revs[0], nil
}

func TestAttachmentRoundTrip(t *testing.T) { // AT-6, AT-10
	w := newWorld(t)
	alice := w.create("alice")
	tr := &attachTransport{Session: w.srv.Session(alice.d.Log().Account())}
	data := bytes.Repeat([]byte("symbolon"), items.ChunkSize/8+1000)
	item := logs.NewID()
	rev, err := alice.attach(t, tr, item, data)
	ok(t, err)
	p, err := rev.Plain()
	ok(t, err)
	ref := &p.Attachments[0]
	var out bytes.Buffer
	ok(t, sync.DownloadAttachment(w.ctx, tr, alice.vault, rev, ref, &out))
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("data differs")
	}

	for name, tc := range map[string]struct {
		set  func()
		want []error
	}{
		"T1/withheld":  {func() { tr.chunkErr = sync.ErrNotFound }, []error{sync.ErrMissing, sync.ErrNotFound}},
		"refused":      {func() { tr.chunkErr = sync.ErrForbidden }, []error{sync.ErrForbidden}},
		"T3/reordered": {func() { tr.swap = map[uint64]uint64{0: 1, 1: 0} }, []error{items.ErrIntegrity}},
		"T4/truncated": {func() { tr.swap = map[uint64]uint64{1: 2} }, []error{sync.ErrMissing}},
	} {
		tr.chunkErr, tr.swap = nil, nil
		tc.set()
		err := sync.DownloadAttachment(w.ctx, tr, alice.vault, rev, ref, &bytes.Buffer{})
		for _, want := range tc.want {
			if !errors.Is(err, want) {
				t.Errorf("%s: %v, want %v", name, err, want)
			}
		}
	}
}

// TestRule_MV5_Reader: the source of a copy gives the same data as a download, and reports a chunk that is withheld, moved or
// cut off, also the empty last one of a file of whole chunks, which holds no data.
func TestRule_MV5_Reader(t *testing.T) {
	w := newWorld(t)
	alice := w.create("alice")
	for _, size := range []int{0, 5, items.ChunkSize, 2*items.ChunkSize + 1} {
		tr := &attachTransport{Session: w.srv.Session(alice.d.Log().Account())}
		data := bytes.Repeat([]byte("symbolon."), size/9+1)[:size]
		rev, err := alice.attach(t, tr, logs.NewID(), data)
		ok(t, err)
		p, err := rev.Plain()
		ok(t, err)
		ref := &p.Attachments[0]
		read := func() ([]byte, error) {
			r, err := sync.NewAttachmentReader(w.ctx, tr, alice.vault, rev, ref)
			if err != nil {
				return nil, err
			}
			return io.ReadAll(r)
		}
		if got, err := read(); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%d bytes: %d, %v", size, len(got), err)
		}
		want := []uint64{ref.Chunks - 1} // the last one first, and every one once
		for i := range ref.Chunks - 1 {
			want = append(want, i)
		}
		if !slices.Equal(tr.fetched, want) {
			t.Errorf("%d bytes: fetched %v, want %v", size, tr.fetched, want)
		}
		for i := range ref.Chunks {
			tr.swap = map[uint64]uint64{i: ref.Chunks}
			if _, err := read(); !errors.Is(err, sync.ErrMissing) {
				t.Errorf("%d bytes without chunk %d: %v", size, i, err)
			}
			if tr.swap[i] = (i + 1) % ref.Chunks; ref.Chunks == 1 {
				continue
			}
			if _, err := read(); !errors.Is(err, items.ErrIntegrity) {
				t.Errorf("%d bytes with another chunk %d: %v", size, i, err)
			}
		}
	}
}

func TestUploadAttachmentErrors(t *testing.T) { // AT-6, AT-8
	w := newWorld(t)
	alice := w.create("alice")
	tr := &attachTransport{Session: w.srv.Session(alice.d.Log().Account())}
	k := alice.e.VaultState(alice.vault).NextRevisionKey(items.ID(logs.NewID()))
	if _, err := sync.UploadAttachment(w.ctx, tr, alice.vault, k, "", "text/plain", 1, bytes.NewReader([]byte{1})); !errors.Is(err, items.ErrInvalid) {
		t.Fatalf("invalid name: %v", err)
	}
	tr.failCommit = true
	if _, err := alice.attach(t, tr, logs.NewID(), []byte("x")); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("commit refused: %v", err)
	}
	tr.failCommit = false
	w.srv.SetQuota(memserver.Quota{Vault: 1, Account: 1 << 30})
	if _, err := alice.attach(t, tr, logs.NewID(), []byte("x")); !errors.Is(err, sync.ErrRateLimited) {
		t.Fatalf("quota: %v", err)
	}
}

// blobDropper serves GetBlobs from a session but drops one revision or fails.
type blobDropper struct {
	sync.Transport
	drop  *sync.BlobRef
	fail  bool
	calls int            // GetBlobs calls
	refs  []sync.BlobRef // refs of every call since the last reset
}

func (b *blobDropper) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	b.calls++
	b.refs = append(b.refs, refs...)
	if b.fail {
		return nil, sync.ErrForbidden
	}
	got, err := b.Transport.GetBlobs(ctx, v, refs)
	var out []sync.BlobData
	for _, d := range got {
		if b.drop != nil && d.Item == b.drop.Item && d.Rev == b.drop.Rev {
			continue
		}
		out = append(out, d)
	}
	return out, err
}

func TestHistory(t *testing.T) { // HI-2…HI-4
	w := newWorld(t)
	alice := w.create("alice")
	drop := &blobDropper{Transport: alice.tr}
	alice.tr = drop
	alice.reopen()
	_, err := alice.e.LoadKeyring(w.ctx, alice.d)
	ok(t, err)
	item := logs.NewID()
	for _, title := range []string{"v0", "v1", "v2", "v3"} {
		alice.write(item, login(title))
	}
	drop.refs = nil
	cur, hist, err := alice.e.History(w.ctx, alice.vault, item, 2)
	ok(t, err)
	if cur.Header.Rev != 3 || len(hist) != 2 || hist[0].Header.Rev != 2 || hist[1].Header.Rev != 1 {
		t.Fatalf("history: %d", len(hist))
	}
	// Exactly the revisions of the window are requested, each by the prev hash of the revision after it (SY-6).
	if len(drop.refs) != 2 || drop.refs[0].Rev != 2 || drop.refs[1].Rev != 1 ||
		drop.refs[0].Hash != logs.Hash(*cur.Header.Prev) || drop.refs[1].Hash != logs.Hash(*hist[0].Header.Prev) {
		t.Fatalf("requested %v", drop.refs)
	}
	drop.refs = nil
	if _, hist, err = alice.e.History(w.ctx, alice.vault, item, 10); err != nil || len(hist) != 3 || len(drop.refs) != 3 {
		t.Fatalf("whole history: %d, %v, %d refs", len(hist), err, len(drop.refs))
	}
	calls := drop.calls
	for _, depth := range []int{0, -1} {
		if _, hist, err = alice.e.History(w.ctx, alice.vault, item, depth); err != nil || hist != nil {
			t.Fatalf("depth %d: %v", depth, err)
		}
	}
	if drop.calls != calls {
		t.Fatal("blobs requested for depth 0 or below")
	}
	fresh := logs.NewID()
	alice.write(fresh, login("only"))
	calls = drop.calls
	if _, hist, err = alice.e.History(w.ctx, alice.vault, fresh, 10); err != nil || hist != nil {
		t.Fatalf("rev 0: %v", err)
	}
	if drop.calls != calls {
		t.Fatal("blobs requested for an item without history")
	}
	if _, _, err := alice.e.History(w.ctx, alice.vault, logs.NewID(), 10); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("unknown item: %v", err)
	}

	// T1: a withheld previous revision is reported with the revisions verified before it.
	drop.drop = &sync.BlobRef{Item: item, Rev: 1}
	_, hist, err = alice.e.History(w.ctx, alice.vault, item, 10)
	if !errors.Is(err, sync.ErrMissing) || len(hist) != 1 {
		t.Fatalf("withheld: %d, %v", len(hist), err)
	}
	drop.drop, drop.fail = nil, true
	if _, _, err := alice.e.History(w.ctx, alice.vault, item, 10); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("refused: %v", err)
	}
	drop.fail = false

	// A tombstone has no history (TR-5).
	alice.write(item, &items.Plain{Type: items.TypeTombstone})
	calls = drop.calls
	if cur, hist, err := alice.e.History(w.ctx, alice.vault, item, 10); err != nil || hist != nil || cur.Header.Rev != 4 {
		t.Fatalf("tombstone: %v", err)
	}
	if drop.calls != calls {
		t.Fatal("blobs requested for a tombstone")
	}
}
