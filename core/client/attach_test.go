package client_test

import (
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

const (
	fullChunk  = 1<<20 + 73
	smallChunk = 4<<10 + 73
)

// TestAttachments: upload, commit, download and purge through AttachmentService; client-side limits before any
// request (spec/04 AT-6, AT-7, TR-5).
func TestAttachments(t *testing.T) {
	f := newFake(t)
	a := create(t, f, f.client(), "alice")
	vault, item, att := logs.NewID(), logs.NewID(), logs.NewID()
	ok(t, a.s.CreateVault(ctx, vault))
	ok(t, a.s.PutChunk(ctx, vault, item, att, 0, random(fullChunk)))
	ok(t, a.s.PutChunk(ctx, vault, item, att, 1, random(smallChunk)))
	is(t, "gap", a.s.PutChunk(ctx, vault, item, att, 3, random(smallChunk)), sync.ErrSequence)
	ok(t, a.s.CommitAttachment(ctx, vault, att, 2))
	got, err := a.s.GetChunk(ctx, vault, att, 1)
	ok(t, err)
	if len(got) != smallChunk {
		t.Fatalf("chunk of %d bytes", len(got))
	}
	is(t, "missing chunk", second(a.s.GetChunk(ctx, vault, att, 2)), sync.ErrNotFound)

	// Limits are checked before sending.
	calls := f.calls["/symbolon.v1.AttachmentService/PutAttachmentChunk"]
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"empty chunk":      {a.s.PutChunk(ctx, vault, item, att, 2, nil), sync.ErrInvalid},
		"chunk too large":  {a.s.PutChunk(ctx, vault, item, att, 2, random(fullChunk+1)), sync.ErrTooLarge},
		"index too large":  {a.s.PutChunk(ctx, vault, item, att, 4096, random(smallChunk)), sync.ErrInvalid},
		"too many chunks":  {a.s.CommitAttachment(ctx, vault, att, 4097), sync.ErrInvalid},
		"read index large": {second(a.s.GetChunk(ctx, vault, att, 4096)), sync.ErrInvalid},
	} {
		is(t, name, tc.err, tc.want)
	}
	if f.calls["/symbolon.v1.AttachmentService/PutAttachmentChunk"] != calls {
		t.Fatal("refused chunks were sent")
	}
	// A chunk at exactly the limits is sent (and refused by the server for its order).
	is(t, "largest index", a.s.PutChunk(ctx, vault, item, logs.NewID(), 4095, random(fullChunk)), sync.ErrSequence)
	is(t, "commit of 4096 chunks", a.s.CommitAttachment(ctx, vault, logs.NewID(), 4096), sync.ErrNotFound)
	is(t, "read of the last index", second(a.s.GetChunk(ctx, vault, att, 4095)), sync.ErrNotFound)

	// An oversized chunk from the server is refused.
	f.hook("/symbolon.v1.AttachmentService/GetAttachmentChunk", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return anyResponse(&symbolonv1.GetAttachmentChunkResponse{Chunk: make([]byte, fullChunk+1)}), nil
	})
	is(t, "oversized response", second(a.s.GetChunk(ctx, vault, att, 0)), client.ErrProtocol)
	f.hook("/symbolon.v1.AttachmentService/GetAttachmentChunk", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return anyResponse(&symbolonv1.GetAttachmentChunkResponse{Chunk: make([]byte, fullChunk)}), nil
	})
	ok(t, second(a.s.GetChunk(ctx, vault, att, 0)))
	f.hook("/symbolon.v1.AttachmentService/GetAttachmentChunk", nil)

	// Purge.
	for rev := range uint64(2) {
		ok(t, a.s.PutBlobs(ctx, vault, sync.BlobData{Item: item, Rev: rev, Bytes: []byte{byte(rev)}}))
	}
	is(t, "purge an older revision", a.s.PurgeItem(ctx, vault, item, 0), sync.ErrSequence)
	ok(t, a.s.PurgeItem(ctx, vault, item, 1))
	is(t, "purged attachment", second(a.s.GetChunk(ctx, vault, att, 0)), sync.ErrNotFound)
}
