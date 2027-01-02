package sync

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
)

// Attachments, history and purge (spec/04 §4.1, §5, §6; AP 2.6).

// AttachmentTransport stores and serves attachment chunks and purges items (04 AT-6…AT-8, TR-5). It is separate
// from Transport because only full clients use it (machine sessions have no attachment RPCs, AT-13); the Connect
// client (core/client) and the harness (testing/harness/memserver) implement it. Refusals are the transport errors
// of this package; a quota that is full is ErrRateLimited (04 AT-8).
type AttachmentTransport interface {
	// PutChunk stores chunk index of attachment att of item in vault (writers; index n needs n − 1).
	PutChunk(ctx context.Context, vault, item, att ID, index uint64, chunk []byte) error
	// CommitAttachment ends the upload of att with chunks chunks.
	CommitAttachment(ctx context.Context, vault, att ID, chunks uint64) error
	// GetChunk returns chunk index of a committed attachment (readers); a missing chunk is ErrNotFound.
	GetChunk(ctx context.Context, vault, att ID, index uint64) ([]byte, error)
	// PurgeItem drops the revisions of item below rev and the item's attachments (writers; rev is the newest).
	PurgeItem(ctx context.Context, vault, item ID, rev uint64) error
}

// UploadAttachment encrypts an attachment of length bytes from r under the revision key k (items.SealAttachment),
// uploads every chunk and commits the upload (AT-6). The writer then seals the revision that carries the returned
// reference with the same key. Transport errors are returned unchanged.
func UploadAttachment(ctx context.Context, t AttachmentTransport, vault ID, k *items.RevisionKey, name, mediaType string,
	length uint64, r io.Reader) (*items.AttachmentRef, error) {
	ref, err := k.SealAttachment(name, mediaType, length, r, func(att items.ID, i uint64, ct []byte) error {
		return t.PutChunk(ctx, vault, ID(k.Item()), ID(att), i, ct)
	})
	if err != nil {
		return nil, err
	}
	if err := t.CommitAttachment(ctx, vault, ID(ref.ID), ref.Chunks); err != nil {
		return nil, err
	}
	return ref, nil
}

// DownloadAttachment fetches, verifies and decrypts the attachment ref of the accepted revision rev and writes its
// data to w (AT-10, items.Revision.OpenAttachment). A chunk the server does not serve is ErrMissing (withheld);
// a chunk that fails a check is items.ErrIntegrity. Only a nil result means the whole file arrived.
func DownloadAttachment(ctx context.Context, t AttachmentTransport, vault ID, rev *items.Revision,
	ref *items.AttachmentRef, w io.Writer) error {
	return rev.OpenAttachment(ref, func(i uint64) ([]byte, error) { return fetchChunk(ctx, t, vault, ref, i) }, w)
}

func fetchChunk(ctx context.Context, t AttachmentTransport, vault ID, ref *items.AttachmentRef, i uint64) ([]byte, error) {
	ct, err := t.GetChunk(ctx, vault, ID(ref.ID), i)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: %w", ErrMissing, err)
	}
	return ct, err
}

// attachmentReader reads an attachment chunk by chunk (NewAttachmentReader). It holds the last chunk and the current one.
type attachmentReader struct {
	chunk func(i uint64) ([]byte, error) // fetched and verified
	next  uint64
	last  uint64
	tail  []byte // the last chunk
	data  []byte // what is left of the current chunk
}

// NewAttachmentReader returns the data of the attachment ref of the accepted revision rev as a stream that fetches and
// verifies each chunk when it is needed, with the errors of DownloadAttachment: the source of a copy (04 MV-5). The last
// chunk comes first: it can be empty (AT-2), and nobody who reads ref.Length bytes would notice that it is missing.
func NewAttachmentReader(ctx context.Context, t AttachmentTransport, vault ID, rev *items.Revision,
	ref *items.AttachmentRef) (io.Reader, error) {
	r := &attachmentReader{last: ref.Chunks - 1, chunk: func(i uint64) ([]byte, error) {
		ct, err := fetchChunk(ctx, t, vault, ref, i)
		if err != nil {
			return nil, err
		}
		return rev.OpenChunk(ref, i, ct)
	}}
	var err error
	r.tail, err = r.chunk(r.last)
	return r, err
}

// Read implements io.Reader.
func (r *attachmentReader) Read(p []byte) (int, error) {
	for len(r.data) == 0 { // the last chunk can be empty
		if r.next > r.last {
			return 0, io.EOF
		}
		r.data = r.tail
		if r.next < r.last {
			var err error
			if r.data, err = r.chunk(r.next); err != nil {
				return 0, err
			}
		}
		r.next++
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// History returns the accepted revision of an item and up to depth previous revisions, newest first, verified
// through the revision chain (04 HI-2…HI-5, items.Reader.History). It fetches each previous revision by its triple
// (item, rev − 1, prev) (04 SY-6: the server may hold race losers under the same number), one at a time because
// only the verified revision names the hash of the next. A previous revision the server withholds is ErrMissing,
// returned together with the revisions verified up to there; a tombstone has no history (TR-5). An unknown item is
// ErrNotFound.
func (e *Engine) History(ctx context.Context, vault, item ID, depth int) (*items.Revision, []*items.Revision, error) {
	cur, err := e.Open(vault, item)
	if err != nil {
		return nil, nil, err
	}
	var hist []*items.Revision
	for next := cur; len(hist) < depth; next = hist[len(hist)-1] {
		t, ok := next.Predecessor()
		if !ok {
			break
		}
		prev, err := e.previous(ctx, vault, next, t)
		if err != nil {
			return cur, hist, err
		}
		hist = append(hist, prev)
	}
	return cur, hist, nil
}

// previous fetches and verifies the revision t before next (HI-2).
func (e *Engine) previous(ctx context.Context, vault ID, next *items.Revision, t items.Triple) (*items.Revision, error) {
	got, err := e.cfg.Transport.GetBlobs(ctx, vault, []BlobRef{blobRef(t)})
	if err != nil {
		return nil, err
	}
	blobs := items.BlobMap{}
	for _, b := range got {
		blobs[items.Hash(crypto.Hash(b.Bytes))] = b.Bytes
	}
	revs, err := e.Reader().History(next, 1, blobs)
	if err != nil {
		return nil, classify(err)
	}
	return revs[0], nil
}
