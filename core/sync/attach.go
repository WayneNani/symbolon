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
// of this package; a quota that is full is ErrRateLimited.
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
	return rev.OpenAttachment(ref, func(i uint64) ([]byte, error) {
		ct, err := t.GetChunk(ctx, vault, ID(ref.ID), i)
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%w: %w", ErrMissing, err)
		}
		return ct, err
	}, w)
}

// History returns the accepted revision of an item and up to depth previous revisions, newest first, verified
// through the revision chain (04 HI-2…HI-5, items.Reader.History). It fetches the revisions by number from the
// server. A previous revision the server withholds is ErrMissing, returned together with the revisions verified up
// to there; a tombstone has no history (TR-5). An unknown item is ErrNotFound.
func (e *Engine) History(ctx context.Context, vault, item ID, depth int) (*items.Revision, []*items.Revision, error) {
	cur, err := e.Open(vault, item)
	if err != nil {
		return nil, nil, err
	}
	if cur.IsTombstone() {
		return cur, nil, nil
	}
	refs := historyRefs(item, cur.Header.Rev, depth)
	if len(refs) == 0 {
		return cur, nil, nil
	}
	got, err := e.cfg.Transport.GetBlobs(ctx, vault, refs)
	if err != nil {
		return cur, nil, err
	}
	blobs := items.BlobMap{}
	for _, b := range got {
		blobs[items.Hash(crypto.Hash(b.Bytes))] = b.Bytes
	}
	hist, err := e.Reader().History(cur, depth, blobs)
	return cur, hist, classify(err)
}

// historyRefs names revisions rev − 1 down to max(0, rev − depth) of item.
func historyRefs(item ID, rev uint64, depth int) []BlobRef {
	var out []BlobRef
	for r := rev; r > 0; r-- {
		if len(out) >= depth {
			break
		}
		out = append(out, BlobRef{Item: item, Rev: r - 1})
	}
	return out
}
