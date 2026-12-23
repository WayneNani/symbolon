package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Attachments and purge (spec/04 §4.1, §5 TR-5; migration 00008). The store never sees plaintext: it keeps chunk
// ciphertexts, enforces order, ownership, sizes and quota, and the definer functions are the only way to the rows.

// Quota bounds the bytes stored in one vault and by one account, separately for attachments (chunk ciphertexts,
// uncommitted included, AT-8) and for item revisions (IQ-1).
type Quota struct {
	Vault   int64
	Account int64
}

// Default attachment quotas (AT-8): 2 GiB per vault, 8 GiB per account.
const (
	DefaultVaultQuota   = 2 << 30
	DefaultAccountQuota = 8 << 30
)

// Default quotas of item revisions (IQ-1): 1 GiB per vault, 4 GiB per account.
const (
	DefaultItemVaultQuota   = 1 << 30
	DefaultItemAccountQuota = 4 << 30
)

// PutAttachmentChunk stores chunk index of attachment att of vault for item (AT-7). No write access or another
// uploader is ErrForbidden, an index written before ErrConflict, an index that does not continue the upload
// ErrSequence, a committed attachment or another item ErrInvalid, a full quota ErrRateLimited.
func (s *Store) PutAttachmentChunk(ctx context.Context, id Identity, vault, item, att ID, index int, chunk []byte,
	q Quota) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.put_attachment_chunk($1, $2, $3, $4, $5, $6, $7)",
			uid(vault), uid(item), uid(att), index, chunk, q.Vault, q.Account)
		return err
	})
}

// CommitAttachment ends the caller's upload of att with chunks chunks (AT-7): an upload of someone else or none is
// ErrNotFound, another count ErrSequence (ErrConflict once committed), a short chunk before the last ErrInvalid.
func (s *Store) CommitAttachment(ctx context.Context, id Identity, vault, att ID, chunks int) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.commit_attachment($1, $2, $3)", uid(vault), uid(att), chunks)
		return err
	})
}

// GetAttachmentChunk returns chunk index of a committed attachment through the audited fetch function; a missing,
// uncommitted or hidden chunk is ErrNotFound.
func (s *Store) GetAttachmentChunk(ctx context.Context, id Identity, vault, att ID, index int) (chunk []byte, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select chunk from app.fetch_attachment_chunk($1, $2, $3)", uid(vault), uid(att), index).
			Scan(&chunk)
	})
	return chunk, err
}

// PurgeItem deletes the revisions of item below rev and the item's attachments (TR-5). No write access is
// ErrForbidden, an unknown item ErrNotFound, a rev that is not the newest ErrSequence.
func (s *Store) PurgeItem(ctx context.Context, id Identity, vault, item ID, rev int64) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.purge_item($1, $2, $3)", uid(vault), uid(item), rev)
		return err
	})
}

// PurgeAttachments deletes at most 100 uploads not committed within 24 hours and returns their number.
func (s *Store) PurgeAttachments(ctx context.Context) (n int, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.purge_attachments()").Scan(&n)
	})
	return n, err
}
