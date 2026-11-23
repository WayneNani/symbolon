package client

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// Attachments and purge (spec/04 §4.1, TR-5; AttachmentService, VaultService.PurgeItem). The client carries
// ciphertexts only; core/items seals and verifies every chunk.

// Limits of AttachmentService: chunk ciphertexts of 4 KiB + 72 to 1 MiB + 72 bytes, at most 4096 chunks.
const (
	maxChunk   = 1<<20 + 72
	maxChunkNo = 4096
)

var _ sync.AttachmentTransport = (*Session)(nil)

// PutChunk implements sync.AttachmentTransport.
func (s *Session) PutChunk(ctx context.Context, vault, item, att sync.ID, index uint64, chunk []byte) error {
	if err := checkSize(chunk, maxChunk); err != nil {
		return err
	}
	if index >= maxChunkNo {
		return sync.ErrInvalid
	}
	_, err := unary(ctx, s, s.svc.attach.PutAttachmentChunk, &symbolonv1.PutAttachmentChunkRequest{VaultId: vault[:],
		ItemId: item[:], AttachmentId: att[:], Index: uint32(index), Chunk: chunk}) //nolint:gosec // G115: below 4096
	return err
}

// CommitAttachment implements sync.AttachmentTransport.
func (s *Session) CommitAttachment(ctx context.Context, vault, att sync.ID, chunks uint64) error {
	if chunks > maxChunkNo {
		return sync.ErrInvalid
	}
	_, err := unary(ctx, s, s.svc.attach.CommitAttachment, &symbolonv1.CommitAttachmentRequest{VaultId: vault[:],
		AttachmentId: att[:], Chunks: uint32(chunks)}) //nolint:gosec // G115: at most 4096
	return err
}

// GetChunk implements sync.AttachmentTransport. A chunk larger than the limit is ErrProtocol.
func (s *Session) GetChunk(ctx context.Context, vault, att sync.ID, index uint64) ([]byte, error) {
	if index >= maxChunkNo {
		return nil, sync.ErrInvalid
	}
	res, err := unary(ctx, s, s.svc.attach.GetAttachmentChunk, &symbolonv1.GetAttachmentChunkRequest{VaultId: vault[:],
		AttachmentId: att[:], Index: uint32(index)}) //nolint:gosec // G115: below 4096
	if err != nil {
		return nil, err
	}
	if len(res.GetChunk()) > maxChunk {
		return nil, ErrProtocol
	}
	return res.GetChunk(), nil
}

// PurgeItem implements sync.AttachmentTransport.
func (s *Session) PurgeItem(ctx context.Context, vault, item sync.ID, rev uint64) error {
	_, err := unary(ctx, s, s.svc.vault.PurgeItem, &symbolonv1.PurgeItemRequest{VaultId: vault[:], ItemId: item[:],
		Rev: rev})
	return err
}
