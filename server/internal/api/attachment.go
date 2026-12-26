package api

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
)

// attachmentServer implements AttachmentService (spec/04 §4.1, AT-6…AT-9). The server stores chunk ciphertexts it
// cannot read and enforces only sizes (protovalidate and the database's padded-class check), order, ownership,
// commit and quota; clients verify every chunk against the authenticated item plaintext (AT-10).
type attachmentServer struct{ vaultServer }

func (a attachmentServer) PutAttachmentChunk(ctx context.Context, m *symbolonv1.PutAttachmentChunkRequest) (*symbolonv1.PutAttachmentChunkResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := a.vaultAccess(ctx, vault)
	if err == nil {
		err = a.st.PutAttachmentChunk(ctx, id, vault, id16(m.GetItemId()), id16(m.GetAttachmentId()),
			int(m.GetIndex()), m.GetChunk(), a.quota)
	}
	return &symbolonv1.PutAttachmentChunkResponse{}, err
}

func (a attachmentServer) CommitAttachment(ctx context.Context, m *symbolonv1.CommitAttachmentRequest) (*symbolonv1.CommitAttachmentResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := a.vaultAccess(ctx, vault)
	if err == nil {
		err = a.st.CommitAttachment(ctx, id, vault, id16(m.GetAttachmentId()), int(m.GetChunks()))
	}
	return &symbolonv1.CommitAttachmentResponse{}, err
}

func (a attachmentServer) GetAttachmentChunk(ctx context.Context, m *symbolonv1.GetAttachmentChunkRequest) (*symbolonv1.GetAttachmentChunkResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := a.vaultAccess(ctx, vault)
	var chunk []byte
	if err == nil {
		chunk, err = a.st.GetAttachmentChunk(ctx, id, vault, id16(m.GetAttachmentId()), int(m.GetIndex()))
	}
	return &symbolonv1.GetAttachmentChunkResponse{Chunk: chunk}, err
}

// PurgeItem implements VaultService.PurgeItem (spec/04 TR-5).
func (v vaultServer) PurgeItem(ctx context.Context, m *symbolonv1.PurgeItemRequest) (*symbolonv1.PurgeItemResponse, error) {
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		err = v.st.PurgeItem(ctx, id, vault, id16(m.GetItemId()), int64Of(m.GetRev()))
	}
	return &symbolonv1.PurgeItemResponse{}, err
}
