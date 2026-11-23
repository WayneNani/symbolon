package api

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
)

// attachmentServer implements AttachmentService (spec/04 §4.1, AT-6…AT-9). The server stores chunk ciphertexts it
// cannot read and enforces only sizes (protovalidate and the database's padded-class check), order, ownership,
// commit and quota; clients verify every chunk against the authenticated item plaintext (AT-10).
type attachmentServer struct{ vaultServer }

func (a attachmentServer) PutAttachmentChunk(ctx context.Context, req *connect.Request[symbolonv1.PutAttachmentChunkRequest]) (*connect.Response[symbolonv1.PutAttachmentChunkResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := a.vaultAccess(ctx, vault)
	if err == nil {
		err = a.st.PutAttachmentChunk(ctx, id, vault, id16(m.GetItemId()), id16(m.GetAttachmentId()),
			int(m.GetIndex()), m.GetChunk(), a.quota)
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PutAttachmentChunkResponse{}), nil
}

func (a attachmentServer) CommitAttachment(ctx context.Context, req *connect.Request[symbolonv1.CommitAttachmentRequest]) (*connect.Response[symbolonv1.CommitAttachmentResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := a.vaultAccess(ctx, vault)
	if err == nil {
		err = a.st.CommitAttachment(ctx, id, vault, id16(m.GetAttachmentId()), int(m.GetChunks()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.CommitAttachmentResponse{}), nil
}

func (a attachmentServer) GetAttachmentChunk(ctx context.Context, req *connect.Request[symbolonv1.GetAttachmentChunkRequest]) (*connect.Response[symbolonv1.GetAttachmentChunkResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := a.vaultAccess(ctx, vault)
	var chunk []byte
	if err == nil {
		chunk, err = a.st.GetAttachmentChunk(ctx, id, vault, id16(m.GetAttachmentId()), int(m.GetIndex()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.GetAttachmentChunkResponse{Chunk: chunk}), nil
}

// PurgeItem implements VaultService.PurgeItem (spec/04 TR-5).
func (v vaultServer) PurgeItem(ctx context.Context, req *connect.Request[symbolonv1.PurgeItemRequest]) (*connect.Response[symbolonv1.PurgeItemResponse], error) {
	m := req.Msg
	vault := id16(m.GetVaultId())
	id, err := v.vaultAccess(ctx, vault)
	if err == nil {
		err = v.st.PurgeItem(ctx, id, vault, id16(m.GetItemId()), int64Of(m.GetRev()))
	}
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.PurgeItemResponse{}), nil
}
