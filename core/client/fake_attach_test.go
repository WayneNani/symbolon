package client_test

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
)

// fakeAttachments serves AttachmentService over memserver.
type fakeAttachments struct{ f *fake }

var _ symbolonv1connect.AttachmentServiceHandler = fakeAttachments{}

func (s fakeAttachments) PutAttachmentChunk(ctx context.Context, r *symbolonv1.PutAttachmentChunkRequest) (*symbolonv1.PutAttachmentChunkResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.PutAttachmentChunkResponse{}, codeOf(m.PutChunk(ctx, id(r.GetVaultId()), id(r.GetItemId()), id(r.GetAttachmentId()), uint64(r.GetIndex()), r.GetChunk()))
}

func (s fakeAttachments) CommitAttachment(ctx context.Context, r *symbolonv1.CommitAttachmentRequest) (*symbolonv1.CommitAttachmentResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.CommitAttachmentResponse{}, codeOf(m.CommitAttachment(ctx, id(r.GetVaultId()), id(r.GetAttachmentId()), uint64(r.GetChunks())))
}

func (s fakeAttachments) GetAttachmentChunk(ctx context.Context, r *symbolonv1.GetAttachmentChunkRequest) (*symbolonv1.GetAttachmentChunkResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	chunk, err := m.GetChunk(ctx, id(r.GetVaultId()), id(r.GetAttachmentId()), uint64(r.GetIndex()))
	if err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.GetAttachmentChunkResponse{Chunk: chunk}, nil
}

// PurgeItem serves VaultService.PurgeItem.
func (f *fake) PurgeItem(ctx context.Context, req *symbolonv1.PurgeItemRequest) (*symbolonv1.PurgeItemResponse, error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req
	if err := m.PurgeItem(ctx, id(r.GetVaultId()), id(r.GetItemId()), r.GetRev()); err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.PurgeItemResponse{}, nil
}
