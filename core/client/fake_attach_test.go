package client_test

import (
	"context"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
)

// fakeAttachments serves AttachmentService over memserver.
type fakeAttachments struct{ f *fake }

var _ symbolonv1connect.AttachmentServiceHandler = fakeAttachments{}

func (s fakeAttachments) PutAttachmentChunk(ctx context.Context, req *connect.Request[symbolonv1.PutAttachmentChunkRequest]) (*connect.Response[symbolonv1.PutAttachmentChunkResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	if err := m.PutChunk(ctx, id(r.GetVaultId()), id(r.GetItemId()), id(r.GetAttachmentId()), uint64(r.GetIndex()), r.GetChunk()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PutAttachmentChunkResponse{}), nil
}

func (s fakeAttachments) CommitAttachment(ctx context.Context, req *connect.Request[symbolonv1.CommitAttachmentRequest]) (*connect.Response[symbolonv1.CommitAttachmentResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	if err := m.CommitAttachment(ctx, id(r.GetVaultId()), id(r.GetAttachmentId()), uint64(r.GetChunks())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CommitAttachmentResponse{}), nil
}

func (s fakeAttachments) GetAttachmentChunk(ctx context.Context, req *connect.Request[symbolonv1.GetAttachmentChunkRequest]) (*connect.Response[symbolonv1.GetAttachmentChunkResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	chunk, err := m.GetChunk(ctx, id(r.GetVaultId()), id(r.GetAttachmentId()), uint64(r.GetIndex()))
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.GetAttachmentChunkResponse{Chunk: chunk}), nil
}

// PurgeItem serves VaultService.PurgeItem.
func (f *fake) PurgeItem(ctx context.Context, req *connect.Request[symbolonv1.PurgeItemRequest]) (*connect.Response[symbolonv1.PurgeItemResponse], error) {
	m, err := f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	if err := m.PurgeItem(ctx, id(r.GetVaultId()), id(r.GetItemId()), r.GetRev()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.PurgeItemResponse{}), nil
}
