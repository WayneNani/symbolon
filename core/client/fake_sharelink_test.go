package client_test

import (
	"context"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/logs"
)

// fakeShareLinks serves ShareLinkService over memserver (pages of f.page elements).
type fakeShareLinks struct{ f *fake }

var _ symbolonv1connect.ShareLinkServiceHandler = fakeShareLinks{}

var fakeShareStates = map[string]symbolonv1.ShareLinkState{
	"active": symbolonv1.ShareLinkState_SHARE_LINK_STATE_ACTIVE, "consumed": symbolonv1.ShareLinkState_SHARE_LINK_STATE_CONSUMED,
	"expired": symbolonv1.ShareLinkState_SHARE_LINK_STATE_EXPIRED, "revoked": symbolonv1.ShareLinkState_SHARE_LINK_STATE_REVOKED,
	"locked": symbolonv1.ShareLinkState_SHARE_LINK_STATE_LOCKED,
}

func (s fakeShareLinks) CreateShareLink(ctx context.Context, req *connect.Request[symbolonv1.CreateShareLinkRequest]) (*connect.Response[symbolonv1.CreateShareLinkResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.CreateShareLink(ctx, id(req.Msg.GetId()), req.Msg.GetMeta(), req.Msg.GetBlob(), req.Msg.GetVerifier(),
		req.Msg.GetMail()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CreateShareLinkResponse{}), nil
}

func (s fakeShareLinks) ListShareLinks(ctx context.Context, req *connect.Request[symbolonv1.ListShareLinksRequest]) (*connect.Response[symbolonv1.ListShareLinksResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListShareLinks(ctx)
	res := &symbolonv1.ListShareLinksResponse{}
	after := req.Msg.GetAfterId()
	for _, l := range list {
		if len(after) > 0 && string(l.ID[:]) <= string(after) {
			continue
		}
		if len(res.Links) == s.f.pageSize() {
			res.HasMore = true
			break
		}
		var views []*timestamppb.Timestamp
		for _, v := range l.Views {
			views = append(views, timestamppb.New(time.Unix(int64(v), 0)))
		}
		res.Links = append(res.Links, &symbolonv1.ShareLink{Id: append([]byte(nil), l.ID[:]...),
			CreatedAt: timestamppb.New(time.Unix(int64(l.Created), 0)), ExpiresAt: timestamppb.New(time.Unix(int64(l.Expires), 0)),
			MaxViews: uint32(l.MaxViews), ViewedAt: views, FailedAttempts: uint32(l.Failed), State: fakeShareStates[l.State],
			Email: l.Email, CodesSent: uint32(l.CodesSent), CodeFailures: uint32(l.CodeFailures)})
	}
	return connect.NewResponse(res), nil
}

func (s fakeShareLinks) RevokeShareLink(ctx context.Context, req *connect.Request[symbolonv1.RevokeShareLinkRequest]) (*connect.Response[symbolonv1.RevokeShareLinkResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.RevokeShareLink(ctx, id(req.Msg.GetId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.RevokeShareLinkResponse{}), nil
}

func (s fakeShareLinks) OpenShareLink(ctx context.Context, req *connect.Request[symbolonv1.OpenShareLinkRequest]) (*connect.Response[symbolonv1.OpenShareLinkResponse], error) {
	meta, blob, err := s.f.mem.Session(logs.ID{}).OpenShareLink(ctx, id(req.Msg.GetId()), req.Msg.GetAccess(),
		req.Msg.GetCode())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.OpenShareLinkResponse{Meta: meta, Blob: blob}), nil
}

func (s fakeShareLinks) SendShareLinkCode(ctx context.Context, req *connect.Request[symbolonv1.SendShareLinkCodeRequest]) (*connect.Response[symbolonv1.SendShareLinkCodeResponse], error) {
	r := req.Msg
	if err := s.f.mem.Session(logs.ID{}).SendShareLinkCode(ctx, id(r.GetId()), r.GetAccess(), r.GetMailKey()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.SendShareLinkCodeResponse{}), nil
}
