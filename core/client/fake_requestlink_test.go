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

// fakeRequestLinks serves RequestLinkService over memserver (pages of f.page elements).
type fakeRequestLinks struct{ f *fake }

var _ symbolonv1connect.RequestLinkServiceHandler = fakeRequestLinks{}

var fakeRequestStates = map[string]symbolonv1.RequestLinkState{
	"active": symbolonv1.RequestLinkState_REQUEST_LINK_STATE_ACTIVE, "used": symbolonv1.RequestLinkState_REQUEST_LINK_STATE_USED,
	"expired": symbolonv1.RequestLinkState_REQUEST_LINK_STATE_EXPIRED, "revoked": symbolonv1.RequestLinkState_REQUEST_LINK_STATE_REVOKED,
	"locked": symbolonv1.RequestLinkState_REQUEST_LINK_STATE_LOCKED,
}

func (s fakeRequestLinks) CreateRequestLink(ctx context.Context, req *connect.Request[symbolonv1.CreateRequestLinkRequest]) (*connect.Response[symbolonv1.CreateRequestLinkResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	r := req.Msg
	if err := m.CreateRequestLink(ctx, id(r.GetId()), r.GetTerms(), r.GetBlob(), r.GetVerifier(), r.GetState(),
		r.GetMail()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.CreateRequestLinkResponse{}), nil
}

func (s fakeRequestLinks) ListRequestLinks(ctx context.Context, req *connect.Request[symbolonv1.ListRequestLinksRequest]) (*connect.Response[symbolonv1.ListRequestLinksResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListRequestLinks(ctx)
	res := &symbolonv1.ListRequestLinksResponse{}
	after := req.Msg.GetAfterId()
	for _, l := range list {
		if len(after) > 0 && string(l.ID[:]) <= string(after) {
			continue
		}
		if len(res.Links) == s.f.pageSize() {
			res.HasMore = true
			break
		}
		res.Links = append(res.Links, &symbolonv1.RequestLink{Id: append([]byte(nil), l.ID[:]...),
			CreatedAt: timestamppb.New(time.Unix(int64(l.Created), 0)), ExpiresAt: timestamppb.New(time.Unix(int64(l.Expires), 0)),
			MaxSubmissions: uint32(l.MaxSubmissions), Submissions: uint32(l.Submissions), Pending: uint32(l.Pending),
			FailedAttempts: uint32(l.Failed), State: fakeRequestStates[l.State], Email: l.Email,
			CodesSent: uint32(l.CodesSent), CodeFailures: uint32(l.CodeFailures)})
	}
	return connect.NewResponse(res), nil
}

func (s fakeRequestLinks) GetRequestInbox(ctx context.Context, req *connect.Request[symbolonv1.GetRequestInboxRequest]) (*connect.Response[symbolonv1.GetRequestInboxResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	state, subs, err := m.RequestInbox(ctx, id(req.Msg.GetId()))
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.GetRequestInboxResponse{State: state}
	for _, x := range subs {
		res.Submissions = append(res.Submissions, &symbolonv1.RequestSubmission{Seq: uint32(x.Seq),
			ReceivedAt: timestamppb.New(time.Unix(int64(x.Received), 0)), Enc: x.Enc, Ct: x.Ct})
	}
	return connect.NewResponse(res), nil
}

func (s fakeRequestLinks) DeleteRequestSubmission(ctx context.Context, req *connect.Request[symbolonv1.DeleteRequestSubmissionRequest]) (*connect.Response[symbolonv1.DeleteRequestSubmissionResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.DeleteRequestSubmission(ctx, id(req.Msg.GetId()), int(req.Msg.GetSeq())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.DeleteRequestSubmissionResponse{}), nil
}

func (s fakeRequestLinks) RevokeRequestLink(ctx context.Context, req *connect.Request[symbolonv1.RevokeRequestLinkRequest]) (*connect.Response[symbolonv1.RevokeRequestLinkResponse], error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.RevokeRequestLink(ctx, id(req.Msg.GetId())); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.RevokeRequestLinkResponse{}), nil
}

func (s fakeRequestLinks) OpenRequestLink(ctx context.Context, req *connect.Request[symbolonv1.OpenRequestLinkRequest]) (*connect.Response[symbolonv1.OpenRequestLinkResponse], error) {
	terms, blob, err := s.f.mem.Session(logs.ID{}).OpenRequestLink(ctx, id(req.Msg.GetId()), req.Msg.GetAccess(),
		req.Msg.GetCode())
	if err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.OpenRequestLinkResponse{Terms: terms, Blob: blob}), nil
}

func (s fakeRequestLinks) SubmitRequestLink(ctx context.Context, req *connect.Request[symbolonv1.SubmitRequestLinkRequest]) (*connect.Response[symbolonv1.SubmitRequestLinkResponse], error) {
	r := req.Msg
	if err := s.f.mem.Session(logs.ID{}).SubmitRequestLink(ctx, id(r.GetId()), r.GetAccess(), r.GetCode(), r.GetEnc(),
		r.GetCt()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.SubmitRequestLinkResponse{}), nil
}

func (s fakeRequestLinks) SendRequestLinkCode(ctx context.Context, req *connect.Request[symbolonv1.SendRequestLinkCodeRequest]) (*connect.Response[symbolonv1.SendRequestLinkCodeResponse], error) {
	r := req.Msg
	if err := s.f.mem.Session(logs.ID{}).SendRequestLinkCode(ctx, id(r.GetId()), r.GetAccess(), r.GetMailKey()); err != nil {
		return nil, codeOf(err)
	}
	return connect.NewResponse(&symbolonv1.SendRequestLinkCodeResponse{}), nil
}
