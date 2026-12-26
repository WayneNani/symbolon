package client_test

import (
	"context"
	"time"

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

func (s fakeRequestLinks) CreateRequestLink(ctx context.Context, r *symbolonv1.CreateRequestLinkRequest) (*symbolonv1.CreateRequestLinkResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.CreateRequestLink(ctx, id(r.GetId()), r.GetTerms(), r.GetBlob(), r.GetVerifier(), r.GetState(),
		r.GetMail()); err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.CreateRequestLinkResponse{}, nil
}

func (s fakeRequestLinks) ListRequestLinks(ctx context.Context, req *symbolonv1.ListRequestLinksRequest) (*symbolonv1.ListRequestLinksResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	list, _ := m.ListRequestLinks(ctx)
	res := &symbolonv1.ListRequestLinksResponse{}
	after := req.GetAfterId()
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
	return res, nil
}

func (s fakeRequestLinks) GetRequestInbox(ctx context.Context, req *symbolonv1.GetRequestInboxRequest) (*symbolonv1.GetRequestInboxResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	state, subs, err := m.RequestInbox(ctx, id(req.GetId()))
	if err != nil {
		return nil, codeOf(err)
	}
	res := &symbolonv1.GetRequestInboxResponse{State: state}
	for _, x := range subs {
		res.Submissions = append(res.Submissions, &symbolonv1.RequestSubmission{Seq: uint32(x.Seq),
			ReceivedAt: timestamppb.New(time.Unix(int64(x.Received), 0)), Enc: x.Enc, Ct: x.Ct})
	}
	return res, nil
}

func (s fakeRequestLinks) DeleteRequestSubmission(ctx context.Context, req *symbolonv1.DeleteRequestSubmissionRequest) (*symbolonv1.DeleteRequestSubmissionResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.DeleteRequestSubmissionResponse{}, codeOf(m.DeleteRequestSubmission(ctx, id(req.GetId()), int(req.GetSeq())))
}

func (s fakeRequestLinks) RevokeRequestLink(ctx context.Context, req *symbolonv1.RevokeRequestLinkRequest) (*symbolonv1.RevokeRequestLinkResponse, error) {
	m, err := s.f.mems(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.RevokeRequestLinkResponse{}, codeOf(m.RevokeRequestLink(ctx, id(req.GetId())))
}

func (s fakeRequestLinks) OpenRequestLink(ctx context.Context, req *symbolonv1.OpenRequestLinkRequest) (*symbolonv1.OpenRequestLinkResponse, error) {
	terms, blob, err := s.f.mem.Session(logs.ID{}).OpenRequestLink(ctx, id(req.GetId()), req.GetAccess(),
		req.GetCode())
	if err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.OpenRequestLinkResponse{Terms: terms, Blob: blob}, nil
}

func (s fakeRequestLinks) SubmitRequestLink(ctx context.Context, r *symbolonv1.SubmitRequestLinkRequest) (*symbolonv1.SubmitRequestLinkResponse, error) {
	if err := s.f.mem.Session(logs.ID{}).SubmitRequestLink(ctx, id(r.GetId()), r.GetAccess(), r.GetCode(), r.GetEnc(),
		r.GetCt()); err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.SubmitRequestLinkResponse{}, nil
}

func (s fakeRequestLinks) SendRequestLinkCode(ctx context.Context, r *symbolonv1.SendRequestLinkCodeRequest) (*symbolonv1.SendRequestLinkCodeResponse, error) {
	return &symbolonv1.SendRequestLinkCodeResponse{}, codeOf(s.f.mem.Session(logs.ID{}).SendRequestLinkCode(ctx, id(r.GetId()), r.GetAccess(), r.GetMailKey()))
}
