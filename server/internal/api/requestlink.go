package api

import (
	"bytes"
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/requestlink"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// requestLinkServer implements RequestLinkService (spec/18 §7). The server cannot read a request or a submission:
// it parses the terms to enforce the expiry and submission limit the submitter will see, stores terms, sealed form,
// verifier, the requester's wrapped state and the submissions, and compares the hash of the access secret on the
// public calls. It never logs ids, access secrets, states or ciphertexts (RL-16).
type requestLinkServer struct{ *server }

// The anonymous calls of the submitter page: they share the per-address limit of OpenShareLink (RL-15) and are the
// only connect-src of the page's CSP (RL-18; the code request only with email confirmation on, MC-16).
const (
	OpenRequestLinkProcedure     = symbolonv1connect.RequestLinkServiceOpenRequestLinkProcedure
	SubmitRequestLinkProcedure   = symbolonv1connect.RequestLinkServiceSubmitRequestLinkProcedure
	SendRequestLinkCodeProcedure = symbolonv1connect.RequestLinkServiceSendRequestLinkCodeProcedure
)

var errRequestTerms = connect.NewError(connect.CodeInvalidArgument, errors.New("invalid request terms"))

func (s requestLinkServer) CreateRequestLink(ctx context.Context, m *symbolonv1.CreateRequestLinkRequest) (*symbolonv1.CreateRequestLinkResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	terms, err := requestlink.ParseTerms(m.GetTerms())
	if err != nil {
		return nil, errRequestTerms
	}
	if !bytes.Equal(terms.ID, m.GetId()) {
		return nil, errRequestTerms
	}
	// Bounds the expiry before it becomes a time (no overflow); the database checks it against its own clock.
	if terms.Expires > uint64(time.Now().Add(requestlink.MaxLifetime*time.Second+clockSkew).Unix()) { //nolint:gosec // G115: the current time is positive
		return nil, errRequestTerms
	}
	mail, err := s.linkMail(m.GetMail())
	if err != nil {
		return nil, err
	}
	err = s.st.CreateRequestLink(ctx, id, store.NewRequestLink{ID: id16(m.GetId()), Terms: m.GetTerms(),
		Blob: m.GetBlob(), Verifier: m.GetVerifier(), State: m.GetState(),
		Expires: time.Unix(int64(terms.Expires), 0), MaxSubmissions: int(terms.MaxSubmissions), Mail: mail}) //nolint:gosec // G115: bounded above
	return &symbolonv1.CreateRequestLinkResponse{}, err
}

var requestStates = map[string]symbolonv1.RequestLinkState{
	store.RequestActive:  symbolonv1.RequestLinkState_REQUEST_LINK_STATE_ACTIVE,
	store.RequestUsed:    symbolonv1.RequestLinkState_REQUEST_LINK_STATE_USED,
	store.RequestExpired: symbolonv1.RequestLinkState_REQUEST_LINK_STATE_EXPIRED,
	store.RequestRevoked: symbolonv1.RequestLinkState_REQUEST_LINK_STATE_REVOKED,
	store.RequestLocked:  symbolonv1.RequestLinkState_REQUEST_LINK_STATE_LOCKED,
}

func (s requestLinkServer) ListRequestLinks(ctx context.Context, req *symbolonv1.ListRequestLinksRequest) (*symbolonv1.ListRequestLinksResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	links, more, err := s.st.ListRequestLinks(ctx, id, id16(req.GetAfterId()), pageSize(req.GetPageSize(), 64))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.ListRequestLinksResponse{HasMore: more}
	for _, l := range links {
		res.Links = append(res.Links, &symbolonv1.RequestLink{Id: l.ID[:], CreatedAt: ts(l.Created),
			ExpiresAt: ts(l.Expires), MaxSubmissions: uint32(l.MaxSubmissions), Submissions: uint32(l.Submissions), //nolint:gosec // G115: 0…10 (database check)
			Pending: uint32(l.Pending), FailedAttempts: uint32(l.Failed), State: requestStates[l.State], //nolint:gosec // G115: 0…10 (database check)
			Email: l.Email, CodesSent: uint32(l.CodesSent), CodeFailures: uint32(l.CodeFailures)}) //nolint:gosec // G115: 0…10 (database check)
	}
	return res, nil
}

func (s requestLinkServer) GetRequestInbox(ctx context.Context, req *symbolonv1.GetRequestInboxRequest) (*symbolonv1.GetRequestInboxResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	state, subs, err := s.st.RequestInbox(ctx, id, id16(req.GetId()))
	if err != nil {
		return nil, err
	}
	res := &symbolonv1.GetRequestInboxResponse{State: state}
	for _, x := range subs {
		res.Submissions = append(res.Submissions, &symbolonv1.RequestSubmission{Seq: uint32(x.Seq), //nolint:gosec // G115: 1…10 (database check)
			ReceivedAt: ts(x.Received), Enc: x.Enc, Ct: x.Ct})
	}
	return res, nil
}

func (s requestLinkServer) DeleteRequestSubmission(ctx context.Context, req *symbolonv1.DeleteRequestSubmissionRequest) (*symbolonv1.DeleteRequestSubmissionResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.DeleteRequestSubmissionResponse{}, s.st.DeleteRequestSubmission(ctx, id, id16(req.GetId()), int(req.GetSeq()))
}

func (s requestLinkServer) RevokeRequestLink(ctx context.Context, req *symbolonv1.RevokeRequestLinkRequest) (*symbolonv1.RevokeRequestLinkResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.RevokeRequestLinkResponse{}, s.st.RevokeRequestLink(ctx, id, id16(req.GetId()))
}

func (s requestLinkServer) OpenRequestLink(ctx context.Context, req *symbolonv1.OpenRequestLinkRequest) (*symbolonv1.OpenRequestLinkResponse, error) {
	v := requestlink.Verifier(req.GetAccess())
	link := id16(req.GetId())
	terms, blob, err := s.st.OpenRequestLink(ctx, link, v[:], codeHash(link, req.GetCode()))
	if err != nil {
		return nil, publicLinkError(err)
	}
	return &symbolonv1.OpenRequestLinkResponse{Terms: terms, Blob: blob}, nil
}

func (s requestLinkServer) SubmitRequestLink(ctx context.Context, m *symbolonv1.SubmitRequestLinkRequest) (*symbolonv1.SubmitRequestLinkResponse, error) {
	v := requestlink.Verifier(m.GetAccess())
	link := id16(m.GetId())
	return &symbolonv1.SubmitRequestLinkResponse{}, publicLinkError(s.st.SubmitRequestLink(ctx, link, v[:], codeHash(link, m.GetCode()), m.GetEnc(), m.GetCt()))
}

func (s requestLinkServer) SendRequestLinkCode(ctx context.Context, req *symbolonv1.SendRequestLinkCodeRequest) (*symbolonv1.SendRequestLinkCodeResponse, error) {
	if !s.mail {
		return nil, errNoMailConfirm
	}
	v := requestlink.Verifier(req.GetAccess())
	link := id16(req.GetId())
	code := mailconfirm.NewCode()
	h := mailconfirm.CodeHash(link, code)
	return &symbolonv1.SendRequestLinkCodeResponse{}, publicLinkError(s.st.SendRequestLinkCode(ctx, link, v[:], req.GetMailKey(), code, h[:]))
}
