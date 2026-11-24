package client

import (
	"context"
	"time"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// Request links (spec/18 §7, RequestLinkService). The client only carries bytes: core/requestlink builds requests,
// opens the stored state and the submissions; nothing the server returns here is trusted beyond the owner's
// overview (states, counts and received times are server claims, RL-12).

const requestLinkPage = 128

// RequestLinkInfo is what the server reports about a request of the own account.
type RequestLinkInfo struct {
	ID             sync.ID
	Created        time.Time
	Expires        time.Time
	MaxSubmissions uint32
	Submissions    uint32
	Pending        uint32
	Failed         uint32
	State          string
	// Email confirmation (spec/18 §10): whether the request has it, codes sent, wrong codes tried.
	Email        bool
	CodesSent    uint32
	CodeFailures uint32
}

// RequestSubmission is one pending submission as the server stores it.
type RequestSubmission struct {
	Seq      uint32
	Received time.Time
	Enc      []byte
	Ct       []byte
}

// requestStates names the server's states; an unknown value is "unknown".
var requestStates = map[symbolonv1.RequestLinkState]string{
	symbolonv1.RequestLinkState_REQUEST_LINK_STATE_ACTIVE:  "active",
	symbolonv1.RequestLinkState_REQUEST_LINK_STATE_USED:    "used",
	symbolonv1.RequestLinkState_REQUEST_LINK_STATE_EXPIRED: "expired",
	symbolonv1.RequestLinkState_REQUEST_LINK_STATE_REVOKED: "revoked",
	symbolonv1.RequestLinkState_REQUEST_LINK_STATE_LOCKED:  "locked",
}

// CreateRequestLink stores a request of the own account (core/requestlink.Request); mail is the sealed address of a
// request with email, nil otherwise (as CreateShareLink).
func (s *Session) CreateRequestLink(ctx context.Context, id sync.ID, terms, blob, verifier, state, mail []byte) error {
	_, err := unary(ctx, s, s.svc.reqs.CreateRequestLink, &symbolonv1.CreateRequestLinkRequest{Id: id[:], Terms: terms,
		Blob: blob, Verifier: verifier, State: state, Mail: mail})
	return err
}

// ListRequestLinks returns every request of the own account the server still lists, page by page.
func (s *Session) ListRequestLinks(ctx context.Context) ([]RequestLinkInfo, error) {
	var out []RequestLinkInfo
	var after []byte
	for {
		res, err := unary(ctx, s, s.svc.reqs.ListRequestLinks, &symbolonv1.ListRequestLinksRequest{AfterId: after,
			PageSize: requestLinkPage})
		if err != nil {
			return nil, err
		}
		next := after
		for _, l := range res.GetLinks() {
			id, err := toID(l.GetId())
			if err != nil {
				return nil, err
			}
			state, ok := requestStates[l.GetState()]
			if !ok {
				state = "unknown"
			}
			out = append(out, RequestLinkInfo{ID: id, Created: l.GetCreatedAt().AsTime(), Expires: l.GetExpiresAt().AsTime(),
				MaxSubmissions: l.GetMaxSubmissions(), Submissions: l.GetSubmissions(), Pending: l.GetPending(),
				Failed: l.GetFailedAttempts(), State: state, Email: l.GetEmail(), CodesSent: l.GetCodesSent(),
				CodeFailures: l.GetCodeFailures()})
			next = l.GetId()
		}
		again, err := more(res.GetHasMore(), len(res.GetLinks()), string(next) > string(after))
		if err != nil {
			return nil, err
		}
		if !again {
			return out, nil
		}
		after = next
	}
}

// RequestInbox returns the stored state of a request of the own account and its pending submissions, for
// core/requestlink.OpenState and Inbox.Open.
func (s *Session) RequestInbox(ctx context.Context, id sync.ID) ([]byte, []RequestSubmission, error) {
	res, err := unary(ctx, s, s.svc.reqs.GetRequestInbox, &symbolonv1.GetRequestInboxRequest{Id: id[:]})
	if err != nil {
		return nil, nil, err
	}
	subs := make([]RequestSubmission, 0, len(res.GetSubmissions()))
	for _, x := range res.GetSubmissions() {
		subs = append(subs, RequestSubmission{Seq: x.GetSeq(), Received: x.GetReceivedAt().AsTime(), Enc: x.GetEnc(),
			Ct: x.GetCt()})
	}
	return res.GetState(), subs, nil
}

// DeleteRequestSubmission removes one pending submission (after import or discard).
func (s *Session) DeleteRequestSubmission(ctx context.Context, id sync.ID, seq uint32) error {
	_, err := unary(ctx, s, s.svc.reqs.DeleteRequestSubmission, &symbolonv1.DeleteRequestSubmissionRequest{Id: id[:],
		Seq: seq})
	return err
}

// RevokeRequestLink ends a request of the own account at the server (spec/18 RL-14).
func (s *Session) RevokeRequestLink(ctx context.Context, id sync.ID) error {
	_, err := unary(ctx, s, s.svc.reqs.RevokeRequestLink, &symbolonv1.RevokeRequestLinkRequest{Id: id[:]})
	return err
}

// OpenRequestLink is the submitter's fetch (works without a session, Client.Anonymous): terms and sealed form for
// core/requestlink.Submitter.Open. code is the mailed code of a request with email ("" otherwise). A wrong access
// secret is sync.ErrForbidden, a request that is gone sync.ErrNotFound, a missing or wrong code ErrUnauthenticated.
func (s *Session) OpenRequestLink(ctx context.Context, id sync.ID, access []byte, code string) (terms, blob []byte, err error) {
	res, err := unary(ctx, s, s.svc.reqs.OpenRequestLink, &symbolonv1.OpenRequestLinkRequest{Id: id[:], Access: access,
		Code: code})
	if err != nil {
		return nil, nil, err
	}
	return res.GetTerms(), res.GetBlob(), nil
}

// SubmitRequestLink sends one submission (works without a session); code as for OpenRequestLink.
func (s *Session) SubmitRequestLink(ctx context.Context, id sync.ID, access []byte, code string, enc, ct []byte) error {
	_, err := unary(ctx, s, s.svc.reqs.SubmitRequestLink, &symbolonv1.SubmitRequestLinkRequest{Id: id[:], Access: access,
		Code: code, Enc: enc, Ct: ct})
	return err
}

// SendRequestLinkCode asks the server to mail a code to the sealed address of a request with email (spec/18 MC-5).
func (s *Session) SendRequestLinkCode(ctx context.Context, id sync.ID, access, mailKey []byte) error {
	_, err := unary(ctx, s, s.svc.reqs.SendRequestLinkCode, &symbolonv1.SendRequestLinkCodeRequest{Id: id[:],
		Access: access, MailKey: mailKey})
	return err
}
