package api

import (
	"bytes"
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/mailconfirm"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// shareLinkServer implements ShareLinkService (spec/08 §5). The server cannot open a share: it parses the meta to
// enforce the expiry and view limit the recipient will see, stores meta, ciphertext and verifier, and compares the
// hash of the access secret on open. It never logs ids, access secrets or ciphertexts (SL-16).
type shareLinkServer struct{ *server }

// The anonymous calls of the recipient page: they get their own rate limit (SL-15) and are the only connect-src of
// the page's CSP (SL-18; the code request only with email confirmation on, MC-16).
const (
	OpenShareLinkProcedure     = symbolonv1connect.ShareLinkServiceOpenShareLinkProcedure
	SendShareLinkCodeProcedure = symbolonv1connect.ShareLinkServiceSendShareLinkCodeProcedure
)

// clockSkew is how far a sender's expiry may lie beyond MaxLifetime from the server's clock.
const clockSkew = time.Hour

var errShareMeta = connect.NewError(connect.CodeInvalidArgument, errors.New("invalid share meta"))

func (s shareLinkServer) CreateShareLink(ctx context.Context, req *connect.Request[symbolonv1.CreateShareLinkRequest]) (*connect.Response[symbolonv1.CreateShareLinkResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	m := req.Msg
	meta, err := sharelink.ParseMeta(m.GetMeta())
	if err != nil {
		return nil, errShareMeta
	}
	if !bytes.Equal(meta.ID, m.GetId()) {
		return nil, errShareMeta
	}
	// Bounds the expiry before it becomes a time (no overflow); the database checks it against its own clock.
	if meta.Expires > uint64(time.Now().Add(sharelink.MaxLifetime*time.Second+clockSkew).Unix()) { //nolint:gosec // G115: the current time is positive
		return nil, errShareMeta
	}
	mail, err := s.linkMail(m.GetMail())
	if err != nil {
		return nil, err
	}
	err = s.st.CreateShareLink(ctx, id, store.NewShareLink{ID: id16(m.GetId()), Meta: m.GetMeta(), Blob: m.GetBlob(),
		Verifier: m.GetVerifier(), Expires: time.Unix(int64(meta.Expires), 0), MaxViews: int(meta.MaxViews), //nolint:gosec // G115: bounded above
		Mail: mail})
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.CreateShareLinkResponse{}), nil
}

var shareStates = map[string]symbolonv1.ShareLinkState{
	store.ShareActive:   symbolonv1.ShareLinkState_SHARE_LINK_STATE_ACTIVE,
	store.ShareConsumed: symbolonv1.ShareLinkState_SHARE_LINK_STATE_CONSUMED,
	store.ShareExpired:  symbolonv1.ShareLinkState_SHARE_LINK_STATE_EXPIRED,
	store.ShareRevoked:  symbolonv1.ShareLinkState_SHARE_LINK_STATE_REVOKED,
	store.ShareLocked:   symbolonv1.ShareLinkState_SHARE_LINK_STATE_LOCKED,
}

func (s shareLinkServer) ListShareLinks(ctx context.Context, req *connect.Request[symbolonv1.ListShareLinksRequest]) (*connect.Response[symbolonv1.ListShareLinksResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	links, more, err := s.st.ListShareLinks(ctx, id, id16(req.Msg.GetAfterId()), pageSize(req.Msg.GetPageSize(), 64))
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	res := &symbolonv1.ListShareLinksResponse{HasMore: more}
	for _, l := range links {
		views := make([]*timestamppb.Timestamp, 0, len(l.Views))
		for _, v := range l.Views {
			views = append(views, ts(v))
		}
		res.Links = append(res.Links, &symbolonv1.ShareLink{Id: l.ID[:], CreatedAt: ts(l.Created),
			ExpiresAt: ts(l.Expires), MaxViews: uint32(l.MaxViews), ViewedAt: views, //nolint:gosec // G115: 1…100 (database check)
			FailedAttempts: uint32(l.Failed), State: shareStates[l.State], Email: l.Email, //nolint:gosec // G115: 0…10 (database check)
			CodesSent: uint32(l.CodesSent), CodeFailures: uint32(l.CodeFailures)}) //nolint:gosec // G115: 0…10 (database check)
	}
	return connect.NewResponse(res), nil
}

func (s shareLinkServer) RevokeShareLink(ctx context.Context, req *connect.Request[symbolonv1.RevokeShareLinkRequest]) (*connect.Response[symbolonv1.RevokeShareLinkResponse], error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, toConnect(ctx, err)
	}
	if err := s.st.RevokeShareLink(ctx, id, id16(req.Msg.GetId())); err != nil {
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.RevokeShareLinkResponse{}), nil
}

func (s shareLinkServer) OpenShareLink(ctx context.Context, req *connect.Request[symbolonv1.OpenShareLinkRequest]) (*connect.Response[symbolonv1.OpenShareLinkResponse], error) {
	v := sharelink.Verifier(req.Msg.GetAccess())
	link := id16(req.Msg.GetId())
	meta, blob, err := s.st.OpenShareLink(ctx, link, v[:], codeHash(link, req.Msg.GetCode()))
	if err != nil {
		return nil, publicLinkError(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.OpenShareLinkResponse{Meta: meta, Blob: blob}), nil
}

func (s shareLinkServer) SendShareLinkCode(ctx context.Context, req *connect.Request[symbolonv1.SendShareLinkCodeRequest]) (*connect.Response[symbolonv1.SendShareLinkCodeResponse], error) {
	if !s.mail {
		return nil, errNoMailConfirm
	}
	v := sharelink.Verifier(req.Msg.GetAccess())
	link := id16(req.Msg.GetId())
	code := mailconfirm.NewCode()
	h := mailconfirm.CodeHash(link, code)
	if err := s.st.SendShareLinkCode(ctx, link, v[:], req.Msg.GetMailKey(), code, h[:]); err != nil {
		return nil, publicLinkError(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.SendShareLinkCodeResponse{}), nil
}

// errNoMailConfirm answers a code request or a link with email when email confirmation is off (MC-16).
var errNoMailConfirm = connect.NewError(connect.CodeFailedPrecondition, errors.New("email confirmation is not enabled"))

// linkMail checks the sealed address of a create request: nil for a link without email, the value when email
// confirmation is on (its size is validated), errNoMailConfirm otherwise.
func (s *server) linkMail(mail []byte) ([]byte, error) {
	if len(mail) == 0 {
		return nil, nil
	}
	if !s.mail {
		return nil, errNoMailConfirm
	}
	return mail, nil
}

// codeHash returns H(LABEL("mail-code") ‖ id ‖ code) of a validated code, or nil for none (MC-6).
func codeHash(link store.ID, code string) []byte {
	if code == "" {
		return nil
	}
	h := mailconfirm.CodeHash(link, code)
	return h[:]
}

// publicLinkError maps the results of the anonymous link calls to the codes the pages explain.
func publicLinkError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, store.ErrForbidden):
		return connect.NewError(connect.CodePermissionDenied, errors.New("wrong password or damaged link"))
	case errors.Is(err, store.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, errors.New("expired, used up or revoked"))
	case errors.Is(err, store.ErrCode):
		return connect.NewError(connect.CodeUnauthenticated, errors.New("wrong or expired code"))
	case errors.Is(err, store.ErrNoMail):
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("link without email confirmation"))
	}
	return toConnect(ctx, err)
}
