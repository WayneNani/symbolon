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
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// shareLinkServer implements ShareLinkService (spec/08 §5). The server cannot open a share: it parses the meta to
// enforce the expiry and view limit the recipient will see, stores meta, ciphertext and verifier, and compares the
// hash of the access secret on open. It never logs ids, access secrets or ciphertexts (SL-16).
type shareLinkServer struct{ *server }

// OpenShareLinkProcedure is the anonymous fetch of the recipient page; it gets its own rate limit (SL-15) and is
// the only connect-src of the page's CSP (SL-18).
const OpenShareLinkProcedure = symbolonv1connect.ShareLinkServiceOpenShareLinkProcedure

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
	err = s.st.CreateShareLink(ctx, id, store.NewShareLink{ID: id16(m.GetId()), Meta: m.GetMeta(), Blob: m.GetBlob(),
		Verifier: m.GetVerifier(), Expires: time.Unix(int64(meta.Expires), 0), MaxViews: int(meta.MaxViews)}) //nolint:gosec // G115: bounded above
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
			FailedAttempts: uint32(l.Failed), State: shareStates[l.State]}) //nolint:gosec // G115: 0…10 (database check)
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
	meta, blob, err := s.st.OpenShareLink(ctx, id16(req.Msg.GetId()), v[:])
	switch {
	case errors.Is(err, store.ErrForbidden):
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("wrong password or damaged link"))
	case errors.Is(err, store.ErrNotFound):
		return nil, connect.NewError(connect.CodeNotFound, errors.New("expired, used up or revoked"))
	case err != nil:
		return nil, toConnect(ctx, err)
	}
	return connect.NewResponse(&symbolonv1.OpenShareLinkResponse{Meta: meta, Blob: blob}), nil
}
