package client

import (
	"context"
	"time"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// External share links (spec/08 §5, ShareLinkService). The client only carries bytes: core/sharelink builds and
// opens shares; nothing the server returns here is trusted beyond the owner's overview.

const shareLinkPage = 256

// ShareLinkInfo is what the server reports about a share of the own account. Views and State are the server's
// claims (expiry, view limit and revocation are server-enforced only, spec/08 SL-3).
type ShareLinkInfo struct {
	ID       sync.ID
	Created  time.Time
	Expires  time.Time
	MaxViews uint32
	Views    []time.Time
	Failed   uint32
	State    string
}

// shareStates names the server's states; an unknown value is "unknown".
var shareStates = map[symbolonv1.ShareLinkState]string{
	symbolonv1.ShareLinkState_SHARE_LINK_STATE_ACTIVE:   "active",
	symbolonv1.ShareLinkState_SHARE_LINK_STATE_CONSUMED: "consumed",
	symbolonv1.ShareLinkState_SHARE_LINK_STATE_EXPIRED:  "expired",
	symbolonv1.ShareLinkState_SHARE_LINK_STATE_REVOKED:  "revoked",
	symbolonv1.ShareLinkState_SHARE_LINK_STATE_LOCKED:   "locked",
}

// CreateShareLink stores a share of the own account: its id, meta, ciphertext and verifier (core/sharelink.Share).
func (s *Session) CreateShareLink(ctx context.Context, id sync.ID, meta, blob, verifier []byte) error {
	_, err := unary(ctx, s, s.svc.links.CreateShareLink, &symbolonv1.CreateShareLinkRequest{Id: id[:], Meta: meta,
		Blob: blob, Verifier: verifier})
	return err
}

// ListShareLinks returns every share of the own account the server still lists, page by page.
func (s *Session) ListShareLinks(ctx context.Context) ([]ShareLinkInfo, error) {
	var out []ShareLinkInfo
	var after []byte
	for {
		res, err := unary(ctx, s, s.svc.links.ListShareLinks, &symbolonv1.ListShareLinksRequest{AfterId: after,
			PageSize: shareLinkPage})
		if err != nil {
			return nil, err
		}
		next := after
		for _, l := range res.GetLinks() {
			id, err := toID(l.GetId())
			if err != nil {
				return nil, err
			}
			views := make([]time.Time, 0, len(l.GetViewedAt()))
			for _, v := range l.GetViewedAt() {
				views = append(views, v.AsTime())
			}
			state, ok := shareStates[l.GetState()]
			if !ok {
				state = "unknown"
			}
			out = append(out, ShareLinkInfo{ID: id, Created: l.GetCreatedAt().AsTime(), Expires: l.GetExpiresAt().AsTime(),
				MaxViews: l.GetMaxViews(), Views: views, Failed: l.GetFailedAttempts(), State: state})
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

// RevokeShareLink ends a share of the own account at the server (spec/08 SL-14).
func (s *Session) RevokeShareLink(ctx context.Context, id sync.ID) error {
	_, err := unary(ctx, s, s.svc.links.RevokeShareLink, &symbolonv1.RevokeShareLinkRequest{Id: id[:]})
	return err
}

// OpenShareLink is the recipient's fetch (works without a session, Client.Anonymous): it returns the meta and the
// ciphertext for core/sharelink.Opener.Open. A wrong access secret is sync.ErrForbidden, a share that is gone
// sync.ErrNotFound.
func (s *Session) OpenShareLink(ctx context.Context, id sync.ID, access []byte) (meta, blob []byte, err error) {
	res, err := unary(ctx, s, s.svc.links.OpenShareLink, &symbolonv1.OpenShareLinkRequest{Id: id[:], Access: access})
	if err != nil {
		return nil, nil, err
	}
	return res.GetMeta(), res.GetBlob(), nil
}
