package memserver

import (
	"bytes"
	"context"
	"crypto/subtle"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sharelink"
	"github.com/WayneNani/symbolon/core/sync"
)

// External share links (spec/08 §5), as server/ enforces them: the meta is parsed strictly and its expiry (at most
// MaxLifetime plus one hour ahead) and view limit are enforced; an open with the right access secret counts a view
// and deletes the ciphertext with the last one; 10 wrong access secrets lock the share; the owner revokes; at most
// 256 open shares per account.

// Share-link limits of server/.
const (
	MaxOpenShareLinks   = 256
	MaxShareLinkFailure = 10
	shareClockSkew      = 3600
)

type shareLink struct {
	owner    logs.ID
	meta     []byte
	blob     []byte
	verifier [32]byte
	created  uint64
	expires  uint64
	maxViews int
	views    []uint64
	failed   int
	revoked  bool
}

// ShareLinkInfo is what the owner sees of a share.
type ShareLinkInfo struct {
	ID       logs.ID
	Created  uint64
	Expires  uint64
	MaxViews int
	Views    []uint64
	Failed   int
	State    string
}

func (l *shareLink) state(now uint64) string {
	switch {
	case l.revoked:
		return "revoked"
	case l.failed >= MaxShareLinkFailure:
		return "locked"
	case len(l.views) >= l.maxViews:
		return "consumed"
	case l.expires <= now:
		return "expired"
	}
	return "active"
}

// CreateShareLink stores a share of the session's account.
func (c *Session) CreateShareLink(_ context.Context, id logs.ID, meta, blob, verifier []byte) error {
	defer c.lock()()
	m, err := sharelink.ParseMeta(meta)
	if err != nil {
		return sync.ErrInvalid
	}
	now := c.s.now()
	if !bytes.Equal(m.ID, id[:]) || m.Expires <= now || m.Expires > now+sharelink.MaxLifetime+shareClockSkew {
		return sync.ErrInvalid
	}
	if len(verifier) != 32 || len(blob) < sharelink.MinBlob || len(blob) > sharelink.MaxBlob {
		return sync.ErrInvalid
	}
	if _, ok := c.s.links[id]; ok {
		return sync.ErrConflict
	}
	open := 0
	for _, l := range c.s.links {
		if l.owner == c.account && l.blob != nil && l.expires > now {
			open++
		}
	}
	if open >= MaxOpenShareLinks {
		return sync.ErrRateLimited
	}
	l := &shareLink{owner: c.account, meta: bytes.Clone(meta), blob: bytes.Clone(blob), created: now,
		expires: m.Expires, maxViews: int(m.MaxViews)} //nolint:gosec // G115: 1…100 (ParseMeta)
	copy(l.verifier[:], verifier)
	c.s.links[id] = l
	c.s.write()
	return nil
}

// ListShareLinks returns the session's shares ordered by id.
func (c *Session) ListShareLinks(_ context.Context) ([]ShareLinkInfo, error) {
	defer c.lock()()
	now := c.s.now()
	var out []ShareLinkInfo
	for id, l := range c.s.links {
		if l.owner == c.account {
			out = append(out, ShareLinkInfo{ID: id, Created: l.created, Expires: l.expires, MaxViews: l.maxViews,
				Views: slices.Clone(l.views), Failed: l.failed, State: l.state(now)})
		}
	}
	slices.SortFunc(out, func(a, b ShareLinkInfo) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return out, nil
}

// RevokeShareLink ends a share of the session's account.
func (c *Session) RevokeShareLink(_ context.Context, id logs.ID) error {
	defer c.lock()()
	l, ok := c.s.links[id]
	if !ok || l.owner != c.account {
		return sync.ErrNotFound
	}
	l.revoked, l.blob = true, nil
	c.s.write()
	return nil
}

// OpenShareLink is the recipient's open; any session (also an anonymous one) may call it.
func (c *Session) OpenShareLink(_ context.Context, id logs.ID, access []byte) (meta, blob []byte, err error) {
	defer c.lock()()
	l, ok := c.s.links[id]
	now := c.s.now()
	if !ok || l.blob == nil || l.expires <= now {
		return nil, nil, sync.ErrNotFound
	}
	v := sharelink.Verifier(access)
	if subtle.ConstantTimeCompare(v[:], l.verifier[:]) != 1 {
		l.failed++
		if l.failed >= MaxShareLinkFailure {
			l.blob = nil
		}
		return nil, nil, sync.ErrForbidden
	}
	l.views = append(l.views, now)
	meta, blob = bytes.Clone(l.meta), l.blob
	if len(l.views) >= l.maxViews {
		l.blob = nil
	}
	c.s.write()
	return meta, blob, nil
}
