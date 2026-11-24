package memserver

import (
	"context"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Push subscriptions (spec/17 §4) as server/ enforces them: one per device authority of a session, only with push
// origins configured, the endpoint below one of them, valid keys. Deviation: an endpoint matches an origin by prefix
// (origin followed by "/" or the end) instead of a parsed origin, and nothing is ever sent.

var _ sync.PushTransport = (*Session)(nil)

type pushKey struct{ account, authority logs.ID }

// SetPushOrigins enables subscriptions for endpoints below these origins (nil: push off).
func (s *Server) SetPushOrigins(origins []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pushOrigins = slices.Clone(origins)
}

// DeviceSession returns a transport bound to a session of account created by the device authority (05 §17).
func (s *Server) DeviceSession(account, authority logs.ID) *Session {
	return &Session{s: s, account: account, authority: authority}
}

// PushSubscription returns the stored subscription of a device (for assertions).
func (s *Server) PushSubscription(account, authority logs.ID) (sync.PushSubscription, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.push[pushKey{account, authority}]
	return p, ok
}

// PushConfig implements sync.PushTransport.
func (c *Session) PushConfig(context.Context) (sync.PushConfig, error) {
	defer c.lock()()
	_, sub := c.s.push[pushKey{c.account, c.authority}]
	return sync.PushConfig{Enabled: len(c.s.pushOrigins) > 0, Origins: slices.Clone(c.s.pushOrigins),
		Subscribed: sub}, nil
}

// RegisterPush implements sync.PushTransport.
func (c *Session) RegisterPush(_ context.Context, p sync.PushSubscription) error {
	defer c.lock()()
	if c.authority == (logs.ID{}) {
		return sync.ErrForbidden
	}
	if !slices.ContainsFunc(c.s.pushOrigins, func(o string) bool {
		rest, ok := strings.CutPrefix(p.Endpoint, o)
		return ok && (rest == "" || strings.HasPrefix(rest, "/"))
	}) {
		return sync.ErrInvalid
	}
	if crypto.WebPushCheckKeys(p.P256dh, p.Auth) != nil {
		return sync.ErrInvalid
	}
	c.s.push[pushKey{c.account, c.authority}] = sync.PushSubscription{Endpoint: p.Endpoint,
		P256dh: slices.Clone(p.P256dh), Auth: slices.Clone(p.Auth)}
	return nil
}

// UnregisterPush implements sync.PushTransport.
func (c *Session) UnregisterPush(context.Context) error {
	defer c.lock()()
	delete(c.s.push, pushKey{c.account, c.authority})
	return nil
}
