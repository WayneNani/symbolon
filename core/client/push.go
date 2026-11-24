package client

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
)

// Push subscriptions (spec/17 §4, PushService). The configuration is a server claim; the client only shows it.

var _ sync.PushTransport = (*Session)(nil)

// maxPushOrigins bounds the origins of a configuration (an operator lists a handful).
const maxPushOrigins = 64

// PushConfig implements sync.PushTransport.
func (s *Session) PushConfig(ctx context.Context) (sync.PushConfig, error) {
	r, err := unary(ctx, s, s.svc.push.GetPushConfig, &symbolonv1.GetPushConfigRequest{})
	if err != nil {
		return sync.PushConfig{}, err
	}
	if len(r.GetOrigins()) > maxPushOrigins {
		return sync.PushConfig{}, ErrProtocol
	}
	return sync.PushConfig{Enabled: r.GetEnabled(), Origins: r.GetOrigins(), Subscribed: r.GetSubscribed()}, nil
}

// RegisterPush implements sync.PushTransport.
func (s *Session) RegisterPush(ctx context.Context, sub sync.PushSubscription) error {
	_, err := unary(ctx, s, s.svc.push.RegisterPush, &symbolonv1.RegisterPushRequest{Endpoint: sub.Endpoint,
		P256Dh: sub.P256dh, Auth: sub.Auth})
	return err
}

// UnregisterPush implements sync.PushTransport.
func (s *Session) UnregisterPush(ctx context.Context) error {
	_, err := unary(ctx, s, s.svc.push.UnregisterPush, &symbolonv1.UnregisterPushRequest{})
	return err
}
