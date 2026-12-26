package client_test

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/api/gen/symbolon/v1/symbolonv1connect"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// fakePush serves PushService over memserver with a device session of the signed-in authority.
type fakePush struct{ f *fake }

var _ symbolonv1connect.PushServiceHandler = fakePush{}

func (p fakePush) dev(ctx context.Context) (*memserver.Session, error) {
	s, err := session(ctx)
	if err != nil {
		return nil, err
	}
	return p.f.mem.DeviceSession(s.account, s.authority), nil
}

func (p fakePush) GetPushConfig(ctx context.Context, _ *symbolonv1.GetPushConfigRequest) (*symbolonv1.GetPushConfigResponse, error) {
	m, err := p.dev(ctx)
	if err != nil {
		return nil, err
	}
	c, _ := m.PushConfig(ctx)
	return &symbolonv1.GetPushConfigResponse{Enabled: c.Enabled, Origins: c.Origins,
		Subscribed: c.Subscribed}, nil
}

func (p fakePush) RegisterPush(ctx context.Context, msg *symbolonv1.RegisterPushRequest) (*symbolonv1.RegisterPushResponse, error) {
	m, err := p.dev(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.RegisterPush(ctx, sync.PushSubscription{Endpoint: msg.GetEndpoint(), P256dh: msg.GetP256Dh(),
		Auth: msg.GetAuth()}); err != nil {
		return nil, codeOf(err)
	}
	return &symbolonv1.RegisterPushResponse{}, nil
}

func (p fakePush) UnregisterPush(ctx context.Context, _ *symbolonv1.UnregisterPushRequest) (*symbolonv1.UnregisterPushResponse, error) {
	m, err := p.dev(ctx)
	if err != nil {
		return nil, err
	}
	_ = m.UnregisterPush(ctx)
	return &symbolonv1.UnregisterPushResponse{}, nil
}
