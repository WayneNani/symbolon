package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/push"
)

// pushServer implements PushService (spec/17 §4): the subscription of the calling device authority. The server
// validates the endpoint against the operator's push origins (NT-8, SSRF) and the keys (NT-7); the database ties
// the subscription to the session's authority.
type pushServer struct{ *server }

var (
	errPushOff    = connect.NewError(connect.CodeFailedPrecondition, errors.New("this server sends no notifications"))
	errNoDevice   = connect.NewError(connect.CodeFailedPrecondition, errors.New("a device session is required"))
	errBadPushArg = connect.NewError(connect.CodeInvalidArgument, errors.New("invalid input"))
)

func (s pushServer) GetPushConfig(ctx context.Context, _ *symbolonv1.GetPushConfigRequest) (*symbolonv1.GetPushConfigResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	subscribed, err := s.st.PushSubscribed(ctx, id)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.GetPushConfigResponse{Enabled: len(s.pushOrigins) > 0,
		Origins: s.pushOrigins, Subscribed: subscribed}, nil
}

func (s pushServer) RegisterPush(ctx context.Context, m *symbolonv1.RegisterPushRequest) (*symbolonv1.RegisterPushResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	if len(s.pushOrigins) == 0 {
		return nil, errPushOff
	}
	if id.Authority == ([16]byte{}) {
		return nil, errNoDevice
	}
	if push.CheckEndpoint(m.GetEndpoint(), s.pushOrigins) != nil {
		return nil, errBadPushArg
	}
	if crypto.WebPushCheckKeys(m.GetP256Dh(), m.GetAuth()) != nil {
		return nil, errBadPushArg
	}
	return &symbolonv1.RegisterPushResponse{}, s.st.RegisterPush(ctx, id, m.GetEndpoint(), m.GetP256Dh(), m.GetAuth())
}

func (s pushServer) UnregisterPush(ctx context.Context, _ *symbolonv1.UnregisterPushRequest) (*symbolonv1.UnregisterPushResponse, error) {
	id, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return &symbolonv1.UnregisterPushResponse{}, s.st.UnregisterPush(ctx, id)
}
