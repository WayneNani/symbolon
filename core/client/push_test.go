package client_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestPush: the PushService calls of the transport against the honest fake (spec/17 §4), and a configuration with
// too many origins.
func TestPush(t *testing.T) {
	f := newFake(t)
	c := f.client()
	a := create(t, f, c, "alice")
	cfg, err := a.s.PushConfig(ctx)
	ok(t, err)
	if cfg.Enabled || cfg.Subscribed {
		t.Fatalf("config %+v", cfg)
	}
	f.mem.SetPushOrigins([]string{"https://push.example.org"})
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	ok(t, err)
	sub := sync.PushSubscription{Endpoint: "https://push.example.org/up", P256dh: k.PublicKey().Bytes(),
		Auth: bytes.Repeat([]byte{7}, 16)}
	ok(t, a.s.RegisterPush(ctx, sub))
	bad := sub
	bad.Endpoint = "https://elsewhere.example.org/up"
	is(t, "other origin", a.s.RegisterPush(ctx, bad), sync.ErrInvalid)
	cfg, err = a.s.PushConfig(ctx)
	ok(t, err)
	if !cfg.Enabled || !cfg.Subscribed || len(cfg.Origins) != 1 {
		t.Fatalf("config %+v", cfg)
	}
	ok(t, a.s.UnregisterPush(ctx))
	if cfg, _ := a.s.PushConfig(ctx); cfg.Subscribed {
		t.Fatal("subscribed after unregistering")
	}
	f.hook("/symbolon.v1.PushService/GetPushConfig", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&symbolonv1.GetPushConfigResponse{Origins: make([]string, 65)}), nil
	})
	_, err = a.s.PushConfig(ctx)
	is(t, "too many origins", err, client.ErrProtocol)
	f.hook("/symbolon.v1.PushService/GetPushConfig", func(connect.AnyRequest) (connect.AnyResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, nil)
	})
	_, err = a.s.PushConfig(ctx)
	is(t, "unavailable", err, client.ErrUnavailable)
	f.hook("/symbolon.v1.PushService/GetPushConfig", nil)
}
