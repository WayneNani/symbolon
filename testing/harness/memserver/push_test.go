package memserver_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// p256 is a valid uncompressed P-256 point (the generator).
var p256, _ = hex.DecodeString("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
	"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")

func TestPush(t *testing.T) {
	ctx := context.Background()
	s := memserver.New(func() uint64 { return 1 })
	a, dev := logs.ID{1}, logs.ID{9}
	sess := s.DeviceSession(a, dev)
	sub := sync.PushSubscription{Endpoint: "https://push.example.org/up", P256dh: p256, Auth: bytes.Repeat([]byte{1}, 16)}
	is(t, "push off", sess.RegisterPush(ctx, sub), sync.ErrInvalid)
	s.SetPushOrigins([]string{"https://push.example.org"})
	cfg, err := sess.PushConfig(ctx)
	if err != nil || !cfg.Enabled || len(cfg.Origins) != 1 || cfg.Subscribed {
		t.Fatalf("config %+v %v", cfg, err)
	}
	is(t, "no authority", s.Session(a).RegisterPush(ctx, sub), sync.ErrForbidden)
	for _, e := range []string{"https://push.example.org.evil.example/up", "http://push.example.org/up", ""} {
		bad := sub
		bad.Endpoint = e
		is(t, e, sess.RegisterPush(ctx, bad), sync.ErrInvalid)
	}
	bad := sub
	bad.Auth = bad.Auth[:15]
	is(t, "short auth", sess.RegisterPush(ctx, bad), sync.ErrInvalid)
	is(t, "register", sess.RegisterPush(ctx, sub), nil)
	bare := sub
	bare.Endpoint = "https://push.example.org"
	is(t, "bare origin", sess.AsOf(1).RegisterPush(ctx, bare), nil)
	if got, ok := s.Clone().PushSubscription(a, dev); !ok || got.Endpoint != bare.Endpoint {
		t.Fatalf("stored %+v %v", got, ok)
	}
	if cfg, _ := sess.PushConfig(ctx); !cfg.Subscribed {
		t.Fatal("not subscribed")
	}
	is(t, "unregister", sess.UnregisterPush(ctx), nil)
	if _, ok := s.PushSubscription(a, dev); ok {
		t.Fatal("still subscribed")
	}
}
