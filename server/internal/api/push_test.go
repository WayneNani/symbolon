package api_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
	"time"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

const pushOrigin = "https://push.example.org"

// pushKey returns a valid p256dh of a fresh subscription key.
func pushKey() []byte {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}

func pushRequest(endpoint string) *connect.Request[symbolonv1.RegisterPushRequest] {
	return req(&symbolonv1.RegisterPushRequest{Endpoint: endpoint, P256Dh: pushKey(), Auth: randBytes(16)})
}

func pushCalls() map[string]call {
	return map[string]call{
		"GetPushConfig": {"symbolon.v1.PushService.GetPushConfig", func(ctx context.Context, p *client) error {
			_, err := p.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))
			return err
		}},
		"RegisterPush for the own device": {"symbolon.v1.PushService.RegisterPush", func(ctx context.Context, p *client) error {
			_, err := p.push.RegisterPush(ctx, pushRequest(pushOrigin+"/upA1b2C3"))
			return err
		}},
		"UnregisterPush for the own device": {"symbolon.v1.PushService.UnregisterPush", func(ctx context.Context, p *client) error {
			_, err := p.push.UnregisterPush(ctx, req(&symbolonv1.UnregisterPushRequest{}))
			return err
		}},
	}
}

// TestPush: registration validates the endpoint against the operator's origins (NT-8) and the keys (NT-7), needs a
// device session, and reports the subscription; a server without origins accepts none (NT-19).
func TestPush(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	cfg := must(alice.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))).Msg
	if !cfg.GetEnabled() || len(cfg.GetOrigins()) != 1 || cfg.GetOrigins()[0] != pushOrigin || cfg.GetSubscribed() {
		t.Fatalf("config %+v", cfg)
	}
	must(alice.push.RegisterPush(ctx, pushRequest(pushOrigin+"/upXYZ?up=1")))
	if !must(alice.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))).Msg.GetSubscribed() {
		t.Error("not subscribed after registering")
	}
	for name, r := range map[string]*symbolonv1.RegisterPushRequest{
		"http":                  {Endpoint: "http://push.example.org/up", P256Dh: pushKey(), Auth: randBytes(16)},
		"other origin":          {Endpoint: "https://push.example.org.evil.example/up", P256Dh: pushKey(), Auth: randBytes(16)},
		"internal host":         {Endpoint: "https://127.0.0.1/up", P256Dh: pushKey(), Auth: randBytes(16)},
		"user info":             {Endpoint: "https://u@push.example.org/up", P256Dh: pushKey(), Auth: randBytes(16)},
		"key not on the curve":  {Endpoint: pushOrigin + "/up", P256Dh: append([]byte{4}, make([]byte, 64)...), Auth: randBytes(16)},
		"short auth (validate)": {Endpoint: pushOrigin + "/up", P256Dh: pushKey(), Auth: randBytes(15)},
	} {
		if _, err := alice.push.RegisterPush(ctx, req(r)); code(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	must(alice.push.UnregisterPush(ctx, req(&symbolonv1.UnregisterPushRequest{})))
	if must(alice.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))).Msg.GetSubscribed() {
		t.Error("subscribed after unregistering")
	}

	// A WebAuthn session has no device authority.
	web := alice.webAuthnSession()
	if _, err := web.push.RegisterPush(ctx, pushRequest(pushOrigin+"/up")); code(err) != connect.CodeFailedPrecondition {
		t.Errorf("WebAuthn session: %v", err)
	}
	// A recovery authority's session is refused by the database.
	if _, err := alice.withAuthority("recovery").push.RegisterPush(ctx, pushRequest(pushOrigin+"/up")); code(err) != connect.CodePermissionDenied {
		t.Errorf("recovery session: %v", err)
	}

	off := newEnvWith(t, func(c *api.Config) { c.PushOrigins = nil })
	bob := off.signUp("bob")
	if must(bob.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))).Msg.GetEnabled() {
		t.Error("enabled without origins")
	}
	if _, err := bob.push.RegisterPush(ctx, pushRequest(pushOrigin+"/up")); code(err) != connect.CodeFailedPrecondition {
		t.Errorf("push off: %v", err)
	}
	// Store failures are internal errors.
	broken := newEnvWith(t, nil)
	carol := broken.signUp("carol")
	broken.st.Close()
	for name, err := range map[string]error{
		"config":     second(carol.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))),
		"register":   second(carol.push.RegisterPush(ctx, pushRequest(pushOrigin+"/up"))),
		"unregister": second(carol.push.UnregisterPush(ctx, req(&symbolonv1.UnregisterPushRequest{}))),
	} {
		if c := code(err); c != connect.CodeInternal && c != connect.CodeUnauthenticated {
			t.Errorf("%s on a closed store: %v", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// session returns a copy of c with a new full session of the given method and authority (zero: none).
func (c *client) sessionOf(method string, authority store.ID) *client {
	c.e.t.Helper()
	token, hash := auth.NewToken()
	if _, err := c.e.st.CreateSession(context.Background(), c.account, store.NewSession{TokenHash: hash, Method: method,
		AuthorityID: authority, SessionKey: c.session.Public().Bytes(), Privileges: store.AllPrivileges, TTL: time.Hour}); err != nil {
		c.e.t.Fatal(err)
	}
	n := *c
	n.token = token
	n.connect()
	return &n
}

func (c *client) webAuthnSession() *client { return c.sessionOf("account", store.ID{}) }

// withAuthority registers a further authority of kind and returns a session of it.
func (c *client) withAuthority(kind string) *client {
	c.e.t.Helper()
	a := randID()
	if err := c.e.st.RegisterAuthority(context.Background(), store.Identity{Account: c.account,
		Privileges: store.AllPrivileges}, a, kind, randBytes(32), randBytes(64)); err != nil {
		c.e.t.Fatal(err)
	}
	return c.sessionOf("authority", a)
}

// TestPushStorageFailures: a failing read of the subscription fails the configuration instead of reporting "not
// subscribed", and a failing removal fails the request and keeps the subscription.
func TestPushStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	must(alice.push.RegisterPush(ctx, pushRequest(pushOrigin+"/upA1b2C3")))

	restore := e.sabotage("push_subscriptions", "app_rw")
	_, err := alice.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))
	restore()
	expect(t, "config with the subscriptions broken", err, connect.CodeInternal)

	restore = e.sabotage("push_subscriptions", "app_owner")
	_, err = alice.push.UnregisterPush(ctx, req(&symbolonv1.UnregisterPushRequest{}))
	restore()
	expect(t, "unregister with the subscriptions broken", err, connect.CodeInternal)
	if !must(alice.push.GetPushConfig(ctx, req(&symbolonv1.GetPushConfigRequest{}))).Msg.GetSubscribed() {
		t.Error("a failed unregistration removed the subscription")
	}
}
