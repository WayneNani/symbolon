package mobile

import (
	"context"
	"strings"

	"github.com/WayneNani/symbolon/core/sync"
)

// Notifications without content (spec/17, AP 3.8). The app receives a ping through UnifiedPush, checks and
// decrypts it itself (NT-12) and then only calls PushReceived: no part of the message reaches Go.

// PushConfig is what the server reports about notifications (a server claim, shown only).
type PushConfig struct {
	// Enabled is set when the server sends pings at all.
	Enabled bool
	// Origins are the push origins (https://host[:port]) the server accepts, separated by single spaces.
	Origins string
	// Subscribed is set when this device has a subscription at the server.
	Subscribed bool
}

// PushConfig asks the server (needs the unlocked app).
func (x *App) PushConfig() (*PushConfig, error) {
	c, err := x.a.PushConfig(context.Background())
	if err != nil {
		return nil, err
	}
	return &PushConfig{Enabled: c.Enabled, Origins: strings.Join(c.Origins, " "), Subscribed: c.Subscribed}, nil
}

// RegisterPush stores this device's subscription: the endpoint the UnifiedPush distributor gave the app and the
// app's P-256 public key (65 bytes, uncompressed) and authentication secret (16 bytes) of RFC 8291. CodeUnavailable:
// the server sends no pings; CodeInvalid: it refuses the endpoint or the keys.
func (x *App) RegisterPush(endpoint string, p256dh, auth []byte) error {
	return x.a.RegisterPush(context.Background(), sync.PushSubscription{Endpoint: endpoint, P256dh: p256dh, Auth: auth})
}

// UnregisterPush deletes this device's subscription at the server.
func (x *App) UnregisterPush() error { return x.a.UnregisterPush(context.Background()) }

// PushReceived is the reaction to a ping that the app checked: the normal sync. CodeLocked while the app is locked
// (the app then shows its one content-free notification, NT-13). It does not count as user activity.
func (x *App) PushReceived() error { return x.a.PushReceived(context.Background()) }
