package sync

import "context"

// Push subscriptions (spec/17 §4). Pings are outside the sync protocol: nothing in the engine or the client state
// depends on them, and a ping only starts the normal sync (NT-12). Only full device sessions use PushTransport; the
// Connect client (core/client) and the harness (testing/harness/memserver) implement it.

// PushConfig is what a server reports about notifications (NT-19). It is a server claim used only to tell the user
// whether subscribing can work.
type PushConfig struct {
	Enabled    bool     `json:"enabled"`    // the server sends pings
	Origins    []string `json:"origins"`    // push origins (https://host[:port]) an endpoint may belong to
	Subscribed bool     `json:"subscribed"` // the session's device has a subscription
}

// PushSubscription is a device's subscription (NT-7): the endpoint its UnifiedPush distributor (or APNs relay)
// gave it and the keys of RFC 8291 that the app generated for it.
type PushSubscription struct {
	Endpoint string
	P256dh   []byte // uncompressed P-256 public key (65 bytes)
	Auth     []byte // authentication secret (16 bytes)
}

// PushTransport manages the push subscription of the session's device authority. Refusals are the transport
// errors of this package: ErrInvalid for an endpoint outside the server's origins or invalid keys, ErrForbidden for
// a session without a device authority.
type PushTransport interface {
	PushConfig(ctx context.Context) (PushConfig, error)
	RegisterPush(ctx context.Context, s PushSubscription) error
	UnregisterPush(ctx context.Context) error
}
