package vaultapp

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/sync"
)

// Notifications without content (spec/17): the device's push subscription and the reaction to a ping. Only the
// mobile apps use them (the desktop app has no push, 17 §10), so they are not part of Bindings. A ping carries
// nothing into Go: PushReceived takes no message (NT-12), and it does not count as user activity, so pings never
// keep the app unlocked.

// PushConfig reports whether the server sends pings, its push origins and whether this device is subscribed.
func (a *App) PushConfig(ctx context.Context) (sync.PushConfig, error) {
	c, err := online(a, ctx, func(ctx context.Context, s *session) (sync.PushConfig, error) {
		return s.conn.PushConfig(ctx)
	})
	if err != nil {
		return sync.PushConfig{}, pushCode(err)
	}
	return c, nil
}

// RegisterPush stores this device's subscription at the server (NT-7, NT-10): CodeUnavailable when the server sends
// no pings, CodeInvalid when it refuses the endpoint (outside its push origins) or the keys.
func (a *App) RegisterPush(ctx context.Context, sub sync.PushSubscription) error {
	_, err := online(a, ctx, func(ctx context.Context, s *session) (struct{}, error) {
		c, err := s.conn.PushConfig(ctx)
		if err != nil {
			return struct{}{}, err
		}
		if !c.Enabled {
			return struct{}{}, CodeUnavailable
		}
		return struct{}{}, s.conn.RegisterPush(ctx, sub)
	})
	return pushCode(err)
}

// UnregisterPush deletes this device's subscription at the server (NT-6).
func (a *App) UnregisterPush(ctx context.Context) error {
	_, err := online(a, ctx, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.conn.UnregisterPush(ctx)
	})
	return pushCode(err)
}

// PushReceived is the whole reaction to a ping (NT-12): the normal sync with every check, exactly as SyncNow,
// of which OnSynced tells the UI. It returns CodeLocked while the app is locked (the platform then shows its content-free notification, NT-13);
// problems of the sync are reported by SyncStatus, as for every sync.
func (a *App) PushReceived(ctx context.Context) error {
	return a.resync(ctx)
}

// pushCode maps the errors of the push calls to codes; a refused endpoint or key is CodeInvalid.
func pushCode(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sync.ErrInvalid) {
		return CodeInvalid
	}
	return codeOf(err)
}
