package store

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Push subscriptions and their delivery (spec/17). A subscription belongs to the session's device
// authority; writes mark the readers' subscriptions pending in the database (triggers), and the notifier claims them
// without an identity.

// Outcomes of a ping (NT-15), as app.push_result names them.
const (
	PushOK       = "ok"
	PushGone     = "gone"
	PushDeferred = "deferred"
	PushFailed   = "failed"
)

// PushTarget is a claimed subscription: where and to which keys the notifier sends one ping, and the slot of the
// account's newest open agent request (its machine id ‖ hint), nil without one or without its hint (NT-4).
type PushTarget struct {
	ID       ID
	Endpoint string
	P256dh   []byte
	Auth     []byte
	Slot     []byte
}

// RegisterPush stores or replaces the subscription of the session's device authority (NT-7). A session without a
// device authority is ErrForbidden; more than 32 subscriptions per account ErrRateLimited.
func (s *Store) RegisterPush(ctx context.Context, id Identity, endpoint string, p256dh, auth []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.register_push($1, $2, $3)", endpoint, p256dh, auth)
		return err
	})
}

// UnregisterPush deletes the subscription of the session's device authority, if any (NT-6).
func (s *Store) UnregisterPush(ctx context.Context, id Identity) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.unregister_push()")
		return err
	})
}

// ClaimPush claims at most limit pending subscriptions whose mark is at least delay old and whose last ping is at
// least interval old (NT-15, NT-16). It runs without an identity: only the notifier calls it.
func (s *Store) ClaimPush(ctx context.Context, delay, interval time.Duration, limit int) ([]PushTarget, error) {
	var out []PushTarget
	err := s.tx(ctx, nil, func(tx pgx.Tx) error {
		// A failed query surfaces as the error of CollectRows.
		rows, _ := tx.Query(ctx, "select id, endpoint, p256dh, auth, slot from app.claim_push($1, $2, $3)",
			delay, interval, int32(min(limit, math.MaxInt32))) //nolint:gosec // G115: bounded above
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (PushTarget, error) {
			var t PushTarget
			var id pgtype.UUID
			err := r.Scan(&id, &t.Endpoint, &t.P256dh, &t.Auth, &t.Slot)
			t.ID = id.Bytes
			return t, err
		})
		return err
	})
	return out, err
}

// PushResult records the outcome of a ping (NT-15); retry is the deferral of PushDeferred (rounded up to seconds).
func (s *Store) PushResult(ctx context.Context, sub ID, outcome string, retry time.Duration) error {
	secs := int32(min((retry+time.Second-1)/time.Second, time.Hour/time.Second)) //nolint:gosec // G115: at most 3600
	return s.tx(ctx, nil, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.push_result($1, $2, $3)", uid(sub), outcome, secs)
		return err
	})
}

// PushSubscribed reports whether the session's device authority has a subscription.
func (s *Store) PushSubscribed(ctx context.Context, id Identity) (ok bool, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select exists (select 1 from app.push_subscriptions
		                                         where authority_id = app.current_authority_id())`).Scan(&ok)
	})
	return ok, err
}
