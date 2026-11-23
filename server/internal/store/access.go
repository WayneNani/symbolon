package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Access requests (spec/15 §4 AR-8, migration 00015): signed request wires for the admins of a vault, opaque to the
// server.

// AccessRequest is a stored request: id, vault, the account that stored it, the wire and the server's time.
type AccessRequest struct {
	ID        ID
	Vault     ID
	Requester ID
	Payload   []byte
	Created   time.Time
}

// PutAccessRequest stores a request of the caller for a vault (ErrForbidden unless the caller shares an org with
// an admin of the vault). A taken id is ErrConflict, too many live requests ErrRateLimited.
func (s *Store) PutAccessRequest(ctx context.Context, id Identity, vault, request ID, payload []byte, expires time.Time) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.put_access_request($1, $2, $3, $4)", uid(vault), uid(request), payload, expires)
		return err
	})
}

// DeleteAccessRequest deletes a request of a vault the caller administers, or one of its own (ErrNotFound otherwise).
func (s *Store) DeleteAccessRequest(ctx context.Context, id Identity, vault, request ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.delete_access_request($1, $2)", uid(vault), uid(request))
		return err
	})
}

// ListAccessRequests returns the live requests of a vault the caller administers (ErrForbidden otherwise), oldest
// first.
func (s *Store) ListAccessRequests(ctx context.Context, id Identity, vault ID) ([]AccessRequest, error) {
	var out []AccessRequest
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		var admin bool
		if err := tx.QueryRow(ctx, "select app.may('vault.read') and app.access_admin($1)", uid(vault)).Scan(&admin); err != nil {
			return err
		}
		if !admin {
			return ErrForbidden
		}
		var err error
		out, err = accessRows(ctx, tx, "where vault_id = $1", uid(vault))
		return err
	})
	return out, err
}

// ListOwnAccessRequests returns the caller's own live requests, oldest first.
func (s *Store) ListOwnAccessRequests(ctx context.Context, id Identity) ([]AccessRequest, error) {
	var out []AccessRequest
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		var err error
		out, err = accessRows(ctx, tx, "where requester_id = app.current_account_id()")
		return err
	})
	return out, err
}

// accessRows reads requests through the row-level security policy (live rows of the caller or of vaults it
// administers).
func accessRows(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]AccessRequest, error) {
	// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
	rows, _ := tx.Query(ctx, `select id, vault_id, requester_id, payload, created_at from app.access_requests `+where+
		` order by created_at, id`, args...)
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AccessRequest, error) {
		var a AccessRequest
		var i, v, q pgtype.UUID
		err := r.Scan(&i, &v, &q, &a.Payload, &a.Created)
		a.ID, a.Vault, a.Requester = i.Bytes, v.Bytes, q.Bytes
		return a, err
	})
}
