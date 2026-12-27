package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Agent requests (spec/23 §3.1): signcrypted requests of an account's machines and the decisions
// of its devices, opaque to the server.

// AgentRequest is a stored open request: id, the machine that stored it, the envelope and the server's time.
type AgentRequest struct {
	ID       ID
	Machine  ID
	Envelope []byte
	Created  time.Time
}

// AgentRequestPrivilege is the privilege of machine sessions to store requests (spec/23 AG-2).
const AgentRequestPrivilege = "agent.request"

// CreateAgentRequest stores an open request of the calling machine and returns its expiry. A taken id is
// ErrConflict, too many open requests ErrRateLimited, a caller that is no machine session ErrForbidden. hint (empty:
// none) goes into the push pings of the account while the request is its newest open one (spec/17 NT-4).
func (s *Store) CreateAgentRequest(ctx context.Context, id Identity, request ID, envelope, hint []byte) (
	expires time.Time, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.create_agent_request($1, $2, nullif($3, ''::bytea))", uid(request),
			envelope, hint).Scan(&expires)
	})
	return expires, err
}

// GetAgentDecision returns the decision of one of the calling machine's unexpired requests; ready is false while
// it is undecided. Any other id is ErrNotFound.
func (s *Store) GetAgentDecision(ctx context.Context, id Identity, request ID) (ready bool, decision []byte, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select decided, decision from app.get_agent_decision($1)", uid(request)).Scan(&ready,
			&decision)
	})
	return ready, decision, err
}

// ListAgentRequests returns the open, undecided requests of the caller's account from active machines, oldest first.
func (s *Store) ListAgentRequests(ctx context.Context, id Identity) ([]AgentRequest, error) {
	var out []AgentRequest
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select id, machine_id, envelope, created_at from app.list_agent_requests()")
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AgentRequest, error) {
			var a AgentRequest
			var i, m pgtype.UUID
			err := r.Scan(&i, &m, &a.Envelope, &a.Created)
			a.ID, a.Machine = i.Bytes, m.Bytes
			return a, err
		})
		return err
	})
	return out, err
}

// PutAgentDecision stores the decision of an open, undecided request of the caller's account, once; any other
// request is ErrNotFound.
func (s *Store) PutAgentDecision(ctx context.Context, id Identity, request ID, decision []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.put_agent_decision($1, $2)", uid(request), decision)
		return err
	})
}

// PurgeAgentRequests deletes at most 100 expired requests and returns how many.
func (s *Store) PurgeAgentRequests(ctx context.Context) (n int, err error) {
	err = s.tx(ctx, nil, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.purge_agent_requests()").Scan(&n)
	})
	return n, err
}
