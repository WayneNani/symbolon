package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Emergency access (spec/12 §8, migration 00013). The store keeps setups, share envelopes, requests and release
// envelopes; it never sees the emergency secret or a share. The rules of EA-27 are enforced in the definer functions.

// EmergencyShareUpload is one trustee's share envelope of a new setup.
type EmergencyShareUpload struct {
	Trustee  ID
	Index    int
	Envelope []byte
}

// NewEmergencySetup is a setup the owner stores.
type NewEmergencySetup struct {
	Authority ID
	Threshold int
	Wait      int64 // seconds
	Shares    []EmergencyShareUpload
}

// EmergencyShare is a share envelope addressed to the caller as a trustee.
type EmergencyShare struct {
	Owner     ID
	Authority ID
	Index     int
	Envelope  []byte
	Threshold int
	Wait      int64
}

// EmergencyRequest is a request as the server stores it.
type EmergencyRequest struct {
	ID        ID
	Owner     ID
	Authority ID
	Requester ID
	Request   []byte
	Created   time.Time
	Vetoed    bool
	Wait      int64
}

// EmergencyRelease is a release envelope of a request.
type EmergencyRelease struct {
	Trustee  ID
	Index    int
	Envelope []byte
}

// CreateEmergencySetup stores a setup of the caller (EA-7). An authority that is not a registered, active emergency
// authority of the caller, or trustees that include the caller or a deleted account, are ErrInvalid; an existing
// setup ErrConflict, also one for another active authority of the caller (EA-33).
func (s *Store) CreateEmergencySetup(ctx context.Context, id Identity, n NewEmergencySetup) error {
	trustees := make([]pgtype.UUID, len(n.Shares))
	idx := make([]int32, len(n.Shares))
	envs := make([][]byte, len(n.Shares))
	for i, sh := range n.Shares {
		trustees[i], idx[i], envs[i] = uid(sh.Trustee), int32(sh.Index), sh.Envelope //nolint:gosec // G115: 1…16
	}
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.create_emergency_setup($1, $2, $3, $4, $5, $6)",
			uid(n.Authority), n.Threshold, n.Wait, trustees, idx, envs)
		return err
	})
}

// DeleteEmergencySetup deletes a setup of the caller (EA-23); an unknown one is ErrNotFound.
func (s *Store) DeleteEmergencySetup(ctx context.Context, id Identity, authority ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.delete_emergency_setup($1)", uid(authority))
		return err
	})
}

// EmergencySharesPage selects share envelopes: of one owner (the zero ID: of all), after a pair of owner and authority
// (zero: from the start), at most Limit.
type EmergencySharesPage struct {
	Owner, AfterOwner, AfterAuthority ID
	Limit                             int
}

// ListEmergencyShares returns the share envelopes addressed to the caller, ordered by owner and authority, and
// whether more follow (EA-32).
func (s *Store) ListEmergencyShares(ctx context.Context, id Identity, p EmergencySharesPage) (out []EmergencyShare,
	more bool, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.list_emergency_shares($1, $2, $3, $4)", optUID(p.Owner),
			optUID(p.AfterOwner), uid(p.AfterAuthority), p.Limit+1)
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (EmergencyShare, error) {
			var e EmergencyShare
			var owner, auth pgtype.UUID
			err := r.Scan(&owner, &auth, &e.Index, &e.Envelope, &e.Threshold, &e.Wait)
			e.Owner, e.Authority = owner.Bytes, auth.Bytes
			return e, err
		})
		return err
	})
	return out[:min(len(out), p.Limit)], len(out) > p.Limit, err
}

// CreateEmergencyRequest stores a request of the caller, a trustee of the setup, and returns the server time. A
// setup the caller holds no share of is ErrNotFound, a third open (not vetoed, not expired) request of the caller
// for the setup ErrRateLimited (EA-31), a taken id ErrConflict.
func (s *Store) CreateEmergencyRequest(ctx context.Context, id Identity, req, owner, authority ID, request []byte) (
	time.Time, error) {
	var at time.Time
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.create_emergency_request($1, $2, $3, $4)", uid(req), uid(owner),
			uid(authority), request).Scan(&at)
	})
	return at, err
}

// EmergencyScope selects the requests of ListEmergencyRequests.
type EmergencyScope string

// The scopes: against the caller's setups, against setups it holds a share of, or both with the own ones first
// (without pages, for older clients).
const (
	EmergencyOwn     EmergencyScope = "own"
	EmergencyTrustee EmergencyScope = "trustee"
	EmergencyAll     EmergencyScope = "all"
)

// ListEmergencyRequests returns at most limit requests of the scope that have not expired (created_at + wait + 30
// days, EA-31), with one of the two scopes ordered by id and after the given id (the zero ID: from the start), and
// whether more follow (EA-32).
func (s *Store) ListEmergencyRequests(ctx context.Context, id Identity, scope EmergencyScope, after ID, limit int) (
	out []EmergencyRequest, more bool, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, "select * from app.list_emergency_requests($1, $2, $3)", string(scope), optUID(after), limit+1)
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (EmergencyRequest, error) {
			var e EmergencyRequest
			var rid, owner, auth, requester pgtype.UUID
			err := r.Scan(&rid, &owner, &auth, &requester, &e.Request, &e.Created, &e.Vetoed, &e.Wait)
			e.ID, e.Owner, e.Authority, e.Requester = rid.Bytes, owner.Bytes, auth.Bytes, requester.Bytes
			return e, err
		})
		return err
	})
	return out[:min(len(out), limit)], len(out) > limit, err
}

// VetoEmergencyRequest marks a request against the caller's setup as vetoed and deletes its releases; without
// another open request the emergency authority's sessions end. Another account's or an unknown request is ErrNotFound.
func (s *Store) VetoEmergencyRequest(ctx context.Context, id Identity, req ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.veto_emergency_request($1)", uid(req))
		return err
	})
}

// PutEmergencyRelease stores the caller's release for a request: ErrNotFound if the caller is not another trustee
// of the setup, ErrInvalid while the waiting period runs, after a veto or after the request expired (EA-31),
// ErrConflict for a second release.
func (s *Store) PutEmergencyRelease(ctx context.Context, id Identity, req ID, envelope []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.put_emergency_release($1, $2)", uid(req), envelope)
		return err
	})
}

// ListEmergencyReleases returns the releases of one of the caller's own requests (ErrNotFound otherwise).
func (s *Store) ListEmergencyReleases(ctx context.Context, id Identity, req ID) ([]EmergencyRelease, error) {
	var out []EmergencyRelease
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, "select * from app.list_emergency_releases($1)", uid(req))
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (EmergencyRelease, error) {
			var e EmergencyRelease
			var t pgtype.UUID
			err := r.Scan(&t, &e.Index, &e.Envelope)
			e.Trustee = t.Bytes
			return e, err
		})
		return err
	})
	return out, err
}
