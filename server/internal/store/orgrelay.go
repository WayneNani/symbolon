package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Proposal relay of orgs (spec/13 §2 QR-2, migration 00014): proposals and approvals outside the org log, opaque to
// the server, for the org's owners and admins only.

// OrgProposal is a stored proposal with its approvals.
type OrgProposal struct {
	ID        ID
	Payload   []byte
	Expires   time.Time
	Approvals []OrgApproval
}

// OrgApproval is a stored approval: the account that stored it and its bytes.
type OrgApproval struct {
	Account ID
	Payload []byte
}

// PutOrgProposal stores a proposal of an org the caller owns or administers (ErrForbidden otherwise). A taken id is
// ErrConflict, more than 32 live proposals ErrRateLimited.
func (s *Store) PutOrgProposal(ctx context.Context, id Identity, org, proposal ID, payload []byte, expires time.Time) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.put_org_proposal($1, $2, $3, $4)", uid(org), uid(proposal), payload, expires)
		return err
	})
}

// PutOrgApproval stores or replaces the caller's approval of a live proposal (ErrNotFound if there is none).
func (s *Store) PutOrgApproval(ctx context.Context, id Identity, org, proposal ID, payload []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.put_org_approval($1, $2, $3)", uid(org), uid(proposal), payload)
		return err
	})
}

// DeleteOrgProposal deletes a proposal and its approvals (ErrNotFound if there is none).
func (s *Store) DeleteOrgProposal(ctx context.Context, id Identity, org, proposal ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.delete_org_proposal($1, $2)", uid(org), uid(proposal))
		return err
	})
}

// ListOrgProposals returns the live proposals of an org the caller owns or administers (ErrForbidden otherwise),
// oldest first, each with its approvals ordered by account.
func (s *Store) ListOrgProposals(ctx context.Context, id Identity, org ID) ([]OrgProposal, error) {
	var out []OrgProposal
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		var admin bool
		if err := tx.QueryRow(ctx, "select app.may('vault.read') and app.org_relay_admin($1)", uid(org)).Scan(&admin); err != nil {
			return err
		}
		if !admin {
			return ErrForbidden
		}
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select id, payload, expires_at from app.org_proposals where org_id = $1
		                          order by created_at, id`, uid(org))
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (OrgProposal, error) {
			var p OrgProposal
			var u pgtype.UUID
			err := r.Scan(&u, &p.Payload, &p.Expires)
			p.ID = u.Bytes
			return p, err
		})
		if err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `select a.proposal_id, a.account_id, a.payload from app.org_approvals a
		                          join app.org_proposals p on p.org_id = a.org_id and p.id = a.proposal_id
		                         where a.org_id = $1 order by a.proposal_id, a.account_id`, uid(org))
		type row struct {
			proposal ID
			a        OrgApproval
		}
		as, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row
			var p, acc pgtype.UUID
			err := r.Scan(&p, &acc, &x.a.Payload)
			x.proposal, x.a.Account = p.Bytes, acc.Bytes
			return x, err
		})
		for i := range out {
			for _, x := range as {
				if x.proposal == out[i].ID {
					out[i].Approvals = append(out[i].Approvals, x.a)
				}
			}
		}
		return err
	})
	return out, err
}
