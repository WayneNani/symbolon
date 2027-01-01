package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// IdP policy (spec/24 IP-11…IP-15): the mirror of an org's idp policy value, the links of org
// vaults, the logins per (account, device authority, org) and the subject bindings. The gate itself is in the role
// functions of the database; Access gives the API its explicit error.

// ErrIdPRefused: a login the database refuses: another subject is bound to the account in the org (IP-12), or the
// login has already run out.
var ErrIdPRefused = errors.New("store: IdP login refused")

// OrgIdP is the mirror of an org's idp policy value (IP-4, IP-15).
type OrgIdP struct {
	Issuer    string
	ClientID  string
	MaxAge    int
	Group     string
	PolicySeq int64
}

// IdPMemberLogin is the latest login expiry of an org member (the offboarding hint, IP-19).
type IdPMemberLogin struct {
	Account    ID
	ValidUntil time.Time
}

// OrgIdPView is what GetOrgIdP shows a member: the mirror (nil without one), the expiry of the caller's login (zero
// without one), whether a subject is bound, the linked vaults the caller is a member of and, for owners and admins
// with a login, the members' latest expiries.
type OrgIdPView struct {
	IdP          *OrgIdP
	ValidUntil   time.Time
	SubjectBound bool
	Vaults       []ID
	Members      []IdPMemberLogin
}

// GetOrgIdP returns the view of an org for an admitted member (ErrForbidden otherwise).
func (s *Store) GetOrgIdP(ctx context.Context, id Identity, org ID) (*OrgIdPView, error) {
	v := &OrgIdPView{}
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		var role pgtype.Text
		if err := tx.QueryRow(ctx, "select app.org_member_role($1)", uid(org)).Scan(&role); err != nil {
			return err
		}
		if !admitted(role) {
			return ErrForbidden
		}
		var m OrgIdP
		err := tx.QueryRow(ctx, `select issuer, client_id, max_age, grp, policy_seq from app.org_idp where org_id = $1`,
			uid(org)).Scan(&m.Issuer, &m.ClientID, &m.MaxAge, &m.Group, &m.PolicySeq)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		v.IdP = &m
		var until pgtype.Timestamptz
		if err := tx.QueryRow(ctx, `select (select valid_until from app.idp_logins where org_id = $1
		                              and account_id = app.current_account_id()
		                              and authority_id = app.current_authority_id() and valid_until > now()),
		                            exists (select 1 from app.idp_subjects where org_id = $1
		                              and account_id = app.current_account_id())`,
			uid(org)).Scan(&until, &v.SubjectBound); err != nil {
			return err
		}
		v.ValidUntil = until.Time // the zero time without a login
		rows, _ := tx.Query(ctx, `select vault_id from app.vault_orgs where org_id = $1 order by vault_id`, uid(org))
		if v.Vaults, err = pgx.CollectRows(rows, scanID); err != nil {
			return err
		}
		// Own rows, or every member's rows for owners and admins through the gate (row-level security).
		rows, _ = tx.Query(ctx, `select account_id, max(valid_until) from app.idp_logins where org_id = $1
		                          group by account_id order by account_id`, uid(org))
		v.Members, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (IdPMemberLogin, error) {
			var u pgtype.UUID
			var l IdPMemberLogin
			err := r.Scan(&u, &l.ValidUntil)
			l.Account = u.Bytes
			return l, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// admitted reports whether a mirror role is that of an admitted member (not invited, not absent).
func admitted(role pgtype.Text) bool {
	if !role.Valid {
		return false
	}
	return role.String != "invited"
}

func scanID(r pgx.CollectableRow) (ID, error) {
	var u pgtype.UUID
	err := r.Scan(&u)
	return u.Bytes, err
}

// SetOrgIdP sets the mirror of an org (owners and admins through the gate; ErrForbidden otherwise).
func (s *Store) SetOrgIdP(ctx context.Context, id Identity, org ID, m OrgIdP) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.set_org_idp($1, $2, $3, $4, $5, $6)", uid(org), m.Issuer, m.ClientID,
			m.MaxAge, m.Group, m.PolicySeq)
		return err
	})
}

// ClearOrgIdP drops the mirror of an org (ErrNotFound without one).
func (s *Store) ClearOrgIdP(ctx context.Context, id Identity, org ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.clear_org_idp($1)", uid(org))
		return err
	})
}

// LinkVaultOrg links an org vault to its org (ErrConflict for another org, ErrForbidden for a non-admin).
func (s *Store) LinkVaultOrg(ctx context.Context, id Identity, vault, org ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.link_vault_org($1, $2)", uid(vault), uid(org))
		return err
	})
}

// IdPLogin is a verified login to record (IP-11, IP-12): the mirror the token was verified against, the subject
// hash and the expiry the API computed.
type IdPLogin struct {
	Mirror     OrgIdP
	Subject    []byte
	ValidUntil time.Time
}

// PutIdPLogin records a verified login of the session's device authority and returns the stored expiry
// (ErrIdPRefused for another bound subject or an expired login, ErrNotFound when the mirror's issuer, client id,
// max_age or group differ from those of l.Mirror: it changed since the token was verified).
func (s *Store) PutIdPLogin(ctx context.Context, id Identity, org ID, l IdPLogin) (time.Time, error) {
	var until time.Time
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.put_idp_login($1, $2, $3, $4, $5, $6, $7)", uid(org), l.Mirror.Issuer,
			l.Mirror.ClientID, l.Mirror.MaxAge, l.Mirror.Group, l.Subject, l.ValidUntil).Scan(&until)
	})
	return until, err
}

// ResetIdPSubject removes the subject binding of a member (ErrNotFound without one).
func (s *Store) ResetIdPSubject(ctx context.Context, id Identity, org, account ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.reset_idp_subject($1, $2)", uid(org), uid(account))
		return err
	})
}

// IdPMirror returns the mirror of an org for an admitted member (ErrForbidden otherwise, ErrNotFound without a
// mirror); the API verifies presented tokens against it.
func (s *Store) IdPMirror(ctx context.Context, id Identity, org ID) (OrgIdP, error) {
	v, err := s.GetOrgIdP(ctx, id, org)
	if err != nil {
		return OrgIdP{}, err
	}
	if v.IdP == nil {
		return OrgIdP{}, ErrNotFound
	}
	return *v.IdP, nil
}

// Access is what the database says about a session and the org and vault its request names.
type Access struct {
	Gated ID   // the org whose IdP gate refuses the session, zero: none
	Vault bool // the caller has a role in the vault, or the machine a grant
}

// Access checks a request that names org and/or vault (zero IDs for none). The gate (IP-14) refuses an admitted member
// of a mirrored org (directly, or through the org a vault it is a member of is linked to) without an unexpired login.
func (s *Store) Access(ctx context.Context, id Identity, org, vault ID) (Access, error) {
	var gated pgtype.UUID
	var a Access
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select case when app.idp_gated($1) then $1 when app.idp_gated(l.org) then l.org end,
		                                app.vault_role($2) is not null
		                           from app.vault_idp_org($2) l (org)`, optUID(org), optUID(vault)).Scan(&gated, &a.Vault)
	})
	a.Gated = gated.Bytes
	return a, err
}

// ClearOrgIdP drops the mirror of an org with its logins and subject bindings as the operator (IP-15: the escape
// when the IdP is gone for good). It reports whether a mirror existed.
func (a *Admin) ClearOrgIdP(ctx context.Context, org ID) (bool, error) {
	var found bool
	err := a.conn.QueryRow(ctx, "select app.operator_clear_org_idp($1)", uid(org)).Scan(&found)
	return found, mapErr(err)
}
