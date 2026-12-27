package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Sharing between accounts (spec/05 §8, §9). Vault and org membership is a server-side access mirror that clients
// maintain; the database decides who may read and write which opaque bytes.

// Log kinds of app.log_entries.
const (
	KindAccount = "account"
	KindVault   = "vault"
	KindOrg     = "org"
)

// Membership is the server-side role of the caller in a vault or org.
type Membership struct {
	ID   ID
	Role string
}

// listMemberships returns at most limit memberships from query (parameters: the id after which to start, zero for the
// first page, the limit, and args), ordered by id, and whether more follow.
func (s *Store) listMemberships(ctx context.Context, id Identity, query string, after ID, limit int, args ...any) ([]Membership, bool, error) {
	var out []Membership
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, query, append([]any{optUID(after), limit + 1}, args...)...)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Membership, error) {
			var m Membership
			var u pgtype.UUID
			err := r.Scan(&u, &m.Role)
			m.ID = u.Bytes
			return m, err
		})
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// ListVaults returns the vaults in which the caller is a member, ordered by id, after the given id.
func (s *Store) ListVaults(ctx context.Context, id Identity, after ID, limit int) ([]Membership, bool, error) {
	return s.listMemberships(ctx, id, `select vault_id, role from app.vault_members
	                                    where account_id = app.current_account_id() and app.may('vault.read')
	                                      and ($1::uuid is null or vault_id > $1)
	                                    order by vault_id limit $2`, after, limit)
}

// ListOrgs returns the orgs in which the caller is a member, ordered by id, after the given id.
func (s *Store) ListOrgs(ctx context.Context, id Identity, after ID, limit int) ([]Membership, bool, error) {
	return s.listMemberships(ctx, id, `select org_id, role from app.org_members
	                                    where account_id = app.current_account_id() and app.may('vault.read')
	                                      and ($1::uuid is null or org_id > $1)
	                                    order by org_id limit $2`, after, limit)
}

// ListVaultMembers returns the server-side roles in a vault the caller administers, ordered by account, after the given
// account. ErrForbidden for anybody else: an admin is a member itself, so its first page is never empty.
func (s *Store) ListVaultMembers(ctx context.Context, id Identity, vault, after ID, limit int) ([]Membership, bool, error) {
	list, more, err := s.listMemberships(ctx, id, `select account_id, role from app.vault_members
	                                                where vault_id = $3 and app.vault_role($3) = 'admin' and app.may('vault.read')
	                                                  and ($1::uuid is null or account_id > $1)
	                                                order by account_id limit $2`, after, limit, uid(vault))
	if err == nil && len(list) == 0 && after == (ID{}) {
		err = ErrForbidden
	}
	return list, more, err
}

// SetVaultMember sets an account's server-side role in a vault the caller administers ("" removes it). A new member
// must share an org with the caller (ErrForbidden otherwise); removing the last admin is ErrInvalid. logSeq is the
// position in the vault log that the role comes from: ErrConflict beyond the last stored entry and before the position of
// the account's last accepted change (spec/05 RV-9).
func (s *Store) SetVaultMember(ctx context.Context, id Identity, vault, account ID, role string, logSeq int64) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.set_vault_member($1, $2, $3, $4)", uid(vault), uid(account), role, logSeq)
		return err
	})
}

// VaultEnvelope is a TK envelope addressed to a member account of a vault.
type VaultEnvelope struct {
	ID      ID
	LogSeq  int64
	Payload []byte
	Cursor  int64
}

// PutVaultEnvelope stores a TK envelope for a member account of a vault the caller administers and returns its
// cursor. A recipient that is not a member is ErrForbidden.
func (s *Store) PutVaultEnvelope(ctx context.Context, id Identity, vault, account ID, e VaultEnvelope) (cursor int64, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `insert into app.vault_envelopes (vault_id, account_id, id, log_seq, payload, sender_account)
		                         values ($1, $2, $3, $4, $5, app.current_account_id()) returning seq`,
			uid(vault), uid(account), uid(e.ID), e.LogSeq, e.Payload).Scan(&cursor)
	})
	return cursor, err
}

// GetVaultEnvelopes returns at most limit TK envelopes of the caller in a vault after a cursor, through the audited
// fetch function, and whether more follow.
func (s *Store) GetVaultEnvelopes(ctx context.Context, id Identity, vault ID, after int64, limit int) ([]VaultEnvelope, bool, error) {
	var out []VaultEnvelope
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.fetch_vault_envelopes($1, $2, $3)", uid(vault), after, limit+1)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (VaultEnvelope, error) {
			var e VaultEnvelope
			var u pgtype.UUID
			err := r.Scan(&e.Cursor, &u, &e.LogSeq, &e.Payload)
			e.ID = u.Bytes
			return e, err
		})
		return err
	})
	if err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// CreateOrg registers an org with the caller as owner.
func (s *Store) CreateOrg(ctx context.Context, id Identity, org ID) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "insert into app.orgs (id, owner_account) values ($1, app.current_account_id())", uid(org))
		return err
	})
}

// OrgRole returns the caller's role in an org; ErrNotFound when the org is missing or the caller is no member.
// The role is the mirror role without the IdP gate (spec/24 IP-14: org-log reads are not gated); the gate of the
// other org operations is in app.org_role and the API's interceptor.
func (s *Store) OrgRole(ctx context.Context, id Identity, org ID) (role string, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		var r pgtype.Text
		// The org row is visible to members only (RLS), so a found row has a role.
		if err := tx.QueryRow(ctx, "select app.org_member_role($1) from app.orgs where id = $1", uid(org)).Scan(&r); err != nil {
			return err
		}
		role = r.String
		return nil
	})
	return role, err
}

// SetOrgMember changes the server-side role of a current org member ("" removes it). The caller must own or
// administer the org (ErrForbidden); an account that is no member is ErrNotFound; removing the last owner is
// ErrInvalid.
func (s *Store) SetOrgMember(ctx context.Context, id Identity, org, account ID, role string) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.set_org_member($1, $2, $3)", uid(org), uid(account), role)
		return err
	})
}

// CreateOrgInvite stores an invitation (the hash of the invitee's secret) and returns its expiry. At most 32 are
// open per org (ErrRateLimited).
func (s *Store) CreateOrgInvite(ctx context.Context, id Identity, org, invite ID, tokenHash []byte) (expires time.Time, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.create_org_invite($1, $2, $3)", uid(org), uid(invite), tokenHash).Scan(&expires)
	})
	return expires, err
}

// RedeemOrgInvite redeems an open invitation by the hash of its secret; the caller becomes an org member. A wrong,
// used or expired invitation is ErrNotFound.
func (s *Store) RedeemOrgInvite(ctx context.Context, id Identity, org ID, tokenHash []byte) error {
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "select app.redeem_org_invite($1, $2)", uid(org), tokenHash)
		return err
	})
}

// OrgInvite is an invitation as its org's admins see it.
type OrgInvite struct {
	ID         ID
	Expires    time.Time
	RedeemedBy ID // zero while open
}

// ListOrgInvites returns at most limit invitations of an org the caller owns or administers, oldest first: the open ones, and
// those redeemed in the last 7 days by an account that waits for its admission.
func (s *Store) ListOrgInvites(ctx context.Context, id Identity, org ID, limit int) ([]OrgInvite, error) {
	var out []OrgInvite
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, `select id, expires_at, redeemed_by from app.org_invites
		                             where org_id = $1 and app.may('vault.read')
		                               and ((redeemed_at is null and expires_at > now())
		                                    or redeemed_at > now() - interval '7 days'
		                                       and exists (select 1 from app.org_members m
		                                                     where m.org_id = $1 and m.account_id = redeemed_by
		                                                       and m.role = 'invited'))
		                             order by created_at, id limit $2`, uid(org), limit)
		var err error
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (OrgInvite, error) {
			var v OrgInvite
			var iid, by pgtype.UUID
			err := r.Scan(&iid, &v.Expires, &by)
			v.ID, v.RedeemedBy = iid.Bytes, by.Bytes
			return v, err
		})
		return err
	})
	return out, err
}

// PeerLog is a page of another account's log (GetPeerLog).
type PeerLog struct {
	Entries []LogEntry
	More    bool // more entries follow (within what the caller may read)
	Prefix  bool // the caller reads only a prefix (spec/05 SH-2a, SH-2b)
}

// GetPeerLog returns at most limit entries of another account's log from seq on, for a caller that may read it in
// full (a co-member, an author, AD-5) or only a prefix, as a former co-member or as a member of a vault the account
// has left, whose rows end at the larger recorded cut-off (Prefix). An account the caller
// may not read at all is ErrNotFound, like an unknown one.
func (s *Store) GetPeerLog(ctx context.Context, id Identity, account ID, from int64, limit int) (PeerLog, error) {
	var out PeerLog
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// No row (ErrNotFound): the caller may not read the log at all.
		// An emergency link (owner, trustee, co-trustee of a setup, 12 EA-28) reads the whole log.
		if err := tx.QueryRow(ctx, `select not coalesce(app.current_account_id() = $1 or app.may_read_account($1)
		                                                or app.emergency_linked($1), false)
		                              where app.may('account.read')
		                                and (app.current_account_id() = $1 or app.may_read_account($1)
		                                     or app.emergency_linked($1) or app.former_peer_upto($1) is not null)`,
			uid(account)).Scan(&out.Prefix); err != nil {
			return err
		}
		var err error
		out.Entries, out.More, err = getLog(ctx, tx, KindAccount, account, from, limit)
		return err
	})
	return out, err
}

// MayReadAccount reports whether the caller may read another account's log: a co-member of a vault or org, or an
// author of entries or heads in one of the caller's vaults or orgs (and the own account).
func (s *Store) MayReadAccount(ctx context.Context, id Identity, account ID) (ok bool, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select app.may('account.read')
		                                and (app.current_account_id() = $1 or app.may_read_account($1))`,
			uid(account)).Scan(&ok)
	})
	return ok, err
}
