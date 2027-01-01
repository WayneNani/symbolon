package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Account deletion, export and audit per fetch (spec/05 §15).

// Blocker is a vault or org that keeps an account from being deleted (AD-4): the account is its only admin or
// owner and Members other members remain.
type Blocker struct {
	Kind    string // "vault" or "org"
	ID      ID
	Members int64
}

func scanBlocker(row pgx.CollectableRow) (Blocker, error) {
	var b Blocker
	var id pgtype.UUID
	err := row.Scan(&b.Kind, &id, &b.Members)
	b.ID = id.Bytes
	return b, err
}

// DeletionBlockers returns what blocks the deletion of the caller's account.
func (s *Store) DeletionBlockers(ctx context.Context, id Identity) ([]Blocker, error) {
	var out []Blocker
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.my_deletion_blockers()")
		var err error
		out, err = pgx.CollectRows(rows, scanBlocker)
		return err
	})
	return out, err
}

// DeletionAllowedFrom returns when an authority of the caller's account may delete the account (AD-1): a time in the
// past if it may now. ErrNotFound for an authority that never may (unknown, removed, or neither device nor passkey).
func (s *Store) DeletionAllowedFrom(ctx context.Context, id Identity, authority ID) (from time.Time, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select f from app.deletion_allowed_from($1) f where f is not null", uid(authority)).Scan(&from)
	})
	return from, err
}

// DeleteAccount erases the caller's account (AD-3, AD-5). The caller has verified the authority's signature over
// the deletion request; the database decides whether that authority may delete (AD-1): ErrTooYoung, ErrForbidden.
// ErrBlocked while blockers exist. A large account takes longer than the statement timeout of the runtime role and than
// a client waits (9 s for 60 000 revisions): the erasure has 5 minutes and goes on without the client.
func (s *Store) DeleteAccount(ctx context.Context, id Identity, authority ID) error {
	ctx = context.WithoutCancel(ctx)
	return s.tx(ctx, &id, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "set local statement_timeout = '5min'"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "select app.delete_own_account($1)", uid(authority))
		return err
	})
}

// ExportAccount returns the caller's server-side metadata as JSON (EX-1).
func (s *Store) ExportAccount(ctx context.Context, id Identity) (doc []byte, err error) {
	err = s.tx(ctx, &id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select app.export_account()::text").Scan(&doc)
	})
	return doc, err
}

// AccessRecord is one record of the access log (AU-1).
type AccessRecord struct {
	Cursor    int64
	At        time.Time
	Account   ID // zero for a machine
	Authority ID // zero for a machine or a WebAuthn session
	Machine   ID // zero for an account
	Kind      string
	Object    ID
	Number    *int64 // revision or chunk index
}

// VaultAudit returns at most limit access records of a vault, newest first, with cursors below before (0: the
// newest), and whether older ones follow. Only the vault's admins may read them (ErrForbidden).
func (s *Store) VaultAudit(ctx context.Context, id Identity, vault ID, before int64, limit int) ([]AccessRecord, bool, error) {
	var out []AccessRecord
	err := s.tx(ctx, &id, func(tx pgx.Tx) error {
		// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
		rows, _ := tx.Query(ctx, "select * from app.vault_audit($1, $2, $3)", uid(vault), before, limit)
		var err error
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (AccessRecord, error) {
			var r AccessRecord
			var account, authority, machine, object pgtype.UUID
			err := row.Scan(&r.Cursor, &r.At, &account, &authority, &machine, &r.Kind, &object, &r.Number)
			r.Account, r.Authority, r.Machine, r.Object = account.Bytes, authority.Bytes, machine.Bytes, object.Bytes
			return r, err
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

// purges are the functions of Purge, each with its batch size.
var purges = map[string]int{"app.purge_logs": 10000, "app.purge_attachments": 100, "app.purge_agent_requests": 100}

// Purge deletes one bounded batch each of what is past its time: access and audit records (AU-3, AU-7), sessions (SV-5),
// uploads never committed (spec/04 AT-7) and agent requests (spec/23 §3.1). It reports whether a batch was full, so more
// may follow. One that fails does not keep the others.
func (s *Store) Purge(ctx context.Context) (more bool, err error) {
	for fn, batch := range purges {
		var n int
		err = errors.Join(err, mapErr(s.pool.QueryRow(ctx, "select "+fn+"()").Scan(&n)))
		if n == batch {
			more = true
		}
	}
	return more, err
}

// DeletionPreview is what symbolon-admin shows before it deletes an account (AD-7).
type DeletionPreview struct {
	Account      ID
	Blockers     []Blocker
	VaultsGone   int64 // vaults of which the account is the only member
	VaultsKept   int64 // vaults it leaves
	OrgsGone     int64 // orgs of which it is the only admitted member
	OrgsKept     int64 // orgs it leaves
	Machines     int64
	ActiveTokens int64 // sessions that end now
}

// AccountByHandle returns the id of an account that is not deleted, disabled or not (ErrNotFound otherwise).
func (a *Admin) AccountByHandle(ctx context.Context, handle string) (ID, error) {
	var id pgtype.UUID
	err := a.conn.QueryRow(ctx, "select id from app.accounts where handle = $1 and deleted_at is null", handle).Scan(&id)
	return id.Bytes, mapErr(err)
}

// PreviewDeletion reports the blockers and what the deletion of an account would remove (ErrNotFound for an
// unknown or deleted handle).
func (a *Admin) PreviewDeletion(ctx context.Context, handle string) (DeletionPreview, error) {
	p := DeletionPreview{}
	id, err := a.AccountByHandle(ctx, handle)
	if err != nil {
		return p, err
	}
	p.Account = id
	// A Query error is also returned by CollectRows (pgx: "allowed to ignore the error returned from Query").
	rows, _ := a.conn.Query(ctx, "select * from app.deletion_blockers($1)", uid(id))
	if p.Blockers, err = pgx.CollectRows(rows, scanBlocker); err != nil {
		return p, mapErr(err)
	}
	err = a.conn.QueryRow(ctx, `select
	    (select count(*) from app.vault_members m where m.account_id = $1 and not exists (
	       select 1 from app.vault_members o where o.vault_id = m.vault_id and o.account_id <> $1)),
	    (select count(*) from app.vault_members m where m.account_id = $1 and exists (
	       select 1 from app.vault_members o where o.vault_id = m.vault_id and o.account_id <> $1)),
	    (select count(*) from app.org_members m where m.account_id = $1 and not exists (
	       select 1 from app.org_members o where o.org_id = m.org_id and o.account_id <> $1 and o.role <> 'invited')),
	    (select count(*) from app.org_members m where m.account_id = $1 and exists (
	       select 1 from app.org_members o where o.org_id = m.org_id and o.account_id <> $1 and o.role <> 'invited')),
	    (select count(*) from app.machines where account_id = $1),
	    (select count(*) from app.sessions where account_id = $1 and revoked_at is null and expires_at > now())`,
		uid(id)).Scan(&p.VaultsGone, &p.VaultsKept, &p.OrgsGone, &p.OrgsKept, &p.Machines, &p.ActiveTokens)
	return p, mapErr(err)
}

// DeleteAccount erases an account by handle with the rules of app.erase_account (AD-7): ErrNotFound for an unknown
// or deleted handle, ErrBlocked while blockers exist.
func (a *Admin) DeleteAccount(ctx context.Context, handle string) error {
	id, err := a.AccountByHandle(ctx, handle)
	if err != nil {
		return err
	}
	_, err = a.conn.Exec(ctx, "select app.erase_account($1)", uid(id))
	return mapErr(err)
}

// Retention is how long the server keeps its two logs, in days.
type Retention struct {
	AccessLog int64 // every fetch (AU-3)
	AuditLog  int64 // the operator's audit trail (AU-7)
}

// Retention returns the retention of the logs.
func (a *Admin) Retention(ctx context.Context) (r Retention, err error) {
	err = a.conn.QueryRow(ctx, "select access_log_days, audit_log_days from app.retention").Scan(&r.AccessLog, &r.AuditLog)
	return r, mapErr(err)
}

// SetRetention sets the retention of the logs (1 to 3650 days each, ErrInvalid otherwise).
func (a *Admin) SetRetention(ctx context.Context, r Retention) error {
	_, err := a.conn.Exec(ctx, "update app.retention set access_log_days = $1, audit_log_days = $2", r.AccessLog, r.AuditLog)
	return mapErr(err)
}
