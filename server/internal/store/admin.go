package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Admin is a connection as the owner role (app_owner) for symbolon-admin. The server never holds these
// credentials. Owner policies still apply (FORCE RLS): the audit log stays append-only.
type Admin struct{ conn *pgx.Conn }

// OpenAdmin connects as the owner role. With requireTLS the sslmode=verify-full rule applies.
func OpenAdmin(ctx context.Context, ownerURL string, requireTLS bool) (*Admin, error) {
	cfg, err := pgx.ParseConfig(ownerURL)
	if err != nil {
		return nil, err
	}
	if requireTLS {
		if err := checkTLS(cfg.Config); err != nil {
			return nil, err
		}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Admin{conn}, nil
}

// Close closes the connection.
func (a *Admin) Close(ctx context.Context) error { return a.conn.Close(ctx) }

// StoredBundle is the public key bundle of a registered authority or machine.
type StoredBundle struct {
	Account ID
	Machine bool
	Bundle  []byte
}

// StoredBundles returns every key bundle registered in the database, whatever its schema version: a database without
// the tables has none. It runs in a read-only transaction.
func (a *Admin) StoredBundles(ctx context.Context) ([]StoredBundle, error) {
	var out []StoredBundle
	err := pgx.BeginTxFunc(ctx, a.conn, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		for _, table := range []pgx.Identifier{{"app", "authorities"}, {"app", "machines"}} {
			var exists bool
			if err := tx.QueryRow(ctx, "select to_regclass($1) is not null", table.Sanitize()).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				continue
			}
			rows, _ := tx.Query(ctx, "select account_id, bundle from "+table.Sanitize())
			list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (StoredBundle, error) {
				var account pgtype.UUID
				b := StoredBundle{Machine: table[1] == "machines"}
				err := r.Scan(&account, &b.Bundle)
				b.Account = account.Bytes
				return b, err
			})
			if err != nil {
				return err
			}
			out = append(out, list...)
		}
		return nil
	})
	return out, mapErr(err)
}

// CreateInvite stores the hash of a single-use account invite valid for ttl.
func (a *Admin) CreateInvite(ctx context.Context, tokenHash []byte, ttl time.Duration) (expires time.Time, err error) {
	err = a.conn.QueryRow(ctx, "insert into app.invites (token_hash, expires_at) values ($1, now() + $2) returning expires_at",
		tokenHash, ttl).Scan(&expires)
	return expires, mapErr(err)
}

// Status is a summary for operators. It contains counts only, no identifiers.
type Status struct {
	Accounts       int64
	ActiveSessions int64
	OpenInvites    int64
	Vaults         int64
	LogEntries     int64
	ItemBlobs      int64
}

// Status counts the main objects.
func (a *Admin) Status(ctx context.Context) (Status, error) {
	var st Status
	err := a.conn.QueryRow(ctx, `select
	    (select count(*) from app.accounts),
	    (select count(*) from app.sessions where revoked_at is null and expires_at > now()),
	    (select count(*) from app.invites where used_at is null and expires_at > now()),
	    (select count(*) from app.vaults),
	    (select count(*) from app.log_entries),
	    (select count(*) from app.item_blobs)`).
		Scan(&st.Accounts, &st.ActiveSessions, &st.OpenInvites, &st.Vaults, &st.LogEntries, &st.ItemBlobs)
	return st, mapErr(err)
}

// AccountSwitch is the outcome of disabling or enabling an account (spec/05 SV-5, OI-299).
type AccountSwitch struct {
	Changed bool  // false: the account was already in that state
	Ended   int64 // sessions ended by a disable
}

// SetAccountDisabled disables or enables an account that is not deleted. Disabling ends all its sessions at once
// (also those of an account that was disabled already); every change of the mark is recorded in the audit log.
// Enabling never revives a deleted account: ErrNotFound for an unknown or deleted account.
func (a *Admin) SetAccountDisabled(ctx context.Context, account ID, disabled bool) (AccountSwitch, error) {
	var s AccountSwitch
	err := a.conn.QueryRow(ctx, "select * from app.operator_set_account_disabled($1, $2)", uid(account), disabled).
		Scan(&s.Changed, &s.Ended)
	return s, mapErr(err)
}
