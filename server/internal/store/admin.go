package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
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
