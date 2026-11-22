// Package admin implements symbolon-admin: migrate, invite and status. It connects as the owner role app_owner,
// whose credentials the server never holds. Admins can create invites and see counts; there is nothing to read in
// a vault (konzept §10: admins can lock and delete, not read).
package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// Usage is printed for unknown commands.
const Usage = `usage: symbolon-admin <command>

commands:
  migrate   apply the schema migrations (as app_owner)
  invite    create a single-use account invite, valid for 24 hours; prints the token once
  status    print the schema version and object counts

environment:
  SYMBOLON_MIGRATE_DATABASE_URL  owner role app_owner, sslmode=verify-full (required)
  SYMBOLON_INSECURE_DB           "true" allows a URL without verify-full (local development only)
`

// ErrUsage is an unknown or missing command.
var ErrUsage = errors.New("usage")

// InviteTTL is how long an invite stays valid.
const InviteTTL = 24 * time.Hour

// Run executes one command and writes its output to out.
func Run(ctx context.Context, args []string, getenv func(string) string, out io.Writer) error {
	if len(args) != 1 {
		return ErrUsage
	}
	url := getenv("SYMBOLON_MIGRATE_DATABASE_URL")
	if url == "" {
		return errors.New("SYMBOLON_MIGRATE_DATABASE_URL is required")
	}
	requireTLS := getenv("SYMBOLON_INSECURE_DB") != "true"
	switch args[0] {
	case "migrate":
		if err := store.Migrate(ctx, url, requireTLS); err != nil {
			return err
		}
		v, err := store.MigrationVersion(ctx, url, requireTLS)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "schema at version %d\n", v)
		return err
	case "invite":
		a, err := store.OpenAdmin(ctx, url, requireTLS)
		if err != nil {
			return err
		}
		defer func() { _ = a.Close(ctx) }()
		token, _ := auth.NewToken()
		expires, err := a.CreateInvite(ctx, auth.InviteHash(token), InviteTTL)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "invite token (shown once, valid until %s):\n%s\n", expires.UTC().Format(time.RFC3339), token)
		return err
	case "status":
		v, err := store.MigrationVersion(ctx, url, requireTLS)
		if err != nil {
			return err
		}
		a, err := store.OpenAdmin(ctx, url, requireTLS)
		if err != nil {
			return err
		}
		defer func() { _ = a.Close(ctx) }()
		st, err := a.Status(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "schema version:  %d\naccounts:        %d\nactive sessions: %d\nopen invites:    %d\nvaults:          %d\nlog entries:     %d\nitem blobs:      %d\n",
			v, st.Accounts, st.ActiveSessions, st.OpenInvites, st.Vaults, st.LogEntries, st.ItemBlobs)
		return err
	default:
		return ErrUsage
	}
}
