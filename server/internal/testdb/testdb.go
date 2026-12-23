// Package testdb gives each integration test a fresh, migrated database. Tests skip when
// SYMBOLON_TEST_DATABASE_URL (a superuser URL of a disposable Postgres) is unset; CI sets it in the server-db job,
// so the database tests run there and the coverage gate fails if they are skipped.
package testdb

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/WayneNani/symbolon/server/internal/store"
)

// EnvURL names the environment variable with the superuser URL of the test cluster.
const EnvURL = "SYMBOLON_TEST_DATABASE_URL"

// rolesSQL creates the cluster roles with development passwords. Production creates them through its own
// infrastructure with real secrets and the same settings (server/README.md).
//
//go:embed roles.sql
var rolesSQL string

// DB is one fresh database.
type DB struct {
	AppURL    string        // runtime role app_rw
	OwnerURL  string        // owner role app_owner (migrations, symbolon-admin)
	MailerURL string        // role app_mailer of the optional mailer (spec/18 MC-10)
	Admin     *pgxpool.Pool // superuser, bypasses RLS: seeding and inspection only
}

// New creates and migrates a database, or skips the test when no test cluster is configured.
func New(t testing.TB) DB {
	t.Helper()
	adminURL, name := create(t, "app_owner")
	ctx := context.Background()
	db := DB{
		AppURL:    withDB(t, adminURL, name, "app_rw", "app_rw"),
		OwnerURL:  withDB(t, adminURL, name, "app_owner", "app_owner"),
		MailerURL: withDB(t, adminURL, name, "app_mailer", "app_mailer"),
	}
	if _, err := store.Migrate(ctx, db.OwnerURL, false); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var err error
	db.Admin, err = pgxpool.New(ctx, withDB(t, adminURL, name, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Admin.Close)
	return db
}

// Empty creates a database without migrations and returns the URL of the owner role app_owner for it, or skips
// the test when no test cluster is configured. With appOwned false the database belongs to the superuser, so
// app_owner can connect but not create anything in it.
func Empty(t testing.TB, appOwned bool) string {
	t.Helper()
	owner := "" // the connecting superuser
	if appOwned {
		owner = "app_owner"
	}
	adminURL, name := create(t, owner)
	return withDB(t, adminURL, name, "app_owner", "app_owner")
}

// create sets up the cluster roles and an empty database owned by owner (empty: the superuser), dropped when the
// test ends.
func create(t testing.TB, owner string) (adminURL, name string) {
	t.Helper()
	adminURL = os.Getenv(EnvURL)
	if adminURL == "" {
		t.Skip(EnvURL + " is not set; skipping database test")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatalf("test database unreachable: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	// Test packages run in parallel; serialize the cluster-wide role setup.
	mustExec(t, conn, "select pg_advisory_lock(7411)")
	mustExec(t, conn, rolesSQL)
	mustExec(t, conn, "select pg_advisory_unlock(7411)")

	name = "symbolon_test_" + hex.EncodeToString(randomBytes(8))
	stmt := "create database " + name
	if owner != "" {
		stmt += " owner " + owner
	}
	mustExec(t, conn, stmt)
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), adminURL)
		if err == nil {
			_, _ = c.Exec(context.Background(), "drop database "+name+" with (force)")
			_ = c.Close(context.Background())
		}
	})
	return adminURL, name
}

// Exec runs SQL statements, separated by semicolons, on the database of a URL and returns the first column of every
// row of the last one as text.
func Exec(t testing.TB, url, sql string) []string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatalf("test database unreachable: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	results, err := conn.PgConn().Exec(ctx, sql).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, row := range results[len(results)-1].Rows {
		out = append(out, string(row[0]))
	}
	return out
}

func mustExec(t testing.TB, conn *pgx.Conn, sql string) {
	t.Helper()
	if _, err := conn.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// withDB swaps the database name and, when user is set, the credentials.
func withDB(t testing.TB, raw, db, user, password string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + db
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return b
}
