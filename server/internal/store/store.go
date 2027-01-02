// Package store is the only way to the database (depguard). Every query runs in a transaction whose RLS identity
// (account and session privileges) is set first, transaction-local, so a pooled connection never carries it on. Single
// calls of definer functions that ask for no identity (session lookup, nonces, purges) run without.
//
// The store treats every log entry, head, blob, envelope and pairing message as opaque bytes. The database
// enforces sizes, one write per position, sequence continuity (triggers) and access (RLS); the store maps its
// errors to the typed errors below.
package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib" // database/sql driver for goose
	"github.com/pressly/goose/v3"

	"github.com/WayneNani/symbolon/server/migrations"
)

// Typed errors. Database messages and constraint names never leave this package.
var (
	ErrForbidden   = errors.New("store: forbidden by row-level security")
	ErrNotFound    = errors.New("store: no row (missing or hidden by row-level security)")
	ErrConflict    = errors.New("store: position or id already taken")
	ErrSequence    = errors.New("store: does not continue the chain")
	ErrInvalid     = errors.New("store: invalid input")
	ErrInvite      = errors.New("store: invalid invite")
	ErrRateLimited = errors.New("store: rate limited")
	// ErrBlocked: the account is the only admin of a shared vault or the only owner of an org with other members
	// (spec/05 §15.1 AD-4).
	ErrBlocked = errors.New("store: the account is the only admin or owner of a shared vault or org")
	// ErrTooYoung: the authority was registered less than 7 days ago and may not delete the account yet (spec/05
	// §15.1 AD-1).
	ErrTooYoung = errors.New("store: the authority was registered too recently")
	// ErrVaultFull and ErrAccountFull: the item revisions or the attachments of the vault, or of the writing account in all
	// vaults, reached their quota (spec/04 IQ-1, AT-8).
	ErrVaultFull   = errors.New("store: the storage quota of the vault is full")
	ErrAccountFull = errors.New("store: the storage quota of the account is full")
	// ErrCode: a link with email confirmation was opened without the current code or with a wrong one (spec/18
	// MC-6; a wrong one is counted).
	ErrCode = errors.New("store: email code missing, expired or wrong")
	// ErrNoMail: a code was requested for a link without email confirmation (spec/18 MC-5).
	ErrNoMail = errors.New("store: link without email confirmation")
)

// ID is a 16-byte identifier (account, vault, item, authority, envelope, pairing; spec/02 §2).
type ID = [16]byte

// Privileges a session can hold; they mirror app.privileges.
const (
	AccountRead  = "account.read"
	AccountWrite = "account.write"
	VaultRead    = "vault.read"
	VaultWrite   = "vault.write"
)

// AllPrivileges is the privilege set of a full device session.
var AllPrivileges = []string{AccountRead, AccountWrite, VaultRead, VaultWrite}

// MachineRead is the read privilege of a machine session (spec/05 §10 MA-3); machine sessions also hold
// AgentRequestPrivilege (spec/23 AG-2).
const MachineRead = "machine.read"

// Identity is the RLS identity of a request. A machine session (Machine set) runs without an account identity:
// app.account_id stays empty and app.machine_id names the machine; Account is then the machine's owner account,
// for the handlers only. Authority is the authority that created the session (zero for WebAuthn and machine
// sessions); it goes into the access records only (app.authority_id, spec/05 §15.3 AU-1).
type Identity struct {
	Account    ID
	Authority  ID
	Machine    ID
	Privileges []string
}

// Store wraps the connection pool of the runtime role app_rw.
type Store struct{ pool *pgxpool.Pool }

// Open connects as the runtime role (app_rw). With requireTLS, a URL that does not verify the server certificate
// and host name (sslmode=verify-full) is refused.
func Open(ctx context.Context, url string, requireTLS bool) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	if requireTLS {
		if err := checkTLS(cfg.ConnConfig.Config); err != nil {
			return nil, err
		}
	}
	// pgx's default grows with the CPU count; set pool_max_conns in the URL to change it. A write holds its connection
	// until the disk confirms: with 10, requests waited for one at 320 operations per second (make load-test).
	if !strings.Contains(url, "pool_max_conns") {
		cfg.MaxConns = 20
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Ping reports whether the database answers (health check).
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

var errInsecureDB = errors.New("store: database connection must use sslmode=verify-full")

// checkTLS accepts only connections that encrypt and verify certificate and host name, including every fallback
// (sslmode=prefer would silently fall back to plain text).
func checkTLS(c pgconn.Config) error {
	if err := checkTLSConfig(c.TLSConfig); err != nil {
		return err
	}
	for _, fb := range c.Fallbacks {
		if err := checkTLSConfig(fb.TLSConfig); err != nil {
			return err
		}
	}
	return nil
}

// checkTLSConfig accepts a TLS configuration that verifies the server (single-condition decisions, so condition
// coverage of this security check implies MC/DC).
func checkTLSConfig(c *tls.Config) error {
	if c == nil {
		return errInsecureDB
	}
	if c.InsecureSkipVerify {
		return errInsecureDB
	}
	return nil
}

type snapshotKey struct{}

// snapshot is the open transaction of Snapshot or Together and the identity it runs under.
type snapshot struct {
	tx  pgx.Tx
	who settings
}

var errOtherIdentity = errors.New("store: a snapshot has one identity")

// Snapshot runs fn in one transaction: every call of the store with the context it passes sees the same state of the
// database and is committed with the others, or not at all. The calls come one after the other, all with the identity id.
func (s *Store) Snapshot(ctx context.Context, id Identity, fn func(context.Context) error) error {
	return s.together(ctx, id, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, fn)
}

// Together is Snapshot for writes: each call sees what others committed before it, as it would alone, so it waits for
// them instead of failing.
func (s *Store) Together(ctx context.Context, id Identity, fn func(context.Context) error) error {
	return s.together(ctx, id, pgx.TxOptions{}, fn)
}

func (s *Store) together(ctx context.Context, id Identity, opts pgx.TxOptions, fn func(context.Context) error) error {
	who := settingsOf(&id)
	tx, err := s.begin(ctx, opts, who)
	if err != nil {
		return err
	}
	return finish(ctx, tx, func(tx pgx.Tx) error { return fn(context.WithValue(ctx, snapshotKey{}, snapshot{tx, who})) })
}

// tx runs fn in one transaction. A nil identity is an anonymous request: app.current_account_id() is null and only
// the definer functions for sign-in, recovery and pairing are usable.
func (s *Store) tx(ctx context.Context, id *Identity, fn func(pgx.Tx) error) error {
	var tx pgx.Tx
	var err error
	who := settingsOf(id)
	if outer, ok := ctx.Value(snapshotKey{}).(snapshot); !ok {
		tx, err = s.begin(ctx, pgx.TxOptions{}, who)
	} else if outer.who != who {
		err = errOtherIdentity
	} else {
		tx, err = outer.tx.Begin(ctx) // a savepoint: an error undoes only this part
	}
	if err != nil {
		return err
	}
	return finish(ctx, tx, fn)
}

// begin opens a transaction under the identity who, in one round trip.
func (s *Store) begin(ctx context.Context, opts pgx.TxOptions, who settings) (pgx.Tx, error) {
	b := &pgx.Batch{}
	b.BeginTx(opts)
	b.Queue(setIdentity, who.args()...)
	res := s.pool.SendBatch(ctx, b)
	tx := res.Tx()
	if err := res.Close(); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

// finish runs fn in tx and commits it, or undoes it after an error.
func finish(ctx context.Context, tx pgx.Tx, fn func(pgx.Tx) error) error {
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return mapErr(err)
	}
	return mapErr(tx.Commit(ctx))
}

// setIdentity takes settings.args; true = transaction-local.
const setIdentity = `select set_config('app.account_id', $1, true), set_config('app.machine_id', $2, true),
                            set_config('app.privileges', $3, true), set_config('app.authority_id', $4, true)`

// settings is an identity as the database reads it.
type settings struct{ account, machine, privileges, authority string }

func settingsOf(id *Identity) (who settings) {
	if id == nil {
		return who
	}
	who.account = uuidText(id.Account)
	who.privileges = strings.Join(id.Privileges, ",")
	if id.Authority != (ID{}) {
		who.authority = uuidText(id.Authority)
	}
	if id.Machine != (ID{}) {
		who.account, who.machine = "", uuidText(id.Machine)
	}
	return who
}

func (w settings) args() []any { return []any{w.account, w.machine, w.privileges, w.authority} }

// affected maps an update that changed no row (missing, already done or hidden by row-level security) to
// ErrNotFound.
func affected(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501": // insufficient_privilege, incl. RLS WITH CHECK violations
			return ErrForbidden
		case "23505", "40P01", "55P03": // unique_violation: one write per position, id taken; deadlock, lock_timeout: another writer goes first
			return ErrConflict
		case "23502", "23503", "23514", "22001", "22P02": // not null, foreign key, check, too long, bad text
			return fmt.Errorf("%w: %s", ErrInvalid, pgErr.ConstraintName)
		case "SY001":
			return ErrSequence
		case "SY002":
			return ErrInvalid
		case "SY003":
			return ErrInvite
		case "SY004", "SY005":
			return ErrNotFound
		case "SY006":
			return ErrBlocked
		case "SY010":
			return ErrRateLimited
		case "SY011":
			return ErrIdPRefused
		case "SY012":
			return ErrTooYoung
		case "SY013":
			return ErrVaultFull
		case "SY014":
			return ErrAccountFull
		}
	}
	return err
}

func uid(b ID) pgtype.UUID { return pgtype.UUID{Bytes: b, Valid: true} }

// optUID maps the zero ID to SQL null.
func optUID(b ID) pgtype.UUID {
	if b == (ID{}) {
		return pgtype.UUID{}
	}
	return uid(b)
}

func uuidText(b ID) string {
	v, _ := uid(b).Value() // never fails for a valid UUID
	return v.(string)
}

// Migrate applies the embedded migrations as the owner role (app_owner). The server never gets these credentials;
// symbolon-admin migrate runs before a deploy. With requireTLS the same sslmode=verify-full rule applies. It returns
// the schema version reached.
func Migrate(ctx context.Context, ownerURL string, requireTLS bool) (int64, error) {
	p, closeDB, err := provider(ownerURL, requireTLS)
	if err != nil {
		return 0, err
	}
	defer closeDB()
	if _, err := p.Up(ctx); err != nil {
		return 0, err
	}
	return p.GetDBVersion(ctx)
}

// MigrationVersion returns the applied schema version (0 before the first migration).
func MigrationVersion(ctx context.Context, ownerURL string, requireTLS bool) (int64, error) {
	p, closeDB, err := provider(ownerURL, requireTLS)
	if err != nil {
		return 0, err
	}
	defer closeDB()
	return p.GetDBVersion(ctx)
}

// Errors of CheckSchema.
var (
	ErrSchemaOld = errors.New("store: the database schema is older than this server: run symbolon-admin migrate of the same version")
	ErrSchemaNew = errors.New("store: the database schema is newer than this server: run the server of the version that " +
		"migrated it (migrations do not go back)")
)

// CheckSchema compares the version of the database schema with the newest embedded migration. It reads as app_rw, which
// may do so on every migrated database: one whose version it cannot read is not migrated.
func (s *Store) CheckSchema(ctx context.Context) error {
	want := newestMigration()
	var have int64
	err := s.pool.QueryRow(ctx, "select coalesce(max(version_id), 0) from public.goose_db_version").Scan(&have)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if slices.Contains([]string{"42501", "42P01"}, pgErr.Code) { // insufficient_privilege, undefined_table
			return fmt.Errorf("%w (needed: %d)", ErrSchemaOld, want)
		}
	}
	if err != nil {
		return err
	}
	switch {
	case have < want:
		return fmt.Errorf("%w (version %d, needed: %d)", ErrSchemaOld, have, want)
	case have > want:
		return fmt.Errorf("%w (version %d, known: %d)", ErrSchemaNew, have, want)
	}
	return nil
}

// newestMigration is the version of the last embedded migration.
func newestMigration() int64 {
	files, _ := fs.Glob(migrations.FS, "*.sql") // the pattern is valid
	v, _ := goose.NumericComponent(files[len(files)-1])
	return v
}

// provider parses the URL once, up front (a malformed one fails here rather than at the first query), and hands
// the parsed configuration to database/sql; stdlib.OpenDB cannot fail, unlike sql.Open with a driver name.
func provider(ownerURL string, requireTLS bool) (*goose.Provider, func(), error) {
	cfg, err := pgx.ParseConfig(ownerURL)
	if err != nil {
		return nil, nil, err
	}
	if requireTLS {
		if err := checkTLS(cfg.Config); err != nil {
			return nil, nil, err
		}
	}
	sqlDB := stdlib.OpenDB(*cfg)
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		_ = sqlDB.Close()
		return nil, nil, err
	}
	return p, func() { _ = sqlDB.Close() }, nil
}
