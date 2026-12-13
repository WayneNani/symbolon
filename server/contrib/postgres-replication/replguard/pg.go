package replguard

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Errors of the pgx adapter.
var (
	// ErrInsecureDB: the database URL does not verify the server's certificate and host name (sslmode=verify-full).
	ErrInsecureDB = errors.New("replguard: database connection must use sslmode=verify-full")
	// ErrNotPrimary: the database is in recovery (a standby); the guard acts on the primary only.
	ErrNotPrimary = errors.New("replguard: the database is not a primary")
	// ErrStandbyName: the standby name is not 1 to 63 of [a-z0-9_].
	ErrStandbyName = errors.New("replguard: standby name must be 1 to 63 of [a-z0-9_]")
)

// opTimeout bounds every statement of the guard, so a hanging connection delays a tick but never stops the guard.
const opTimeout = 5 * time.Second

// CheckStandby accepts an application_name of 1 to 63 lower-case letters, digits and underscores, which needs no
// quoting inside synchronous_standby_names and inside a string literal.
func CheckStandby(name string) error {
	if name == "" {
		return ErrStandbyName
	}
	if len(name) > 63 {
		return ErrStandbyName
	}
	for _, c := range []byte(name) {
		if strings.IndexByte(standbyChars, c) < 0 {
			return ErrStandbyName
		}
	}
	return nil
}

const standbyChars = "abcdefghijklmnopqrstuvwxyz0123456789_"

// PG is the guard's connection to the primary as the role repl_guard.
type PG struct{ pool *pgxpool.Pool }

// OpenPG prepares a connection pool; it connects lazily, so a primary that is not up yet only fails the first ticks.
// With requireTLS, a URL that does not verify the server certificate and host name is refused.
func OpenPG(ctx context.Context, url string, requireTLS bool) (*PG, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	if requireTLS {
		if err := checkTLS(cfg.ConnConfig.Config); err != nil {
			return nil, err
		}
	}
	cfg.MaxConns = 1
	if cfg.ConnConfig.ConnectTimeout == 0 {
		cfg.ConnConfig.ConnectTimeout = opTimeout
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "symbolon-replguard"
	// NewWithConfig fails only for MaxConns < 1; on an error the returned PG is unusable, as usual.
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	return &PG{pool}, err
}

// Close closes the pool.
func (p *PG) Close() { p.pool.Close() }

// checkTLS accepts only connections that encrypt and verify certificate and host name, including every fallback
// (sslmode=prefer would silently fall back to plain text); the same rule as store.Open.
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

func checkTLSConfig(c *tls.Config) error {
	if c == nil {
		return ErrInsecureDB
	}
	if c.InsecureSkipVerify {
		return ErrInsecureDB
	}
	return nil
}

// observeSQL reads everything of one observation in one statement, so the values belong together. On a standby
// pg_current_wal_lsn() would fail; the CASE keeps the statement valid and Observe reports ErrNotPrimary. With
// several rows of the same application_name the synchronous one, else the one furthest ahead, counts.
const observeSQL = `SELECT pg_is_in_recovery(), current_setting('synchronous_standby_names'),
  CASE WHEN pg_is_in_recovery() THEN NULL ELSE pg_current_wal_lsn()::text END,
  r.state, r.sync_state, r.flush_lsn::text
FROM (VALUES (1)) AS one (x)
LEFT JOIN LATERAL (
  SELECT state, sync_state, flush_lsn FROM pg_stat_replication WHERE application_name = $1
  ORDER BY sync_state = 'sync' DESC, flush_lsn DESC NULLS LAST LIMIT 1
) AS r ON true`

// Observe implements DB.
func (p *PG) Observe(ctx context.Context, standby string) (Observation, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	var (
		recovery                bool
		names                   string
		current, state, ss, fls *string
	)
	err := p.pool.QueryRow(ctx, observeSQL, standby).Scan(&recovery, &names, &current, &state, &ss, &fls)
	if err != nil {
		return Observation{}, err
	}
	return observation(recovery, names, current, state, ss, fls)
}

// observation converts the columns of observeSQL; current is NULL only in recovery.
func observation(recovery bool, names string, current, state, syncState, flush *string) (Observation, error) {
	if recovery {
		return Observation{}, ErrNotPrimary
	}
	cur, err := ParseLSN(*current)
	if err != nil {
		return Observation{}, err
	}
	o := Observation{Names: names, Current: cur}
	if state == nil {
		return o, nil // no row: the standby is not connected
	}
	o.Standby = &Standby{State: *state}
	if syncState != nil {
		o.Standby.SyncState = *syncState
	}
	if flush != nil {
		if o.Standby.Flush, err = ParseLSN(*flush); err != nil {
			return Observation{}, err
		}
	}
	return o, nil
}

// Degrade implements DB.
func (p *PG) Degrade(ctx context.Context) error {
	return p.set(ctx, "ALTER SYSTEM SET synchronous_standby_names = ''")
}

// Restore implements DB. The name is checked again here, as it becomes part of the statement (ALTER SYSTEM takes
// no parameters).
func (p *PG) Restore(ctx context.Context, standby string) error {
	if err := CheckStandby(standby); err != nil {
		return err
	}
	return p.set(ctx, `ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 ("`+standby+`")'`)
}

// set runs one ALTER SYSTEM (outside a transaction, as Postgres requires) and reloads the configuration.
func (p *PG) set(ctx context.Context, stmt string) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if _, err := p.pool.Exec(ctx, stmt); err != nil {
		return err
	}
	_, err := p.pool.Exec(ctx, "SELECT pg_reload_conf()")
	return err
}
