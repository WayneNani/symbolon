// Package pgroles is the Postgres driver of the broker's dynamic users (spec/22-broker.md BR-24…BR-27): it creates
// users in one transaction, checks template roles, counts live users and reaps expired ones. It is the only package
// outside server/ that imports pgx (depguard): the broker is a separate program that needs a database client, and
// pgx is the driver the server already vets. Statements cannot take parameters for utility commands, so every
// embedded value is checked against a fixed alphabet right before the statement is built.
package pgroles

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/WayneNani/symbolon/internal/broker"
)

// ConnectTimeout bounds a connection to a target.
const ConnectTimeout = 10 * time.Second

// SearchPath is the search_path of the admin connection (BR-24): the catalog first and nothing a job can create
// objects in (pg_temp is listed last so that it is not searched first for relations; functions and operators are
// never looked up in it).
const SearchPath = "pg_catalog, pg_temp"

// The broker's queries. Every function, operator and relation is qualified with pg_catalog (BR-24): a planted
// overload in a schema of any search_path never runs as the admin.
const (
	// liveSQL counts the dynamic users whose VALID UNTIL is in the future.
	liveSQL = `SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles
	WHERE pg_catalog.starts_with(rolname::pg_catalog.text, $1::pg_catalog.text)
		AND rolvaliduntil OPERATOR(pg_catalog.>) pg_catalog.now()`
	// expiredSQL lists the dynamic users whose VALID UNTIL has passed.
	expiredSQL = `SELECT rolname::pg_catalog.text FROM pg_catalog.pg_roles
	WHERE pg_catalog.starts_with(rolname::pg_catalog.text, $1::pg_catalog.text)
		AND rolvaliduntil IS NOT NULL AND rolvaliduntil OPERATOR(pg_catalog.<=) pg_catalog.now() ORDER BY 1`
	// terminateSQL ends the sessions of one user.
	terminateSQL = `SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity
	WHERE usename OPERATOR(pg_catalog.=) $1::pg_catalog.name`
	// ownerSQL reads whether the owner is a superuser.
	ownerSQL = `SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) $1::pg_catalog.name`
)

// Errors of this package (never with secret material).
var (
	// ErrTemplate reports a template role or owner that violates BR-27.
	ErrTemplate = errors.New("pgroles: template role not acceptable")
	// ErrValue reports a value that does not fit its alphabet (a bug or a hostile name in the database).
	ErrValue = errors.New("pgroles: value outside its alphabet")
)

// Alphabets of embedded values.
const (
	verifierAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=$:-"
	nameHex          = "0123456789abcdef"
	commentAlphabet  = "abcdefghijklmnopqrstuvwxyz0123456789- "
)

// DB implements broker.DynamicDB with pgx. The zero value connects with Connect.
type DB struct {
	// Connect opens a connection; nil means Connect.
	Connect func(ctx context.Context, c broker.PGConn) (*pgx.Conn, error)
}

var _ broker.DynamicDB = DB{}

// Connect opens a connection to the target of c as its admin: TLS verify-full with the CA bundle (or the system
// roots), or no TLS where the policy allows it (loopback, BR-11). Nothing comes from PG* environment variables.
func Connect(ctx context.Context, c broker.PGConn) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	t := c.Target
	cfg.Host, cfg.Port, cfg.Database = t.Host, uint16(t.Port), t.Database //nolint:gosec // G115: the port is 1…65535
	cfg.User, cfg.Password = c.User, c.Password
	cfg.Fallbacks, cfg.ConnectTimeout = nil, ConnectTimeout
	// search_path: no schema a job can write to is searched, also not for an unqualified name a later change adds
	// (BR-24); every statement below qualifies its functions, operators and relations anyway.
	cfg.RuntimeParams = map[string]string{"application_name": "symbolon-broker", "search_path": SearchPath}
	cfg.TLSConfig = nil
	if t.TLS == broker.TLSVerifyFull {
		tc := &tls.Config{ServerName: t.Host, MinVersion: tls.VersionTLS12}
		if len(c.CAPEM) != 0 {
			tc.RootCAs = x509.NewCertPool()
			if !tc.RootCAs.AppendCertsFromPEM(c.CAPEM) {
				return nil, errors.New("pgroles: the CA bundle holds no PEM certificate")
			}
		}
		cfg.TLSConfig = tc
	}
	return pgx.ConnectConfig(ctx, cfg)
}

func (d DB) connect(ctx context.Context, c broker.PGConn) (*pgx.Conn, error) {
	if d.Connect != nil {
		return d.Connect(ctx, c)
	}
	return Connect(ctx, c)
}

// ident quotes an identifier of broker.Identifier (dynamic users' names are such identifiers).
func ident(s string) (string, error) {
	if !broker.Identifier(s) {
		return "", ErrValue
	}
	return `"` + s + `"`, nil
}

// dynamicName reports whether s is RolePrefix followed by 16 lowercase hex digits.
func dynamicName(s string) bool {
	hex, ok := strings.CutPrefix(s, broker.RolePrefix)
	if !ok {
		return false
	}
	if len(hex) != 16 {
		return false
	}
	return only(hex, nameHex)
}

// only reports whether every byte of s is in alphabet.
func only(s, alphabet string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// literal quotes a value that consists of alphabet only.
func literal(s, alphabet string) (string, error) {
	if !only(s, alphabet) {
		return "", ErrValue
	}
	return "'" + s + "'", nil
}

// CreateStatements returns the statements of BR-24 for u.
func CreateStatements(u broker.NewPGUser) ([]string, error) {
	if !dynamicName(u.Name) {
		return nil, ErrValue
	}
	name := `"` + u.Name + `"` // RolePrefix and hex digits only
	if !strings.HasPrefix(u.Verifier, "SCRAM-SHA-256$") {
		return nil, ErrValue
	}
	pw, err := literal(u.Verifier, verifierAlphabet)
	if err != nil {
		return nil, err
	}
	until := "'" + u.Expires.UTC().Format(time.RFC3339) + "'"
	comment, err := literal(u.Comment, commentAlphabet)
	if err != nil {
		return nil, err
	}
	if len(u.Roles) == 0 {
		return nil, ErrValue
	}
	roles := make([]string, 0, len(u.Roles))
	for _, r := range u.Roles {
		q, err := ident(r)
		if err != nil {
			return nil, err
		}
		if dynamicName(r) {
			return nil, ErrValue
		}
		roles = append(roles, q)
	}
	create := "CREATE ROLE " + name + " WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS" +
		" INHERIT CONNECTION LIMIT " + strconv.Itoa(u.ConnLimit) + " PASSWORD " + pw + " VALID UNTIL " + until +
		" IN ROLE " + strings.Join(roles, ", ")
	return []string{create, "COMMENT ON ROLE " + name + " IS " + comment}, nil
}

// Create implements broker.DynamicDB: the statements of BR-24 in one transaction.
func (d DB) Create(ctx context.Context, c broker.PGConn, u broker.NewPGUser) error {
	stmts, err := CreateStatements(u)
	if err != nil {
		return err
	}
	conn, err := d.connect(ctx, c)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return err
			}
		}
		return nil
	})
}

// Live implements broker.DynamicDB: the dynamic users whose VALID UNTIL is in the future.
func (d DB) Live(ctx context.Context, c broker.PGConn) (int, error) {
	conn, err := d.connect(ctx, c)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var n int
	err = conn.QueryRow(ctx, liveSQL, broker.RolePrefix).Scan(&n)
	return n, err
}

// templateSQL counts, for one role, the roles it is (transitively, whatever the INHERIT and SET options of each
// grant) a member of, itself included, that BR-27 forbids: roles with SUPERUSER, CREATEROLE, CREATEDB, REPLICATION
// or BYPASSRLS, and every built-in role (the prefix pg_ is reserved for them: pg_execute_server_program runs
// programs as the server's OS user, pg_read_server_files and pg_write_server_files reach its files,
// pg_read_all_data and pg_write_all_data every table, pg_signal_backend other sessions); and it returns whether the
// role itself can log in. No row: the role does not exist.
const templateSQL = `WITH RECURSIVE r(oid) AS (
	SELECT oid FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) $1::pg_catalog.name
	UNION SELECT m.roleid FROM pg_catalog.pg_auth_members m JOIN r ON m.member OPERATOR(pg_catalog.=) r.oid)
SELECT t.rolcanlogin, (SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles p JOIN r ON p.oid OPERATOR(pg_catalog.=) r.oid
	WHERE p.rolsuper OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication OR p.rolbypassrls
		OR pg_catalog.starts_with(p.rolname::pg_catalog.text, 'pg_'::pg_catalog.text))
FROM pg_catalog.pg_roles t WHERE t.rolname OPERATOR(pg_catalog.=) $1::pg_catalog.name`

// CheckTemplates implements broker.DynamicDB (BR-27): every template exists, is NOLOGIN and reaches no role with
// SUPERUSER, CREATEROLE, CREATEDB, REPLICATION or BYPASSRLS and no built-in pg_* role; the owner, if set, exists
// and is no superuser.
func (d DB) CheckTemplates(ctx context.Context, c broker.PGConn, roles []string) error {
	conn, err := d.connect(ctx, c)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for _, r := range roles {
		var login bool
		var bad int
		if err := conn.QueryRow(ctx, templateSQL, r).Scan(&login, &bad); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrTemplate, r, err)
		}
		if login {
			return fmt.Errorf("%w: %s can log in", ErrTemplate, r)
		}
		if bad != 0 {
			return fmt.Errorf("%w: %s reaches a privileged role", ErrTemplate, r)
		}
	}
	if c.Target.Owner == "" {
		return nil
	}
	var super bool
	if err := conn.QueryRow(ctx, ownerSQL, c.Target.Owner).Scan(&super); err != nil {
		return fmt.Errorf("%w: owner %s: %w", ErrTemplate, c.Target.Owner, err)
	}
	if super {
		return fmt.Errorf("%w: owner %s is a superuser", ErrTemplate, c.Target.Owner)
	}
	return nil
}

// Reap implements broker.DynamicDB (BR-26): for every dynamic user whose VALID UNTIL has passed it terminates the
// sessions, reassigns (to the owner) and drops its objects in this database, then drops the role. A failure of one
// user does not stop the others; the names dropped and the errors are returned.
func (d DB) Reap(ctx context.Context, c broker.PGConn) ([]string, error) {
	conn, err := d.connect(ctx, c)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	rows, err := conn.Query(ctx, expiredSQL, broker.RolePrefix)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var dropped []string
	var errs []error
	for _, n := range names {
		if err := drop(ctx, conn, n, c.Target.Owner); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
			continue
		}
		dropped = append(dropped, n)
	}
	return dropped, errors.Join(errs...)
}

// DropStatements returns the statements that clean up the objects of a dynamic user in one database.
func DropStatements(name, owner string) ([]string, error) {
	if !dynamicName(name) {
		return nil, ErrValue
	}
	q, _ := ident(name) // a dynamic name always quotes
	var out []string
	if owner != "" {
		o, err := ident(owner)
		if err != nil {
			return nil, err
		}
		out = append(out, "REASSIGN OWNED BY "+q+" TO "+o)
	}
	return append(out, "DROP OWNED BY "+q), nil
}

// drop ends the sessions of a dynamic user, cleans up its objects (one transaction) and drops it.
func drop(ctx context.Context, conn *pgx.Conn, name, owner string) error {
	stmts, err := DropStatements(name, owner)
	if err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, terminateSQL, name); err != nil {
		return err // without pg_signal_backend or the privileges of the user (docs/broker.md)
	}
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	q, _ := ident(name)
	_, err = conn.Exec(ctx, "DROP ROLE "+q)
	return err
}
