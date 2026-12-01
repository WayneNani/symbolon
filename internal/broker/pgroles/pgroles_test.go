package pgroles

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/internal/broker"
)

// EnvURL names the superuser URL of the disposable test cluster (as server/internal/testdb).
const EnvURL = "SYMBOLON_TEST_DATABASE_URL"

func suffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// cluster is a test database with template roles and a broker admin as in docs/broker.md: CREATEROLE, ADMIN
// OPTION on the templates, createrole_self_grant 'set, inherit', pg_signal_backend, member of the owner.
type cluster struct {
	t        *testing.T
	super    *pgx.Conn
	host     string
	port     int
	db       string
	rw, ro   string
	bad      string
	owner    string
	admin    string
	adminPW  string
	conn     broker.PGConn
	roleList []string
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	raw := os.Getenv(EnvURL)
	if raw == "" {
		t.Skip(EnvURL + " is not set; skipping database test")
	}
	ctx := context.Background()
	u, err := url.Parse(raw)
	ok(t, err)
	super, err := pgx.Connect(ctx, raw)
	ok(t, err)
	// The broker's roles are cluster-wide (Live counts them, cleanup drops them): tests in other processes (mutonce
	// runs every test in its own) wait for this one. The lock ends with the connection in cleanup.
	_, err = super.Exec(ctx, "SELECT pg_advisory_lock(7342001)")
	ok(t, err)
	s := suffix()
	c := &cluster{t: t, super: super, host: u.Hostname(), db: "broker_" + s, rw: "tpl_rw_" + s, ro: "tpl_ro_" + s,
		bad: "tpl_bad_" + s, owner: "own_" + s, admin: "badm_" + s, adminPW: "pw-" + s + s}
	c.port, _ = strconv.Atoi(u.Port())
	c.roleList = []string{c.rw, c.ro, c.bad, c.owner, c.admin}
	t.Cleanup(c.cleanup)
	for _, q := range []string{
		"CREATE DATABASE " + c.db,
		"CREATE ROLE " + c.owner + " NOLOGIN",
		"CREATE ROLE " + c.rw + " NOLOGIN",
		"CREATE ROLE " + c.ro + " NOLOGIN",
		"CREATE ROLE " + c.bad + " NOLOGIN CREATEDB",
		"CREATE ROLE " + c.admin + " LOGIN CREATEROLE PASSWORD '" + c.adminPW + "'",
		"GRANT " + c.rw + ", " + c.ro + ", " + c.bad + " TO " + c.admin + " WITH ADMIN OPTION",
		"GRANT " + c.owner + " TO " + c.admin,
		"GRANT pg_signal_backend TO " + c.admin,
		"ALTER ROLE " + c.admin + " SET createrole_self_grant = 'set, inherit'",
		"ALTER DATABASE " + c.db + " OWNER TO " + c.owner,
	} {
		c.exec(super, q)
	}
	dbConn := c.connectAs(t, "postgres", "", true)
	for _, q := range []string{
		"GRANT CREATE, USAGE ON SCHEMA public TO " + c.rw,
		"GRANT USAGE ON SCHEMA public TO " + c.ro,
		"CREATE TABLE public.notes (id int)",
		"ALTER TABLE public.notes OWNER TO " + c.owner,
		"GRANT SELECT ON public.notes TO " + c.ro,
		"GRANT SELECT, INSERT ON public.notes TO " + c.rw,
	} {
		c.exec(dbConn, q)
	}
	_ = dbConn.Close(ctx)
	c.conn = broker.PGConn{Target: &broker.PGTarget{Name: "app", Host: c.host, Port: c.port, Database: c.db,
		TLS: broker.TLSDisable, Owner: c.owner, MaxRoles: 5}, User: c.admin, Password: c.adminPW}
	return c
}

func (c *cluster) exec(conn *pgx.Conn, q string) {
	c.t.Helper()
	if _, err := conn.Exec(context.Background(), q); err != nil {
		c.t.Fatalf("%s: %v", q, err)
	}
}

// connectAs opens a connection to the test database: as the superuser of the URL (super) or as user/password.
func (c *cluster) connectAs(t *testing.T, user, password string, super bool) *pgx.Conn {
	t.Helper()
	conn, err := c.tryConnect(user, password, super)
	ok(t, err)
	return conn
}

func (c *cluster) tryConnect(user, password string, super bool) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(os.Getenv(EnvURL))
	if err != nil {
		return nil, err
	}
	cfg.Database = c.db
	if !super {
		cfg.User, cfg.Password = user, password
	}
	cfg.ConnectTimeout = 5 * time.Second
	return pgx.ConnectConfig(context.Background(), cfg)
}

func (c *cluster) cleanup() {
	ctx := context.Background()
	rows, _ := c.super.Query(ctx, `SELECT rolname FROM pg_roles WHERE starts_with(rolname, $1)`, broker.RolePrefix)
	names, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	_, _ = c.super.Exec(ctx, "DROP DATABASE IF EXISTS "+c.db+" WITH (FORCE)")
	for _, n := range append(names, c.roleList...) {
		_, _ = c.super.Exec(ctx, `DROP ROLE IF EXISTS "`+n+`"`)
	}
	_ = c.super.Close(ctx)
}

func newUser(t *testing.T, roles []string, expires time.Time) (broker.NewPGUser, string) {
	t.Helper()
	pw := "p" + suffix() + suffix() + suffix()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	v, err := crypto.SCRAMSHA256(pw, salt, crypto.MinSCRAMIterations)
	ok(t, err)
	return broker.NewPGUser{Name: broker.RolePrefix + suffix() + suffix(), Verifier: v, Expires: expires,
		ConnLimit: 2, Roles: roles, Comment: "symbolon-broker 00ff"}, pw
}

// TestLifecycle: create a dynamic user, log in with the password whose SCRAM verifier the broker sent, use the
// template's rights, expire it, see its session terminated, its objects reassigned and the role dropped (BR-24…
// BR-26, B8, B9).
func TestLifecycle(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	d := DB{}
	ok(t, d.CheckTemplates(ctx, c.conn, []string{c.rw, c.ro}))
	u, pw := newUser(t, []string{c.rw}, time.Now().Add(time.Hour))
	ok(t, d.Create(ctx, c.conn, u))
	n, err := d.Live(ctx, c.conn)
	ok(t, err)
	if n != 1 {
		t.Fatal(n)
	}
	var attrs struct {
		super, createrole, createdb, login, inherit bool
		limit                                       int
		comment                                     string
	}
	ok(t, c.super.QueryRow(ctx, `SELECT rolsuper, rolcreaterole, rolcreatedb, rolcanlogin, rolinherit, rolconnlimit,
		shobj_description(oid, 'pg_authid') FROM pg_roles WHERE rolname = $1`, u.Name).Scan(&attrs.super,
		&attrs.createrole, &attrs.createdb, &attrs.login, &attrs.inherit, &attrs.limit, &attrs.comment))
	if attrs.super || attrs.createrole || attrs.createdb || !attrs.login || !attrs.inherit || attrs.limit != 2 ||
		attrs.comment != "symbolon-broker 00ff" {
		t.Fatalf("%+v", attrs)
	}
	// The plaintext password never reached the statement: the stored secret is the verifier.
	var stored string
	ok(t, c.super.QueryRow(ctx, `SELECT rolpassword FROM pg_authid WHERE rolname = $1`, u.Name).Scan(&stored))
	if stored != u.Verifier || strings.Contains(stored, pw) {
		t.Fatal("stored password")
	}
	// The job logs in and uses the template's rights; it creates an object of its own.
	job := c.connectAs(t, u.Name, pw, false)
	c.exec(job, "INSERT INTO public.notes VALUES (1)")
	c.exec(job, "CREATE TABLE public.made_by_job (x int)")
	if _, err := job.Exec(ctx, "DROP TABLE public.notes"); err == nil {
		t.Fatal("the job dropped a table it does not own")
	}
	if _, err := c.tryConnect(u.Name, "wrong", false); err == nil {
		t.Fatal("wrong password")
	}
	// Nothing to reap while it is valid.
	dropped, err := d.Reap(ctx, c.conn)
	ok(t, err)
	if len(dropped) != 0 {
		t.Fatal(dropped)
	}
	// It expires: no new login; the reaper ends the open session, reassigns the table and drops the role.
	c.exec(c.super, `ALTER ROLE "`+u.Name+`" VALID UNTIL '2000-01-01'`)
	if _, err := c.tryConnect(u.Name, pw, false); err == nil {
		t.Fatal("expired login")
	}
	dropped, err = d.Reap(ctx, c.conn)
	ok(t, err)
	if len(dropped) != 1 || dropped[0] != u.Name {
		t.Fatal(dropped)
	}
	if _, err := job.Exec(ctx, "SELECT 1"); err == nil {
		t.Fatal("the session survived the reaper")
	}
	var owner string
	dbc := c.connectAs(t, "", "", true)
	defer func() { _ = dbc.Close(ctx) }()
	ok(t, dbc.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE tablename = 'made_by_job'`).Scan(&owner))
	if owner != c.owner {
		t.Fatal(owner)
	}
	var exists bool
	ok(t, c.super.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, u.Name).Scan(&exists))
	if exists {
		t.Fatal("role not dropped")
	}
	n, err = d.Live(ctx, c.conn)
	ok(t, err)
	if n != 0 {
		t.Fatal(n)
	}
}

// TestReapAfterCrash: users created with a past expiry (a broker that crashed before reaping) are dropped by the
// next reaper; one that cannot be dropped is reported and the others still go. Without an owner the objects are
// dropped with the role.
func TestReapAfterCrash(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	d := DB{}
	c.conn.Target.Owner = ""
	a, _ := newUser(t, []string{c.ro}, time.Now().Add(-time.Minute))
	b, _ := newUser(t, []string{c.ro}, time.Now().Add(-time.Minute))
	ok(t, d.Create(ctx, c.conn, a))
	ok(t, d.Create(ctx, c.conn, b))
	// b owns an object in another database, which this target's reaper cannot drop.
	other := "broker_o_" + suffix()
	c.exec(c.super, "CREATE DATABASE "+other)
	defer func() { _, _ = c.super.Exec(ctx, "DROP DATABASE IF EXISTS "+other+" WITH (FORCE)") }()
	c.exec(c.super, `ALTER DATABASE `+other+` OWNER TO "`+b.Name+`"`)
	dropped, err := d.Reap(ctx, c.conn)
	if err == nil || len(dropped) != 1 || dropped[0] != a.Name {
		t.Fatal(dropped, err)
	}
	c.exec(c.super, "ALTER DATABASE "+other+" OWNER TO postgres")
	dropped, err = d.Reap(ctx, c.conn)
	ok(t, err)
	if len(dropped) != 1 || dropped[0] != b.Name {
		t.Fatal(dropped)
	}
}

// TestTemplateCheck: BR-27 (B10).
func TestTemplateCheck(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	d := DB{}
	ok(t, d.CheckTemplates(ctx, c.conn, []string{c.rw}))
	for name, roles := range map[string][]string{
		"createdb":   {c.bad},
		"missing":    {"tpl_missing_" + suffix()},
		"can log in": {c.admin},
		"superuser":  {"postgres"},
	} {
		if err := d.CheckTemplates(ctx, c.conn, roles); !errors.Is(err, ErrTemplate) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Transitively: a template that is a member of a privileged role.
	c.exec(c.super, "GRANT "+c.bad+" TO "+c.ro)
	if err := d.CheckTemplates(ctx, c.conn, []string{c.ro}); !errors.Is(err, ErrTemplate) {
		t.Fatal(err)
	}
	// Built-in roles (pg_*), directly or transitively: pg_execute_server_program runs programs as the database's OS
	// user, the file roles read and write its files, the others reach all data or other sessions.
	mid := "tpl_mid_" + suffix()
	via := "tpl_via_" + suffix()
	c.roleList = append(c.roleList, mid, via)
	c.exec(c.super, "CREATE ROLE "+mid+" NOLOGIN")
	c.exec(c.super, "CREATE ROLE "+via+" NOLOGIN IN ROLE "+mid)
	for _, builtin := range []string{"pg_execute_server_program", "pg_write_server_files", "pg_read_server_files",
		"pg_write_all_data", "pg_read_all_data", "pg_signal_backend", "pg_monitor"} {
		tpl := "tpl_b_" + suffix()
		c.roleList = append(c.roleList, tpl)
		c.exec(c.super, "CREATE ROLE "+tpl+" NOLOGIN IN ROLE "+builtin)
		if err := d.CheckTemplates(ctx, c.conn, []string{tpl}); !errors.Is(err, ErrTemplate) {
			t.Errorf("%s: %v", builtin, err)
		}
		ok(t, d.CheckTemplates(ctx, c.conn, []string{via}))
		c.exec(c.super, "GRANT "+builtin+" TO "+mid)
		if err := d.CheckTemplates(ctx, c.conn, []string{via}); !errors.Is(err, ErrTemplate) {
			t.Errorf("%s via %s: %v", builtin, mid, err)
		}
		c.exec(c.super, "REVOKE "+builtin+" FROM "+mid)
	}
	// The owner must exist and must not be a superuser.
	c.conn.Target.Owner = "postgres"
	if err := d.CheckTemplates(ctx, c.conn, []string{c.rw}); !errors.Is(err, ErrTemplate) {
		t.Fatal(err)
	}
	c.conn.Target.Owner = "own_missing_" + suffix()
	if err := d.CheckTemplates(ctx, c.conn, []string{c.rw}); !errors.Is(err, ErrTemplate) {
		t.Fatal(err)
	}
}

// TestConnectFailures: wrong credentials, TLS required where the server offers none, a CA bundle without
// certificates.
func TestConnectFailures(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	d := DB{}
	bad := c.conn
	bad.Password = "wrong"
	u, _ := newUser(t, []string{c.rw}, time.Now().Add(time.Hour))
	if err := d.Create(ctx, bad, u); err == nil {
		t.Fatal("wrong password")
	}
	if _, err := d.Live(ctx, bad); err == nil {
		t.Fatal("live")
	}
	if _, err := d.Reap(ctx, bad); err == nil {
		t.Fatal("reap")
	}
	if err := d.CheckTemplates(ctx, bad, []string{c.rw}); err == nil {
		t.Fatal("templates")
	}
	tlsTarget := *c.conn.Target
	tlsTarget.TLS = broker.TLSVerifyFull
	tc := c.conn
	tc.Target = &tlsTarget
	if _, err := Connect(ctx, tc); err == nil || strings.Contains(err.Error(), "holds no PEM") {
		t.Fatal("TLS against a server without TLS", err)
	}
	tc.CAPEM = []byte("x")
	if _, err := Connect(ctx, tc); err == nil || !strings.Contains(err.Error(), "holds no PEM") {
		t.Fatal("CA without certificates", err)
	}
	tc.CAPEM = testCA(t)
	if _, err := Connect(ctx, tc); err == nil {
		t.Fatal("TLS with a CA against a server without TLS")
	}
	// A statement that fails inside the transaction rolls it back.
	u2, _ := newUser(t, []string{"tpl_missing_" + suffix()}, time.Now().Add(time.Hour))
	if err := d.Create(ctx, c.conn, u2); err == nil {
		t.Fatal("missing template")
	}
	var exists bool
	ok(t, c.super.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, u2.Name).Scan(&exists))
	if exists {
		t.Fatal("not rolled back")
	}
	// The connect hook.
	calls := 0
	d2 := DB{Connect: func(ctx context.Context, c broker.PGConn) (*pgx.Conn, error) {
		calls++
		return Connect(ctx, c)
	}}
	if _, err := d2.Live(ctx, c.conn); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
}

// TestReapFailures: an admin without the rights to end sessions or to clean up, a cancelled context, an owner
// that does not exist: every failure is reported, nothing is dropped half.
func TestReapFailures(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	d := DB{}
	u, pw := newUser(t, []string{c.ro}, time.Now().Add(time.Hour))
	ok(t, d.Create(ctx, c.conn, u))
	job := c.connectAs(t, u.Name, pw, false)
	defer func() { _ = job.Close(ctx) }()
	c.exec(c.super, `ALTER ROLE "`+u.Name+`" VALID UNTIL '2000-01-01'`)
	// Without pg_signal_backend and without the membership in the dynamic user, the admin cannot end its session.
	c.exec(c.super, "REVOKE pg_signal_backend FROM "+c.admin)
	c.exec(c.super, `REVOKE "`+u.Name+`" FROM `+c.admin+` CASCADE`)
	if dropped, err := d.Reap(ctx, c.conn); err == nil || len(dropped) != 0 {
		t.Fatal(dropped, err)
	}
	c.exec(c.super, "GRANT pg_signal_backend TO "+c.admin)
	// The owner does not exist: REASSIGN fails inside the transaction.
	missing := *c.conn.Target
	missing.Owner = "own_missing_" + suffix()
	mc := c.conn
	mc.Target = &missing
	if dropped, err := d.Reap(ctx, mc); err == nil || len(dropped) != 0 {
		t.Fatal(dropped, err)
	}
	// A context that ends after the connection was opened.
	cctx, cancel := context.WithCancel(ctx)
	d2 := DB{Connect: func(_ context.Context, pc broker.PGConn) (*pgx.Conn, error) {
		conn, err := Connect(ctx, pc)
		cancel()
		return conn, err
	}}
	if _, err := d2.Reap(cctx, c.conn); err == nil {
		t.Fatal("cancelled")
	}
	// An invalid user is refused before any connection.
	if err := (DB{}).Create(ctx, c.conn, broker.NewPGUser{Name: "x"}); !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
	// Without an owner the template check needs no owner.
	noOwner := *c.conn.Target
	noOwner.Owner = ""
	nc := c.conn
	nc.Target = &noOwner
	ok(t, d.CheckTemplates(ctx, nc, []string{c.rw}))
}

// TestConnectEnvironment: a broken PG* environment fails the configuration (nothing else comes from it).
func TestConnectEnvironment(t *testing.T) {
	t.Setenv("PGPORT", "not-a-port")
	if _, err := Connect(context.Background(), broker.PGConn{Target: &broker.PGTarget{Host: "127.0.0.1", Port: 1,
		Database: "x", TLS: broker.TLSDisable}}); err == nil {
		t.Fatal("broken environment")
	}
}

// TestStatements: every embedded value is checked against its alphabet before a statement is built (B8).
func TestStatements(t *testing.T) {
	good := broker.NewPGUser{Name: broker.RolePrefix + "0011223344556677",
		Verifier: "SCRAM-SHA-256$4096:abc=$def+/:ghi", Expires: time.Unix(2_000_000_000, 0), ConnLimit: 3,
		Roles: []string{"app_rw", "app_ro"}, Comment: "symbolon-broker 00ff"}
	s, err := CreateStatements(good)
	ok(t, err)
	want := `CREATE ROLE "symbolon_broker_0011223344556677" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE ` +
		`NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 3 PASSWORD 'SCRAM-SHA-256$4096:abc=$def+/:ghi' ` +
		`VALID UNTIL '2033-05-18T03:33:20Z' IN ROLE "app_rw", "app_ro"`
	if len(s) != 2 || s[0] != want || s[1] != `COMMENT ON ROLE "symbolon_broker_0011223344556677" IS 'symbolon-broker 00ff'` {
		t.Fatalf("%q", s)
	}
	for name, mod := range map[string]func(*broker.NewPGUser){
		"name quote":          func(u *broker.NewPGUser) { u.Name = `x"; DROP ROLE postgres; --` },
		"name not dynamic":    func(u *broker.NewPGUser) { u.Name = "app_rw" },
		"name short":          func(u *broker.NewPGUser) { u.Name = broker.RolePrefix + "00" },
		"name without prefix": func(u *broker.NewPGUser) { u.Name = "0011223344556677" },
		"name upper hex":      func(u *broker.NewPGUser) { u.Name = broker.RolePrefix + "001122334455667G" },
		"verifier quote":      func(u *broker.NewPGUser) { u.Verifier = "SCRAM-SHA-256$4096:a'b" },
		"verifier plain":      func(u *broker.NewPGUser) { u.Verifier = "password" },
		"comment quote":       func(u *broker.NewPGUser) { u.Comment = "x'; DROP" },
		"no roles":            func(u *broker.NewPGUser) { u.Roles = nil },
		"role quote":          func(u *broker.NewPGUser) { u.Roles = []string{`a"b`} },
		"role dynamic":        func(u *broker.NewPGUser) { u.Roles = []string{broker.RolePrefix + "0011223344556677"} },
		"role upper":          func(u *broker.NewPGUser) { u.Roles = []string{"App"} },
		"role with a space":   func(u *broker.NewPGUser) { u.Roles = []string{"a b"} },
	} {
		u := good
		mod(&u)
		if _, err := CreateStatements(u); !errors.Is(err, ErrValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
	d, err := DropStatements(good.Name, "app_owner")
	ok(t, err)
	if len(d) != 2 || d[0] != `REASSIGN OWNED BY "symbolon_broker_0011223344556677" TO "app_owner"` ||
		d[1] != `DROP OWNED BY "symbolon_broker_0011223344556677"` {
		t.Fatalf("%q", d)
	}
	if d, _ := DropStatements(good.Name, ""); len(d) != 1 {
		t.Fatal(d)
	}
	if _, err := DropStatements("app_rw", ""); !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
	if _, err := DropStatements(good.Name, `o"wner`); !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
	// A hostile name in the database is never dropped.
	if err := drop(context.Background(), nil, `symbolon_broker_x"`, ""); !errors.Is(err, ErrValue) {
		t.Fatal(err)
	}
}

// testCA returns a self-signed certificate in PEM (any certificate will do for the pool).
func testCA(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	ok(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
