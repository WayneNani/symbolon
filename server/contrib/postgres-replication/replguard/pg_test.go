package replguard

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

func TestCheckStandby(t *testing.T) {
	for _, ok := range []string{"symbolon_standby", "a", "node_b2", strings.Repeat("x", 63)} {
		if err := CheckStandby(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", strings.Repeat("x", 64), "Standby", "node-b", `a")`, "a'b", "a b", "ä"} {
		if err := CheckStandby(bad); !errors.Is(err, ErrStandbyName) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestObservation(t *testing.T) {
	str := func(s string) *string { return &s }
	o, err := observation(false, "x", str("0/10"), nil, nil, nil)
	if err != nil || o.Names != "x" || o.Current != 0x10 || o.Standby != nil {
		t.Fatalf("no row: %+v %v", o, err)
	}
	o, err = observation(false, "", str("0/10"), str("startup"), nil, nil)
	if err != nil || *o.Standby != (Standby{State: "startup"}) {
		t.Fatalf("row without sync state and flush: %+v %v", o, err)
	}
	o, err = observation(false, "", str("0/10"), str("streaming"), str("sync"), str("0/F"))
	if err != nil || *o.Standby != (Standby{State: "streaming", SyncState: "sync", Flush: 0xF}) {
		t.Fatalf("full row: %+v %v", o, err)
	}
	if _, err := observation(true, "", nil, nil, nil, nil); !errors.Is(err, ErrNotPrimary) {
		t.Fatalf("in recovery: %v", err)
	}
	if _, err := observation(false, "", str("junk"), nil, nil, nil); !errors.Is(err, ErrLSN) {
		t.Fatalf("bad current: %v", err)
	}
	if _, err := observation(false, "", str("0/10"), str("streaming"), str("sync"), str("junk")); !errors.Is(err, ErrLSN) {
		t.Fatalf("bad flush: %v", err)
	}
}

func TestCheckTLS(t *testing.T) {
	good := &tls.Config{ServerName: "db"}
	if err := checkTLS(pgconn.Config{TLSConfig: good, Fallbacks: []*pgconn.FallbackConfig{{TLSConfig: good}}}); err != nil {
		t.Fatal(err)
	}
	bad := []pgconn.Config{
		{},
		{TLSConfig: &tls.Config{InsecureSkipVerify: true}},
		{TLSConfig: good, Fallbacks: []*pgconn.FallbackConfig{{}}},
		{TLSConfig: good, Fallbacks: []*pgconn.FallbackConfig{{TLSConfig: good}, {}}},
	}
	for i, c := range bad {
		if err := checkTLS(c); !errors.Is(err, ErrInsecureDB) {
			t.Errorf("%d: %v", i, err)
		}
	}
}

func TestOpenPG(t *testing.T) {
	ctx := context.Background()
	if _, err := OpenPG(ctx, "postgres://u@db.example.org/x?sslmode=bogus", false); err == nil {
		t.Fatal("bad URL accepted")
	}
	for _, mode := range []string{"disable", "require", "prefer"} {
		if _, err := OpenPG(ctx, "postgres://u@db.example.org/x?sslmode="+mode, true); !errors.Is(err, ErrInsecureDB) {
			t.Errorf("%s: %v", mode, err)
		}
	}
	p, err := OpenPG(ctx, "postgres://u@db.example.org/x?sslmode=verify-full", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.pool.Config().ConnConfig
	if cfg.ConnectTimeout != opTimeout || cfg.RuntimeParams["application_name"] != "symbolon-replguard" ||
		p.pool.Config().MaxConns != 1 {
		t.Fatalf("%+v", cfg)
	}
	p.Close()
	p, err = OpenPG(ctx, "postgres://u@db.example.org/x?sslmode=disable&connect_timeout=2", false)
	if err != nil {
		t.Fatal(err)
	}
	if p.pool.Config().ConnConfig.ConnectTimeout != 2*time.Second {
		t.Fatal(p.pool.Config().ConnConfig.ConnectTimeout)
	}
	p.Close()
}

// guardURLs creates the role repl_guard (testdata/repl_guard.sql) on the test cluster (server/internal/testdb's
// superuser URL) and returns that URL and the one of repl_guard, or skips without a test cluster. The guard connects
// to the superuser URL's database (postgres in CI), where the script granted EXECUTE on pg_reload_conf: a function
// grant holds in one database only. The advisory lock is the one testdb holds for its cluster roles, so concurrent
// test packages never change roles at the same time. cmd/symbolon-replguard's tests do the same (guardURL).
func guardURLs(t *testing.T) (admin, guard string) {
	t.Helper()
	admin = os.Getenv(testdb.EnvURL)
	if admin == "" {
		t.Skip(testdb.EnvURL + " is not set; skipping database test")
	}
	sql, err := os.ReadFile("testdata/repl_guard.sql")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("test database unreachable: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, stmt := range []string{"select pg_advisory_lock(7411)", string(sql), "select pg_advisory_unlock(7411)"} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("repl_guard", "repl_guard")
	return admin, u.String()
}

// isolate prepares the cluster for a test that sets synchronous_standby_names. Without a standby such a setting
// makes every commit of the cluster wait, also those of other test packages running at the same time, and a test
// killed in between (a timeout in mutation testing) would leave the cluster blocked. So the cluster's
// synchronous_commit becomes 'local' first: no commit waits for a standby, and the guard still sees the setting.
// The advisory lock serialises these tests across processes and goes with the session, so a killed test leaves no
// lock; a setting left by a killed test is removed here. Cleanup resets synchronous_standby_names before
// synchronous_commit, in one reload.
func isolate(t *testing.T, admin *PG) {
	t.Helper()
	ctx := context.Background()
	exec := func(stmt string) {
		t.Helper()
		if _, err := admin.pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	exec("SELECT pg_advisory_lock(7412)")
	t.Cleanup(func() { _, _ = admin.pool.Exec(ctx, "SELECT pg_advisory_unlock(7412)") })
	t.Cleanup(func() {
		for _, stmt := range []string{"ALTER SYSTEM RESET synchronous_standby_names", "ALTER SYSTEM RESET synchronous_commit",
			"SELECT pg_reload_conf()"} {
			if _, err := admin.pool.Exec(ctx, stmt); err != nil {
				t.Errorf("%s: %v", stmt, err)
			}
		}
	})
	exec("ALTER SYSTEM RESET synchronous_standby_names")
	exec("ALTER SYSTEM SET synchronous_commit = 'local'")
	exec("SELECT pg_reload_conf()")
	waitSetting(t, admin, "synchronous_commit", func(v string) bool { return v == "local" })
	time.Sleep(100 * time.Millisecond) // the other sessions reload when they are next idle
}

// waitSetting waits until the admin session sees a value of the parameter that ok accepts.
func waitSetting(t *testing.T, admin *PG, name string, ok func(string) bool) {
	t.Helper()
	for i := 0; ; i++ {
		var v string
		if err := admin.pool.QueryRow(context.Background(), "SELECT current_setting($1)", name).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if ok(v) {
			return
		}
		if i == 100 {
			t.Fatalf("%s is still %q", name, v)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func openPG(t *testing.T, u string) *PG {
	t.Helper()
	p, err := OpenPG(context.Background(), u, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// TestRoleRights: repl_guard observes the replication state, may set synchronous_standby_names and reload, and
// nothing else of the kind.
func TestRoleRights(t *testing.T) {
	adminURL, guardURL := guardURLs(t)
	ctx := context.Background()
	admin, g := openPG(t, adminURL), openPG(t, guardURL)
	isolate(t, admin)
	if got := autoConf(t, admin); got != "-" {
		t.Fatalf("left over: %q", got)
	}

	var super bool
	if err := g.pool.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super); err != nil || super {
		t.Fatalf("superuser %v %v", super, err)
	}
	o, err := g.Observe(ctx, "symbolon_test_absent")
	if err != nil || o.Standby != nil || o.Current == 0 {
		t.Fatalf("observe: %+v %v", o, err)
	}
	if err := g.Degrade(ctx); err != nil {
		t.Fatalf("degrade: %v", err)
	}
	if got := autoConf(t, admin); got != "" {
		t.Fatalf("after degrade %q", got)
	}
	err = g.Restore(ctx, "symbolon_test_absent")
	if got := autoConf(t, admin); err != nil || got != `FIRST 1 ("symbolon_test_absent")` {
		t.Fatalf("restore: %q %v", autoConf(t, admin), err)
	}
	if err := g.Restore(ctx, `x")`); !errors.Is(err, ErrStandbyName) {
		t.Fatalf("bad name: %v", err)
	}
	for _, stmt := range []string{"ALTER SYSTEM SET work_mem = '8MB'", "ALTER SYSTEM RESET ALL",
		"ALTER SYSTEM SET synchronous_commit = 'off'", "SELECT pg_read_file('postgresql.conf')",
		"SELECT pg_rotate_logfile()", "CREATE ROLE replguard_x"} {
		if _, err := g.pool.Exec(ctx, stmt); !insufficient(err) {
			t.Errorf("%s: %v", stmt, err)
		}
	}
	// errors of the statements surface: a role without the grants (app_owner) can neither switch nor reload
	if err := g.set(ctx, "ALTER SYSTEM SET work_mem = '8MB'"); !insufficient(err) {
		t.Fatalf("set: %v", err)
	}
	u, err := url.Parse(guardURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("app_owner", "app_owner")
	owner := openPG(t, u.String())
	if err := owner.Degrade(ctx); !insufficient(err) {
		t.Fatalf("degrade without the grant: %v", err)
	}
	if err := owner.Restore(ctx, "symbolon_test_absent"); !insufficient(err) {
		t.Fatalf("restore without the grant: %v", err)
	}
	if err := owner.set(ctx, "SELECT 1"); !insufficient(err) {
		t.Fatalf("reload without the grant: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := g.Observe(cctx, "x"); err == nil {
		t.Fatal("cancelled observe succeeded")
	}
	c, err := OpenPG(ctx, guardURL, false)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := c.Observe(ctx, "x"); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("observe after close: %v", err)
	}
}

func insufficient(err error) bool {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return false
	}
	return pe.Code == "42501"
}

// autoConf is synchronous_standby_names as written by ALTER SYSTEM (postgresql.auto.conf), "-" when absent.
func autoConf(t *testing.T, admin *PG) string {
	t.Helper()
	var v *string
	err := admin.pool.QueryRow(context.Background(), `SELECT (SELECT setting FROM pg_file_settings
	  WHERE name = 'synchronous_standby_names' AND sourcefile LIKE '%postgresql.auto.conf' ORDER BY seqno DESC LIMIT 1)`).Scan(&v)
	if err != nil {
		t.Fatal(err)
	}
	if v == nil {
		return "-"
	}
	return *v
}

// TestGuardDegradesWithoutStandby: synchronous replication to a standby that never connects; the guard, as
// repl_guard, switches to asynchronous after the timeout, and a commit that asks for synchronous replication goes
// through. The timeout is shorter than the command allows, to keep the test short.
func TestGuardDegradesWithoutStandby(t *testing.T) {
	const timeout = 500 * time.Millisecond
	adminURL, guardURL := guardURLs(t)
	ctx := context.Background()
	admin, db := openPG(t, adminURL), openPG(t, guardURL)
	isolate(t, admin)
	if _, err := admin.pool.Exec(ctx, `ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 ("symbolon_test_absent")'`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.pool.Exec(ctx, "SELECT pg_reload_conf()"); err != nil {
		t.Fatal(err)
	}
	// Once the admin session sees the new value, the postmaster has it, and the guard's new connection inherits it.
	waitSetting(t, admin, "synchronous_standby_names", func(v string) bool { return v != "" })
	path := filepath.Join(t.TempDir(), "state.json")
	g := &Guard{DB: db, Standby: "symbolon_test_absent", StatePath: path,
		Params: Params{Timeout: timeout, CatchUp: DefaultCatchUp, MaxLag: DefaultMaxLag},
		Log:    slog.New(slog.DiscardHandler)}
	start := time.Now()
	for g.state.Mode != ModeDegraded {
		if time.Since(start) > 5*time.Second {
			t.Fatalf("not degraded: %+v", g.state)
		}
		g.Tick(ctx)
		time.Sleep(50 * time.Millisecond)
	}
	if !g.state.Since.After(start.Add(timeout)) {
		t.Fatalf("degraded at %v, started %v", g.state.Since, start)
	}
	if got := autoConf(t, admin); got != "" {
		t.Fatalf("setting %q", got)
	}
	if f := readState(t, path); f.Mode != "degraded" {
		t.Fatalf("state file %+v", f)
	}
	// a commit that asks for synchronous replication does not wait for the absent standby any more
	waitSetting(t, admin, "synchronous_standby_names", func(v string) bool { return v == "" })
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := admin.pool.Begin(wctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range []string{"SET LOCAL synchronous_commit = on", "CREATE TEMP TABLE replguard_commit (x int)"} {
		if _, err := tx.Exec(wctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(wctx); err != nil {
		t.Fatalf("commit waits: %v", err)
	}
}
