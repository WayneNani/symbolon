package main

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func files(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		v, ok := m[p]
		if !ok {
			return nil, errors.New("no such file")
		}
		return []byte(v), nil
	}
}

func base() map[string]string {
	return map[string]string{"SYMBOLON_REPLGUARD_DATABASE_URL": "postgres://repl_guard@db.example.org/postgres",
		"SYMBOLON_REPLGUARD_STATE": "/run/symbolon-replguard/state.json"}
}

var noon = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func clock() time.Time { return noon }

// noTicks is a ticker that never fires.
func noTicks(time.Duration) (<-chan time.Time, func()) { return nil, func() {} }

func TestLoadConfig(t *testing.T) {
	c, err := loadConfig(env(base()), true)
	if err != nil {
		t.Fatal(err)
	}
	if c.standby != "symbolon_standby" || c.timeout != 7*time.Second || c.interval != time.Second || c.insecureDB ||
		c.state != "/run/symbolon-replguard/state.json" {
		t.Fatalf("defaults %+v", c)
	}
	cases := []struct {
		name  string
		set   map[string]string
		check func(config) bool
		err   string
	}{
		{"no database", map[string]string{"SYMBOLON_REPLGUARD_DATABASE_URL": ""}, nil, "SYMBOLON_REPLGUARD_DATABASE_URL"},
		{"standby", map[string]string{"SYMBOLON_REPLGUARD_STANDBY": "node_b"}, func(c config) bool { return c.standby == "node_b" }, ""},
		{"standby upper case", map[string]string{"SYMBOLON_REPLGUARD_STANDBY": "Node_B"}, nil, "SYMBOLON_REPLGUARD_STANDBY"},
		{"standby quote", map[string]string{"SYMBOLON_REPLGUARD_STANDBY": `a")`}, nil, "SYMBOLON_REPLGUARD_STANDBY"},
		{"standby too long", map[string]string{"SYMBOLON_REPLGUARD_STANDBY": strings.Repeat("a", 64)}, nil, "SYMBOLON_REPLGUARD_STANDBY"},
		{"timeout", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "10s"}, func(c config) bool { return c.timeout == 10*time.Second }, ""},
		{"timeout lowest", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "2s"}, func(c config) bool { return c.timeout == 2*time.Second }, ""},
		{"timeout highest", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "1m"}, func(c config) bool { return c.timeout == time.Minute }, ""},
		{"timeout too short", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "1999ms"}, nil, "TIMEOUT must be a duration from 2s to 60s: out of range"},
		{"timeout too long", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "60001ms"}, nil, "TIMEOUT must be a duration from 2s to 60s: out of range"},
		{"timeout without unit", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "7"}, nil, "TIMEOUT must be a duration from 2s to 60s: time: missing unit"},
		{"interval lowest", map[string]string{"SYMBOLON_REPLGUARD_INTERVAL": "200ms"},
			func(c config) bool { return c.interval == 200*time.Millisecond }, ""},
		{"interval highest", map[string]string{"SYMBOLON_REPLGUARD_INTERVAL": "5s"}, func(c config) bool { return c.interval == 5*time.Second }, ""},
		{"interval too short", map[string]string{"SYMBOLON_REPLGUARD_INTERVAL": "199ms"}, nil, "INTERVAL must be a duration from 200ms to 5s: out of range"},
		{"interval too long", map[string]string{"SYMBOLON_REPLGUARD_INTERVAL": "5001ms"}, nil, "INTERVAL must be a duration from 200ms to 5s: out of range"},
		{"interval junk", map[string]string{"SYMBOLON_REPLGUARD_INTERVAL": "soon"}, nil, "INTERVAL must be a duration from 200ms to 5s: time: invalid duration"},
		{"interval equal to timeout", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "2s", "SYMBOLON_REPLGUARD_INTERVAL": "2s"}, nil, "shorter than"},
		{"interval just below timeout", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "2s", "SYMBOLON_REPLGUARD_INTERVAL": "1999ms"},
			func(c config) bool { return c.interval == 1999*time.Millisecond }, ""},
		{"no state file", map[string]string{"SYMBOLON_REPLGUARD_STATE": ""}, nil, "SYMBOLON_REPLGUARD_STATE"},
		{"relative state file", map[string]string{"SYMBOLON_REPLGUARD_STATE": "state.json"}, nil, "SYMBOLON_REPLGUARD_STATE"},
		{"insecure database", map[string]string{"SYMBOLON_INSECURE_DB": "true"}, func(c config) bool { return c.insecureDB }, ""},
		{"insecure database only with true", map[string]string{"SYMBOLON_INSECURE_DB": "yes"}, func(c config) bool { return !c.insecureDB }, ""},
		{"interval above timeout", map[string]string{"SYMBOLON_REPLGUARD_TIMEOUT": "2s", "SYMBOLON_REPLGUARD_INTERVAL": "3s"}, nil, "shorter than"},
	}
	for _, tc := range cases {
		m := base()
		for k, v := range tc.set {
			m[k] = v
		}
		c, err := loadConfig(env(m), true)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err != nil || !tc.check(c) {
			t.Errorf("%s: %+v %v", tc.name, c, err)
		}
	}
	// status needs no database URL
	m := base()
	delete(m, "SYMBOLON_REPLGUARD_DATABASE_URL")
	if _, err := loadConfig(env(m), false); err != nil {
		t.Fatal(err)
	}
}

func TestCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{{"start"}, {"run", "now"}} {
		stderr.Reset()
		if code := realMain(context.Background(), args, env(base()), files(nil), &stdout, &stderr, noTicks, clock); code != 2 ||
			!strings.HasPrefix(stderr.String(), "usage: ") || !strings.Contains(stderr.String(), "not a supported part of Symbolon") {
			t.Errorf("%v: %d %q", args, code, stderr.String())
		}
	}
	for _, arg := range []string{"help", "-h", "--help"} {
		stdout.Reset()
		stderr.Reset()
		if code := realMain(context.Background(), []string{arg}, env(base()), files(nil), &stdout, &stderr, noTicks, clock); code != 0 ||
			!strings.HasPrefix(stdout.String(), "usage: ") || !strings.Contains(stdout.String(), "Patroni") || stderr.Len() != 0 {
			t.Errorf("%s: %d %q %q", arg, code, stdout.String(), stderr.String())
		}
	}
}

func stateJSON(mode string, updated time.Time) string {
	return `{"mode":"` + mode + `","since":"2026-12-12T11:00:00Z","lsn":"0/3000060","updated":"` +
		updated.UTC().Format(time.RFC3339) + `"}`
}

func TestStatus(t *testing.T) {
	path := base()["SYMBOLON_REPLGUARD_STATE"]
	cases := []struct {
		name  string
		set   map[string]string
		state map[string]string
		code  int
		out   string
	}{
		{"sync", nil, map[string]string{path: stateJSON("sync", noon.Add(-time.Second))}, 0, "sync since 2026-12-12T11:00:00Z"},
		{"degraded", nil, map[string]string{path: stateJSON("degraded", noon)}, 1, "degraded since"},
		{"restoring", nil, map[string]string{path: stateJSON("restoring", noon)}, 1, "restoring since"},
		// interval 1 s: stale after 13 s
		{"just fresh", nil, map[string]string{path: stateJSON("sync", noon.Add(-13*time.Second))}, 0, "sync since"},
		{"stale", nil, map[string]string{path: stateJSON("sync", noon.Add(-14*time.Second))}, 2, "stale"},
		// interval 5 s: stale after 25 s
		{"slow interval fresh", map[string]string{"SYMBOLON_REPLGUARD_INTERVAL": "5s"},
			map[string]string{path: stateJSON("sync", noon.Add(-25*time.Second))}, 0, "sync since"},
		{"slow interval stale", map[string]string{"SYMBOLON_REPLGUARD_INTERVAL": "5s"},
			map[string]string{path: stateJSON("degraded", noon.Add(-26*time.Second))}, 2, "stale"},
		{"missing", nil, nil, 2, "unreadable"},
		{"garbage", nil, map[string]string{path: "not json"}, 2, "malformed"},
		{"bad configuration", map[string]string{"SYMBOLON_REPLGUARD_STATE": "rel"}, nil, 2, "unknown: configuration"},
	}
	for _, tc := range cases {
		m := base()
		for k, v := range tc.set {
			m[k] = v
		}
		var stdout bytes.Buffer
		code := realMain(context.Background(), []string{"status"}, env(m), files(tc.state), &stdout, &bytes.Buffer{}, noTicks, clock)
		out := stdout.String()
		if code != tc.code || !strings.Contains(out, tc.out) || strings.Count(out, "\n") != 1 {
			t.Errorf("%s: %d %q", tc.name, code, out)
		}
	}
}

func TestRunConfigErrors(t *testing.T) {
	var stderr bytes.Buffer
	if code := realMain(context.Background(), nil, env(map[string]string{}), files(nil), &bytes.Buffer{}, &stderr, noTicks, clock); code != 1 ||
		!strings.Contains(stderr.String(), "SYMBOLON_REPLGUARD_DATABASE_URL") || strings.Contains(stderr.String(), "database:") ||
		strings.Count(stderr.String(), "unsupported example") != 1 {
		t.Fatalf("missing configuration: %d %q", code, stderr.String())
	}
	m := base()
	m["SYMBOLON_REPLGUARD_DATABASE_URL"] = "postgres://repl_guard:s3cret@127.0.0.1:1/postgres?sslmode=disable"
	stderr.Reset()
	if code := realMain(context.Background(), []string{"run"}, env(m), files(nil), &bytes.Buffer{}, &stderr, noTicks, clock); code != 1 ||
		!strings.Contains(stderr.String(), "verify-full") || strings.Contains(stderr.String(), "s3cret") {
		t.Fatalf("database without verify-full: %d %q", code, stderr.String())
	}
}

// runGuard runs the guard with the URL until two ticks were handled and returns the exit code and the log.
func runGuard(t *testing.T, m map[string]string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan time.Time)
	var interval time.Duration
	stopped := false
	ticks := func(d time.Duration) (<-chan time.Time, func()) {
		interval = d
		return ch, func() { stopped = true }
	}
	done := make(chan int, 1)
	var stderr bytes.Buffer
	go func() {
		done <- realMain(ctx, []string{"run"}, env(m), files(nil), &bytes.Buffer{}, &stderr, ticks, clock)
	}()
	ch <- time.Now()
	ch <- time.Now() // received only after the first tick was handled
	cancel()
	code := <-done
	if interval != time.Second || !stopped {
		t.Fatalf("ticker %v %v", interval, stopped)
	}
	return code, stderr.String()
}

// TestRunUnreachable: an unreachable primary is logged on every tick; the guard keeps running and stops with 0.
func TestRunUnreachable(t *testing.T) {
	m := base()
	m["SYMBOLON_REPLGUARD_DATABASE_URL"] = "postgres://repl_guard@127.0.0.1:1/postgres?sslmode=disable&connect_timeout=1"
	m["SYMBOLON_INSECURE_DB"] = "true"
	m["SYMBOLON_REPLGUARD_STATE"] = filepath.Join(t.TempDir(), "state.json")
	code, log := runGuard(t, m)
	if code != 0 || !strings.Contains(log, "replication guard running") || !strings.Contains(log, "cannot observe the primary") ||
		!strings.Contains(log, "replication guard stopped") {
		t.Fatalf("%d %s", code, log)
	}
	if _, err := os.Stat(m["SYMBOLON_REPLGUARD_STATE"]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file without an observation: %v", err)
	}
}

// TestRunAsReplGuard: against the test cluster (no standby) the guard starts degraded and status reports it with
// exit code 1. The replguard package's tests set synchronous_standby_names for a moment; when this test meets that
// window, the guard starts in sync (exit code 0).
func TestRunAsReplGuard(t *testing.T) {
	m := base()
	m["SYMBOLON_REPLGUARD_DATABASE_URL"] = guardURL(t)
	m["SYMBOLON_INSECURE_DB"] = "true"
	m["SYMBOLON_REPLGUARD_STATE"] = filepath.Join(t.TempDir(), "state.json")
	code, log := runGuard(t, m)
	if code != 0 || !strings.Contains(log, "replication guard started") || strings.Contains(log, "cannot observe") {
		t.Fatalf("%d %s", code, log)
	}
	var stdout bytes.Buffer
	code = realMain(context.Background(), []string{"status"}, env(m), os.ReadFile, &stdout, &bytes.Buffer{}, noTicks, time.Now)
	if !strings.HasPrefix(stdout.String(), map[int]string{0: "sync since ", 1: "degraded since "}[code]) {
		t.Fatalf("status %d %q", code, stdout.String())
	}
}

// guardURL creates the role repl_guard with the replguard package's test script (as its createGuardRole does) and
// returns its URL on the test cluster, or skips without one.
func guardURL(t *testing.T) string {
	t.Helper()
	admin := os.Getenv(testdb.EnvURL)
	if admin == "" {
		t.Skip(testdb.EnvURL + " is not set; skipping database test")
	}
	sql, err := os.ReadFile("../../replguard/testdata/repl_guard.sql")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("test database unreachable: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	// The advisory lock of server/internal/testdb's role setup: no two test packages change roles at once.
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
	return u.String()
}

func TestTicker(t *testing.T) {
	ch, stop := ticker(time.Millisecond)
	defer stop()
	<-ch
}
