package admin_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/server/internal/admin"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/testdb"
	"github.com/WayneNani/symbolon/server/migrations"
)

// latestMigration returns the highest migration number of the embedded files (numbers may have gaps).
func latestMigration(t *testing.T) int {
	t.Helper()
	files, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	latest := 0
	for _, f := range files {
		n, err := strconv.Atoi(strings.SplitN(f, "_", 2)[0])
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		latest = max(latest, n)
	}
	return latest
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestRun(t *testing.T) {
	ctx := context.Background()
	if err := admin.Run(ctx, nil, env(nil), &bytes.Buffer{}); !errors.Is(err, admin.ErrUsage) {
		t.Errorf("no command: %v", err)
	}
	if err := admin.Run(ctx, []string{"status"}, env(nil), &bytes.Buffer{}); err == nil {
		t.Error("missing database URL accepted")
	}
	insecure := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": "postgres://u@127.0.0.1:1/x?sslmode=disable"})
	for _, cmd := range []string{"migrate", "invite", "status"} {
		if err := admin.Run(ctx, []string{cmd}, insecure, &bytes.Buffer{}); err == nil {
			t.Errorf("%s without verify-full accepted", cmd)
		}
	}

	db := testdb.New(t)
	e := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": db.OwnerURL, "SYMBOLON_INSECURE_DB": "true"})
	var out bytes.Buffer
	if err := admin.Run(ctx, []string{"migrate"}, e, &out); err != nil || !strings.Contains(out.String(), fmt.Sprintf("version %d\n", latestMigration(t))) {
		t.Fatalf("migrate: %v %q", err, out.String())
	}
	out.Reset()
	if err := admin.Run(ctx, []string{"invite"}, e, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	token := lines[len(lines)-1]
	var n int
	if err := db.Admin.QueryRow(ctx, "select count(*) from app.invites where token_hash = $1 and used_at is null",
		auth.InviteHash(token)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("invite not stored: %v %d", err, n)
	}
	out.Reset()
	if err := admin.Run(ctx, []string{"status"}, e, &out); err != nil || !strings.Contains(out.String(), "open invites:    1") ||
		!strings.HasPrefix(out.String(), "build:           dev (commit unknown)\n") {
		t.Fatalf("status: %v %q", err, out.String())
	}
	const empty = "tree size: 0\nroot:      e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
	for _, tc := range []struct {
		args []string
		out  string
		rows int
	}{{[]string{"tlog"}, empty, 0}, {[]string{"tlog", "resume"}, empty + "confirmed", 1}} {
		out.Reset()
		if err := admin.Run(ctx, tc.args, e, &out); err != nil || !strings.HasPrefix(out.String(), tc.out) {
			t.Fatalf("%v: %v %q", tc.args, err, out.String())
		}
		if err := db.Admin.QueryRow(ctx, "select count(*) from app.tlog_resume").Scan(&n); err != nil || n != tc.rows {
			t.Fatalf("%v: %d confirmations, %v", tc.args, n, err)
		}
	}
	if err := admin.Run(ctx, []string{"tlog", "resume"}, e, brokenWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("tlog resume without its output: %v", err)
	}
	if _, err := db.Admin.Exec(ctx, "update app.tlog_tree set size = 1"); err != nil {
		t.Fatal(err)
	}
	if err := admin.Run(ctx, []string{"tlog", "resume"}, e, &out); !errors.Is(err, tlog.ErrMalformed) {
		t.Errorf("tlog resume of a corrupt tree: %v", err)
	}
	if err := admin.Run(ctx, []string{"tlog", "nope"}, e, &out); !errors.Is(err, admin.ErrUsage) {
		t.Errorf("tlog nope: %v", err)
	}
	if err := admin.Run(ctx, []string{"nope"}, e, &out); !errors.Is(err, admin.ErrUsage) {
		t.Errorf("unknown command: %v", err)
	}
	// The owner role cannot rewrite the audit log either: RLS gives it no delete policy, the trigger backs it up.
	var before, after int
	if err := db.Admin.QueryRow(ctx, "select count(*) from app.audit_log").Scan(&before); err != nil || before == 0 {
		t.Fatalf("audit rows: %v %d", err, before)
	}
	_, _ = db.Admin.Exec(ctx, "set role app_owner; delete from app.audit_log; reset role")
	if err := db.Admin.QueryRow(ctx, "select count(*) from app.audit_log").Scan(&after); err != nil || after != before {
		t.Errorf("owner changed the audit log: %d -> %d (%v)", before, after, err)
	}
}

// TestMigrateOldAccounts (spec/28 CM-5): migrate stops at a database with accounts or machines of version 0.1 and names
// their number; the switch makes it go on. An empty database and one of today need no switch.
func TestMigrateOldAccounts(t *testing.T) {
	ctx := context.Background()
	migrate := func(url string, args ...string) (string, error) {
		var out bytes.Buffer
		err := admin.Run(ctx, append([]string{"migrate"}, args...),
			env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": url, "SYMBOLON_INSECURE_DB": "true"}), &out)
		return out.String(), err
	}
	done := fmt.Sprintf("schema at version %d\n", latestMigration(t))
	if out, err := migrate(testdb.Empty(t, true)); err != nil || out != done {
		t.Fatalf("empty database: %v %q", err, out)
	}
	db := testdb.New(t)
	if _, err := migrate(db.OwnerURL, "--other"); !errors.Is(err, admin.ErrUsage) {
		t.Errorf("unknown switch: %v", err)
	}
	today := crypto.GenerateAuthorityKeys().Bundle().Bytes()
	old, err := cbor.Marshal(map[string][]byte{"sig_ed": {1}, "sig_ml": {2}, "kem": {3}})
	if err != nil {
		t.Fatal(err)
	}
	account := func(handle string) (id string) {
		if err := db.Admin.QueryRow(ctx, "insert into app.accounts (id, handle) values (gen_random_uuid(), $1) returning id::text",
			handle).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	add := func(table, account string, bundle []byte) {
		sql := "insert into app.authorities (id, account_id, kind, kid, bundle) values (gen_random_uuid(), $1, 'device', $2, $3)"
		if table == "machines" {
			sql = "insert into app.machines (id, account_id, kid, bundle) values (gen_random_uuid(), $1, $2, $3)"
		}
		kid := crypto.Hash([]byte(rand.Text()))
		if _, err := db.Admin.Exec(ctx, sql, account, kid[:], bundle); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(accounts, machines int) {
		t.Helper()
		out, err := migrate(db.OwnerURL)
		if err == nil || out != "" || !strings.Contains(err.Error(), fmt.Sprintf("(accounts: %d, machines: %d)", accounts, machines)) {
			t.Fatalf("%v %q", err, out)
		}
		if out, err := migrate(db.OwnerURL, "--abandon-0.1"); err != nil || out != done {
			t.Fatalf("with the switch: %v %q", err, out)
		}
	}
	alice, bob := account("alice"), account("bob")
	add("authorities", alice, today)
	add("machines", alice, today)
	if out, err := migrate(db.OwnerURL); err != nil || out != done {
		t.Fatalf("database of today: %v %q", err, out)
	}
	add("machines", alice, old)
	refused(0, 1)
	add("authorities", bob, old)
	add("authorities", bob, old)
	refused(1, 1)
	add("authorities", account("carol"), old)
	refused(2, 1)
	// Bundles it cannot read are no reason to go on.
	testdb.Exec(t, db.OwnerURL, "revoke select on app.authorities from app_owner")
	if out, err := migrate(db.OwnerURL); err == nil || out != "" {
		t.Fatalf("unreadable bundles: %v %q", err, out)
	}
}

// TestRunDatabaseFailures: every command reports a database that cannot serve it instead of printing partial
// output. An unmigrated database has no schema (invite and status fail on the missing tables); in a database the
// owner role does not own, it cannot even create the migration table.
func TestRunDatabaseFailures(t *testing.T) {
	ctx := context.Background()
	unmigrated := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": testdb.Empty(t, true), "SYMBOLON_INSECURE_DB": "true"})
	foreign := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": testdb.Empty(t, false), "SYMBOLON_INSECURE_DB": "true"})
	unreachable := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": "postgres://app_owner@127.0.0.1:1/x?sslmode=disable&connect_timeout=1",
		"SYMBOLON_INSECURE_DB": "true"})
	for _, tc := range []struct {
		name string
		cmd  string
		env  func(string) string
	}{
		{"invite, unmigrated", "invite", unmigrated},
		{"status, unmigrated", "status", unmigrated},
		{"status, foreign database", "status", foreign},
		{"migrate, foreign database", "migrate", foreign},
		{"migrate, unreachable", "migrate", unreachable},
		{"invite, unreachable", "invite", unreachable},
		{"status, unreachable", "status", unreachable},
	} {
		var out bytes.Buffer
		if err := admin.Run(ctx, []string{tc.cmd}, tc.env, &out); err == nil {
			t.Errorf("%s: succeeded: %q", tc.name, out.String())
		}
		if out.Len() != 0 {
			t.Errorf("%s: partial output %q", tc.name, out.String())
		}
	}
}

// TestIdPClear: idp-clear drops an org's IdP mirror (spec/24 IP-15) and says so; an unknown org or one without a
// mirror is reported, a malformed id is a usage error.
func TestIdPClear(t *testing.T) {
	ctx := context.Background()
	db := testdb.New(t)
	e := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": db.OwnerURL, "SYMBOLON_INSECURE_DB": "true"})
	org := "0a0b0c0d-0102-0304-0506-0708090a0b0c"
	for _, stmt := range []string{
		"insert into app.accounts (id, handle) values ('11111111-1111-1111-1111-111111111111', 'alice')",
		"insert into app.orgs (id, owner_account) values ('" + org + "', '11111111-1111-1111-1111-111111111111')",
		"insert into app.org_idp (org_id, issuer, client_id, max_age, grp, policy_seq) values ('" + org +
			"', 'https://idp.example.org', 'c', 3600, '', 1)",
	} {
		if _, err := db.Admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := admin.Run(ctx, []string{"idp-clear", org}, e, &out); err != nil || !strings.Contains(out.String(), "dropped") {
		t.Fatalf("idp-clear: %v %q", err, out.String())
	}
	out.Reset()
	if err := admin.Run(ctx, []string{"idp-clear", org}, e, &out); err != nil || !strings.Contains(out.String(), "has no IdP mirror") {
		t.Fatalf("idp-clear again: %v %q", err, out.String())
	}
	for _, bad := range []string{"x", "0a0b0c0d-0102-0304-0506-0708090a0b0z", "0a0b-0c0d-0102-0304-0506-0708090a0b0", "0a0b-0c0d-0102-0304-0506-0708-090a0b"} {
		if err := admin.Run(ctx, []string{"idp-clear", bad}, e, &out); !errors.Is(err, admin.ErrUsage) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
