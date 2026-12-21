package admin_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/admin"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// TestAccountCommand (spec/05 SV-5, OI-299): account disable ends every session of the account at once and records
// the operator action in the audit log; account enable clears the mark without reviving the sessions; a deleted
// account is not found, also by id, and never comes back; other accounts are untouched.
func TestAccountCommand(t *testing.T) {
	ctx := context.Background()
	db := testdb.New(t)
	e := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": db.OwnerURL, "SYMBOLON_INSECURE_DB": "true"})
	const alice, bob, carol = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b",
		"00000000-0000-4000-8000-00000000000c"
	for _, stmt := range []string{
		"insert into app.accounts (id, handle) values ('" + alice + "', 'alice'), ('" + bob + "', 'bob'), ('" + carol + "', 'carol')",
		`insert into app.sessions (token_hash, account_id, method, session_key, privileges, expires_at)
		 select sha256(convert_to(a || n, 'UTF8')), a::uuid, 'account', sha256('k'), '{}', now() + interval '1 hour'
		   from unnest(array['` + alice + `', '` + bob + `']) a, generate_series(1, 2) n`,
	} {
		if _, err := db.Admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := admin.Run(ctx, append([]string{"account"}, args...), e, &out)
		return out.String(), err
	}
	live := func(account string) (n int) {
		t.Helper()
		if err := db.Admin.QueryRow(ctx, "select count(*) from app.sessions where account_id = $1 and revoked_at is null",
			account).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	disabled := func(account string) (d bool) {
		t.Helper()
		if err := db.Admin.QueryRow(ctx, "select disabled_at is not null from app.accounts where id = $1", account).Scan(&d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	audited := func(op string) (n int) {
		t.Helper()
		if err := db.Admin.QueryRow(ctx, `select count(*) from app.audit_log
		    where table_name = 'accounts' and op = $1 and actor is null and row_key = jsonb_build_object('id', $2::uuid)`,
			op, alice).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for _, args := range [][]string{{}, {"disable"}, {"lock", "alice"}, {"disable", "--handle", "alice"},
		{"disable", "--id", "x"}, {"disable", "--id", alice, "y"}} {
		if _, err := run(args...); !errors.Is(err, admin.ErrUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := run("disable", "nobody"); err == nil {
		t.Error("unknown handle accepted")
	}
	if _, err := run("disable", "--id", "00000000-0000-4000-8000-0000000000ff"); err == nil {
		t.Error("unknown id accepted")
	}

	out, err := run("disable", "alice")
	if err != nil || out != "account "+alice+" disabled; 2 sessions ended\n" {
		t.Fatalf("disable: %v %q", err, out)
	}
	if !disabled(alice) || live(alice) != 0 || audited("DISABLE") != 1 {
		t.Fatalf("after disable: disabled %v, live sessions %d, audit rows %d", disabled(alice), live(alice), audited("DISABLE"))
	}
	if disabled(bob) || live(bob) != 2 {
		t.Fatalf("another account changed: disabled %v, live sessions %d", disabled(bob), live(bob))
	}
	// A session the database still holds (as one created in a race would be) ends with a repeated disable.
	if _, err := db.Admin.Exec(ctx, "update app.sessions set revoked_at = null where account_id = $1", alice); err != nil {
		t.Fatal(err)
	}
	out, err = run("disable", "--id", alice)
	if err != nil || out != "account "+alice+" was disabled already; 2 sessions ended\n" || live(alice) != 0 || audited("DISABLE") != 1 {
		t.Fatalf("disable again: %v %q, live %d, audit rows %d", err, out, live(alice), audited("DISABLE"))
	}
	if err := admin.Run(ctx, []string{"account", "disable", "alice"}, e, &failAfter{}); !errors.Is(err, errWrite) {
		t.Errorf("disable to a broken output: %v", err)
	}

	out, err = run("enable", "alice") // a disabled account keeps its handle
	if err != nil || out != "account "+alice+" enabled; its users sign in again\n" {
		t.Fatalf("enable: %v %q", err, out)
	}
	if disabled(alice) || live(alice) != 0 || audited("ENABLE") != 1 {
		t.Fatalf("after enable: disabled %v, live sessions %d (ended ones stay ended), audit rows %d", disabled(alice),
			live(alice), audited("ENABLE"))
	}
	out, err = run("enable", "--id", alice)
	if err != nil || out != "account "+alice+" was not disabled\n" || audited("ENABLE") != 1 {
		t.Fatalf("enable again: %v %q", err, out)
	}

	// A deleted account (its tombstone keeps disabled_at, AD-5) is not found and stays disabled.
	if _, err := run("disable", "carol"); err != nil {
		t.Fatal(err)
	}
	var out2 bytes.Buffer
	if err := admin.Run(ctx, []string{"delete-account", "carol", "--yes"}, e, &out2); err != nil {
		t.Fatalf("delete: %v %q", err, out2.String())
	}
	for _, args := range [][]string{{"enable", "--id", carol}, {"disable", "--id", carol}} {
		if out, err := run(args...); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%v of a deleted account: %v %q", args, err, out)
		}
	}
	if !disabled(carol) {
		t.Error("the deleted account was enabled")
	}
}

// TestAccountSwitchOwnerOnly: the runtime role cannot disable or enable an account (the function is not granted to
// it).
func TestAccountSwitchOwnerOnly(t *testing.T) {
	ctx := context.Background()
	db := testdb.New(t)
	const alice = "00000000-0000-4000-8000-00000000000a"
	if _, err := db.Admin.Exec(ctx, "insert into app.accounts (id, handle) values ('"+alice+"', 'alice')"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "set local role app_rw"); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, "select app.operator_set_account_disabled($1, true)", alice)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("app_rw disabled an account: %v", err)
	}
}
