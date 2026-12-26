package admin_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/admin"
	"github.com/WayneNani/symbolon/server/internal/testdb"
)

// TestDeleteAccountCommand: the preview, the refusal while the account is the only admin of a shared vault, the
// deletion with --yes (spec/05 §15.1 AD-7) and the retention of the access log (AU-3).
func TestDeleteAccountCommand(t *testing.T) {
	ctx := context.Background()
	db := testdb.New(t)
	e := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": db.OwnerURL, "SYMBOLON_INSECURE_DB": "true"})
	const alice, bob, vault = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b",
		"00000000-0000-4000-8000-0000000000f1"
	for _, stmt := range []string{
		"insert into app.accounts (id, handle) values ('" + alice + "', 'alice'), ('" + bob + "', 'bob')",
		"insert into app.vaults (id, owner_account) values ('" + vault + "', '" + alice + "')",
		"insert into app.vault_members (vault_id, account_id, role) values ('" + vault + "', '" + bob + "', 'read')",
	} {
		if _, err := db.Admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := admin.Run(ctx, args, e, &out)
		return out.String(), err
	}
	out, err := run("delete-account", "alice")
	if !errors.Is(err, admin.ErrBlocked) || !strings.Contains(out, "blocked: only admin or owner of vault "+vault+" (1 other members)") {
		t.Fatalf("blocked preview: %v %q", err, out)
	}
	if _, err := run("delete-account", "alice", "--yes"); !errors.Is(err, admin.ErrBlocked) {
		t.Fatalf("blocked deletion: %v", err)
	}
	if err := admin.Run(ctx, []string{"delete-account", "alice"}, e, &failAfter{}); !errors.Is(err, errWrite) {
		t.Fatalf("blocked preview to a broken output: %v", err)
	}
	for _, args := range [][]string{{"delete-account"}, {"delete-account", "alice", "--no"}, {"delete-account", "a", "b", "c"},
		{"audit-retention", "30"}, {"audit-retention", "trail", "ten"},
		{"audit-retention", "log", "30"}, {"status", "x"}} {
		if _, err := run(args...); !errors.Is(err, admin.ErrUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := run("delete-account", "nobody"); err == nil {
		t.Error("unknown handle accepted")
	}
	if _, err := db.Admin.Exec(ctx, "update app.vault_members set role = 'admin' where account_id = $1", bob); err != nil {
		t.Fatal(err)
	}
	out, err = run("delete-account", "alice")
	if err != nil || !strings.Contains(out, "it leaves 1 vaults and 0 orgs") || !strings.Contains(out, "nothing deleted") {
		t.Fatalf("preview: %v %q", err, out)
	}
	for n := range 2 {
		if err := admin.Run(ctx, []string{"delete-account", "alice"}, e, &failAfter{n: n}); !errors.Is(err, errWrite) {
			t.Fatalf("preview to an output that fails after %d writes: %v", n, err)
		}
	}
	out, err = run("delete-account", "alice", "--yes")
	if err != nil || !strings.Contains(out, "account deleted") {
		t.Fatalf("delete: %v %q", err, out)
	}
	var handle string
	if err := db.Admin.QueryRow(ctx, "select handle from app.accounts where id = $1 and deleted_at is not null", alice).
		Scan(&handle); err != nil || !strings.HasPrefix(handle, "deleted.") {
		t.Fatalf("tombstone: %q %v", handle, err)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "access log (every fetch): 90 days\naudit trail (every change): 365 days\n"},
		{[]string{"access", "30"}, "access log (every fetch): 30 days\naudit trail (every change): 365 days\n"},
		{[]string{"trail", "730"}, "access log (every fetch): 30 days\naudit trail (every change): 730 days\n"},
	} {
		if out, err := run(append([]string{"audit-retention"}, c.args...)...); err != nil || out != c.want {
			t.Errorf("audit-retention %v: %v %q", c.args, err, out)
		}
	}
	if _, err := run("audit-retention", "trail", "0"); err == nil {
		t.Error("retention 0 accepted")
	}
	// An unmigrated database: the commands fail without partial output.
	unmigrated := env(map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": testdb.Empty(t, true), "SYMBOLON_INSECURE_DB": "true"})
	for _, args := range [][]string{{"delete-account", "alice"}, {"audit-retention"}} {
		var out bytes.Buffer
		if err := admin.Run(ctx, args, unmigrated, &out); err == nil || out.Len() != 0 {
			t.Errorf("%v on an unmigrated database: %v %q", args, err, out.String())
		}
	}
}

var errWrite = errors.New("output closed")

// failAfter is an output that accepts n writes and fails afterwards.
type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n == 0 {
		return 0, errWrite
	}
	f.n--
	return len(p), nil
}
