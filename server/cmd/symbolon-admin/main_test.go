package main

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/server/internal/testdb"
)

func TestRun(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, func(string) string { return "" }, &out, &errOut); code != 2 || errOut.Len() == 0 {
		t.Errorf("usage: %d %q", code, errOut.String())
	}
	if code := run([]string{"status"}, func(string) string { return "" }, &out, &errOut); code != 1 {
		t.Errorf("missing env: %d", code)
	}
	db := testdb.New(t)
	env := map[string]string{"SYMBOLON_MIGRATE_DATABASE_URL": db.OwnerURL, "SYMBOLON_INSECURE_DB": "true"}
	if code := run([]string{"status"}, func(k string) string { return env[k] }, &out, &errOut); code != 0 {
		t.Errorf("status: %d %q", code, errOut.String())
	}
}
