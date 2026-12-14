package replguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	f := fileState{Mode: "sync", Since: "2026-12-12T10:00:00Z", LSN: "0/3000060", Updated: "2026-12-12T10:00:05Z"}
	if err := writeState(path, f); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"mode":"sync","since":"2026-12-12T10:00:00Z","lsn":"0/3000060","updated":"2026-12-12T10:00:05Z"}` + "\n"
	if string(b) != want {
		t.Fatalf("%q", b)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	// replaced, no temporary file left
	f.Mode = "degraded"
	if err := writeState(path, f); err != nil {
		t.Fatal(err)
	}
	if b, _ = os.ReadFile(path); !strings.Contains(string(b), `"degraded"`) {
		t.Fatalf("%q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("left over: %v", entries)
	}
	// no directory
	if err := writeState(filepath.Join(dir, "missing", "state.json"), f); err == nil {
		t.Fatal("missing directory accepted")
	}
	// the path is a directory: the rename fails and the temporary file is removed
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(filepath.Join(sub, "state.json", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeState(filepath.Join(sub, "state.json"), f); err == nil {
		t.Fatal("rename over a directory succeeded")
	}
	if entries, _ := os.ReadDir(sub); len(entries) != 1 {
		t.Fatalf("left over: %v", entries)
	}
}

func TestStatus(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 30, 0, time.UTC)
	file := func(mode, updated string) []byte {
		return []byte(`{"mode":"` + mode + `","since":"2026-12-12T09:00:00Z","lsn":"0/10","updated":"` + updated + `"}`)
	}
	// interval 1 s: stale after 13 s
	cases := []struct {
		name string
		data []byte
		err  error
		code int
		line string
	}{
		{"sync", file("sync", "2026-12-12T10:00:29Z"), nil, StatusSync,
			"sync since 2026-12-12T09:00:00Z, lsn 0/10, updated 2026-12-12T10:00:29Z"},
		{"degraded", file("degraded", "2026-12-12T10:00:29Z"), nil, StatusDegraded, "degraded since"},
		{"restoring", file("restoring", "2026-12-12T10:00:29Z"), nil, StatusDegraded, "restoring since"},
		{"exactly at the stale limit", file("sync", "2026-12-12T10:00:17Z"), nil, StatusSync, "sync since"},
		{"stale", file("sync", "2026-12-12T10:00:16Z"), nil, StatusUnknown, `stale, last updated 2026-12-12T10:00:16Z (mode was "sync")`},
		{"updated in the future", file("sync", "2026-12-12T10:01:00Z"), nil, StatusSync, "sync since"},
		{"missing", nil, os.ErrNotExist, StatusUnknown, "unknown: state file unreadable"},
		{"malformed", []byte("{"), nil, StatusUnknown, "malformed"},
		{"no updated", []byte(`{"mode":"sync"}`), nil, StatusUnknown, "no valid updated time"},
		{"bad mode", file("async", "2026-12-12T10:00:29Z"), nil, StatusUnknown, `mode "async"`},
	}
	for _, c := range cases {
		code, line := Status(c.data, c.err, now, time.Second)
		if code != c.code || !strings.Contains(line, c.line) || strings.Contains(line, "\n") {
			t.Errorf("%s: %d %q", c.name, code, line)
		}
	}
	if StaleAfter(200*time.Millisecond) != 10600*time.Millisecond {
		t.Fatal(StaleAfter(200 * time.Millisecond))
	}
}
