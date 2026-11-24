package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
)

// TestExportEdges (IE-20…IE-23): an export without --vault includes the vaults shared with the account; items of a
// type this client does not support are left out rather than exported as something else; flag errors write no file.
func TestExportEdges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cs := family(t, w, "alice", "bob")
	a, b := cs[0], cs[1]
	a.must("", "vault", "create", "--shared", "home")
	a.must("hunter2\n", "item", "add", "--vault", "home", "--title", "wifi", "--password")
	a.must("", "share", "home", "--with", "bob")
	writeRaw(t, b, "", &items.Plain{Type: "x-future", Title: "future"})
	b.must("pw\n", "item", "add", "--title", "mine", "--password")
	dir := t.TempDir()
	out := filepath.Join(dir, "bob.csv")
	b.fail("flag provided but not defined", "plaintext\n", "export", "--bogus", "--out", out)
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused export wrote the file")
	}
	b.must("plaintext\n", "export", "--format", "csv", "--out", out)
	raw, err := os.ReadFile(out)
	noErr(t, err)
	hasAll(t, "export", string(raw), "wifi", "hunter2", "mine")
	if strings.Contains(string(raw), "future") {
		t.Fatalf("an unsupported item was exported:\n%s", raw)
	}
}
