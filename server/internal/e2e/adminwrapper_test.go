package e2e_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestAdminWrapper (docs/betrieb.md "symbolon-admin im Container"): server/deploy/symbolon-admin-podman.sh takes
// image, database URL and host mapping from the migrate unit, passes the command through and keeps the owner
// password out of its command line; it refuses a unit without a digest.
func TestAdminWrapper(t *testing.T) {
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "podman")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \""+args+"\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(dir, "symbolon-migrate.container")
	src, err := os.ReadFile(filepath.Join("..", "..", "deploy", "quadlet", "symbolon-migrate.container"))
	if err != nil {
		t.Fatal(err)
	}
	const digest = "ghcr.io/example/symbolon-server@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	run := func(unitText string, cmdArgs ...string) (string, []string, error) {
		if err := os.WriteFile(unit, []byte(unitText), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(args)
		cmd := exec.Command(filepath.Join("..", "..", "deploy", "symbolon-admin-podman.sh"), cmdArgs...)
		cmd.Env = append(os.Environ(), "SYMBOLON_MIGRATE_UNIT="+unit, "PODMAN="+fake)
		out, err := cmd.CombinedOutput()
		b, _ := os.ReadFile(args)
		return string(out), strings.Split(strings.TrimSpace(string(b)), "\n"), err
	}

	// The shipped unit has no digest yet: refused.
	if out, _, err := run(string(src), "status"); err == nil || !strings.Contains(out, "no image digest") {
		t.Fatalf("placeholder digest: %v %s", err, out)
	}
	text := strings.Replace(string(src), "ghcr.io/waynenani/symbolon/symbolon-server@sha256:REPLACE_WITH_THE_VERIFIED_RELEASE_DIGEST", digest, 1)
	out, got, err := run(text, "delete-account", "alice")
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	joined := strings.Join(got, " ")
	n := len(got)
	if n < 4 || got[n-4] != "/usr/local/bin/symbolon-admin" || got[n-3] != digest || got[n-2] != "delete-account" ||
		got[n-1] != "alice" || !strings.Contains(joined, "--network symbolon") || !strings.Contains(joined, "--read-only") ||
		!strings.Contains(joined, "SYMBOLON_MIGRATE_DATABASE_URL=postgres://app_owner@symbolon-db:5432/") ||
		strings.Contains(joined, "--add-host") || strings.Contains(joined, "-it") {
		t.Fatalf("podman arguments: %q", got)
	}

	// An own database host name (AddHost and URL, as docs/betrieb.md edits them) is passed on.
	own := strings.Replace(strings.Replace(text, "#AddHost=db.symbolon.internal:", "AddHost=db.symbolon.internal:", 1),
		"@symbolon-db:5432/", "@db.symbolon.internal:5432/", 1)
	if _, got, err = run(own, "status"); err != nil || !strings.Contains(strings.Join(got, " "),
		"--add-host db.symbolon.internal:10.89.250.3") ||
		!strings.Contains(strings.Join(got, " "), "@db.symbolon.internal:5432/") {
		t.Fatalf("own host: %v %q", err, got)
	}
	if out, _, err := run(strings.ReplaceAll(text, "Environment=SYMBOLON_MIGRATE_DATABASE_URL=", "#"), "status"); err == nil ||
		!strings.Contains(out, "no SYMBOLON_MIGRATE_DATABASE_URL") {
		t.Fatalf("no URL: %v %s", err, out)
	}
}
