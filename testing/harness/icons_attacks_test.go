package harness_test

// Website icons (spec/19, AP 3.11): a malicious Symbolon server is not on the icon path. The icon service is a
// separate program with its own trust domain (server/internal/icons, SSRF and image tests there); the desktop app's
// icon client is tested in internal/vaultapp (origin only from the device's icon file, no account context).

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/icons"
)

// iconsForbidden: core/icons has no I/O: no network, no transport to the server, no sync engine, no files.
var iconsForbidden = []string{"net", "net/http", "crypto/tls", "os", "os/exec", "syscall", "unsafe",
	module + "core/client", module + "core/sync", module + "api", "connectrpc.com/connect"}

func TestRule_IC_ServerOutOfPath(t *testing.T) {
	seen := map[string]bool{}
	queue := []string{module + "core/icons"}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		for _, im := range moduleImports(t, filepath.Join("..", "..", strings.TrimPrefix(pkg, module))) {
			for _, bad := range iconsForbidden {
				if im == bad {
					t.Errorf("%s (from core/icons) imports %s", pkg, im)
				}
			}
			if strings.HasPrefix(im, module) {
				queue = append(queue, im)
			}
		}
	}
	if !seen[module+"core/crypto"] {
		t.Fatalf("walk of core/icons incomplete: %v", seen)
	}
	// Only the host of a urls entry is derived: a URL with user info, port, path, query and fragment, as a
	// co-writer or a server-supplied revision could hold it, yields the bare host, and other fields are never read
	// (the function takes a single URL string, IT-8).
	h, ok := icons.Host("https://alice:hunter2@login.example.org:8443/reset?token=s3cr3t#pw")
	if !ok || h != "login.example.org" {
		t.Fatalf("Host = %q, %v", h, ok)
	}
	// Internal names never leave the device (IC-2).
	if _, ok := icons.Host("https://vault.internal/"); ok {
		t.Fatal("internal host derived")
	}
}
