package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/witness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

func TestCommands(t *testing.T) {
	srv := memserver.New(func() uint64 { return 1 })
	mem := func(string) (witness.Server, error) { return srv.Session(logs.ID{}), nil }
	dir := t.TempDir()
	var out, errb bytes.Buffer
	runCmd := func(ctx context.Context, args ...string) int {
		out.Reset()
		errb.Reset()
		return realMain(ctx, args, &out, &errb, mem)
	}
	ctx := context.Background()
	for _, args := range [][]string{nil, {"init"}, {"init", "--bogus"}, {"frob", "--dir", dir}} {
		if code := runCmd(ctx, args...); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	if code := runCmd(ctx, "kid", "--dir", dir); code != 1 {
		t.Fatal("kid before init")
	}
	if code := runCmd(ctx, "run", "--dir", dir); code != 1 {
		t.Fatal("run before init")
	}
	// The origin's form is checked by the real client.
	if code := realMain(ctx, []string{"init", "--dir", dir, "--server", "http://x"}, &out, &errb, dial); code != 1 {
		t.Fatal("http origin accepted")
	}
	if code := runCmd(ctx, "init", "--dir", dir, "--server", "https://vault.example.org"); code != 0 {
		t.Fatalf("init: %s", errb.String())
	}
	kid := strings.TrimSpace(out.String())
	if len(kid) != 64 {
		t.Fatalf("kid %q", kid)
	}
	if code := runCmd(ctx, "init", "--dir", dir, "--server", "https://vault.example.org"); code != 1 {
		t.Fatal("second init")
	}
	if code := runCmd(ctx, "kid", "--dir", dir); code != 0 || strings.TrimSpace(out.String()) != kid {
		t.Fatal("kid")
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if code := runCmd(done, "run", "--dir", dir, "--interval", "1s"); code != 0 {
		t.Fatalf("run: %s", errb.String())
	}
	if !strings.Contains(errb.String(), "witness running") {
		t.Fatalf("log %s", errb.String())
	}
	// run dials the origin of the state with the real client.
	if code := realMain(done, []string{"run", "--dir", dir}, &out, &errb, dial); code != 0 {
		t.Fatalf("run with the real client: %s", errb.String())
	}
}
