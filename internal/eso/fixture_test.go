package eso

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

// newWorld builds the machine's world with the vault under the local name "prod"; the returned directory holds the
// machine's files (the CLI's machine/).
func newWorld(t testing.TB) (w *machineworld.World, dir string) {
	t.Helper()
	home := t.TempDir()
	return machineworld.New(t, 1_000_000, "prod", home), filepath.Join(home, "machine")
}

// writeSeed writes the seed files of the machine directory dir (newWorld) into seed.
func writeSeed(t testing.TB, dir, seed string) {
	t.Helper()
	ok(t, os.MkdirAll(seed, 0o700))
	ok(t, os.WriteFile(filepath.Join(seed, SeedPlatform), machineworld.Platform, 0o600))
	for _, f := range []string{SeedIdentity, SeedState} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		ok(t, err)
		ok(t, os.WriteFile(filepath.Join(seed, f), b, 0o600))
	}
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t testing.TB, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

// hook is a transport that overrides single calls of an inner transport.
type hook struct {
	sync.Transport
	getBlobs func(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error)
}

func (h hook) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	return h.getBlobs(ctx, v, refs)
}
