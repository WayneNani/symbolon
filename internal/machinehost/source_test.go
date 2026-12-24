package machinehost

import (
	"context"
	"errors"
	"fmt"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/machineworld"
)

func newWorld(t testing.TB) *machineworld.World {
	t.Helper()
	return machineworld.New(t, 1_000_000, "prod", "")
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

// counting wraps the honest session and counts GetLog calls (one per fetch starts with the account log).
type counting struct {
	sync.Transport
	n *atomic.Int32
}

func (c counting) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	c.n.Add(1)
	return c.Transport.GetLog(ctx, id, from)
}

// apiValue returns the value of the secret API.
func apiValue(t testing.TB, v Vault) string {
	t.Helper()
	for _, s := range v.Secrets {
		if s.Name == "API" {
			val, _ := s.Value()
			return val
		}
	}
	t.Fatal("no secret API")
	return ""
}

// TestMachineSource: KE-10. Live first; a live result is reused inside the window only; a new value appears after
// it; a window of 0 fetches every time.
func TestMachineSource(t *testing.T) {
	w := newWorld(t)
	w.Put(machineworld.APIKey("API", "v1"))
	var calls atomic.Int32
	w.Route = func() (sync.Transport, error) { return counting{w.Session(), &calls}, nil }
	dial := w.Dial
	s := NewMachineSource(w.Machine, dial, 15*time.Second, w.Now)
	v, err := s.Vault(w.Ctx, "prod")
	ok(t, err)
	if v.Offline || apiValue(t, v) != "v1" {
		t.Fatal("live fetch")
	}
	first := calls.Load()
	w.Put(machineworld.APIKey("API", "v2"))
	w.Clock.Add(14)
	v, err = s.Vault(w.Ctx, "prod")
	ok(t, err)
	if apiValue(t, v) != "v1" || calls.Load() != first {
		t.Fatal("not reused inside the window")
	}
	w.Clock.Add(1)
	v, err = s.Vault(w.Ctx, "prod")
	ok(t, err)
	if apiValue(t, v) != "v2" || calls.Load() == first {
		t.Fatal("reused after the window")
	}
	// After the window the decrypted result is dropped from memory, even if the next fetch fails.
	failing := NewMachineSource(w.Machine, func(context.Context) (sync.Transport, error) { return nil, errors.New("refused") },
		15*time.Second, w.Now)
	failing.recent["prod"] = recent{secrets: v.Secrets, until: w.Now()}
	if _, err := failing.Vault(w.Ctx, "prod"); err == nil || len(failing.recent) != 0 {
		t.Fatal("expired result kept")
	}
	// Window 0: every request fetches.
	s0 := NewMachineSource(w.Machine, dial, 0, w.Now)
	before := calls.Load()
	_, err = s0.Vault(w.Ctx, "prod")
	ok(t, err)
	_, err = s0.Vault(w.Ctx, "prod")
	ok(t, err)
	if calls.Load()-before < 2 {
		t.Fatal("window 0 reused a result")
	}
	// The window is clamped to 0…MaxFresh.
	if NewMachineSource(w.Machine, dial, -time.Second, w.Now).fresh != 0 ||
		NewMachineSource(w.Machine, dial, time.Hour, w.Now).fresh != MaxFresh {
		t.Fatal("window not clamped")
	}
	// Unknown vault name: the machine has no grant.
	_, err = s.Vault(w.Ctx, "stage")
	want(t, err, machine.ErrUnknownVault)
}

// TestOffline: KE-10, MS-3. An unreachable server (at dial time or later) is answered from the cache within its TTL
// and never reused from memory; after the TTL it fails closed. A dial failure other than "unreachable" never uses
// the cache.
func TestOffline(t *testing.T) {
	w := newWorld(t)
	w.Put(machineworld.APIKey("API", "v1"))
	unreachable := fmt.Errorf("%w: connection refused", machine.ErrUnreachable)
	reachable := true
	dial := func(ctx context.Context) (sync.Transport, error) {
		if !reachable {
			return nil, unreachable
		}
		return w.Dial(ctx)
	}
	s := NewMachineSource(w.Machine, dial, 0, w.Now)
	_, err := s.Vault(w.Ctx, "prod")
	ok(t, err)
	reachable = false
	w.Clock.Add(int64(machine.DefaultTTL) - 1)
	v, err := s.Vault(w.Ctx, "prod")
	ok(t, err)
	if !v.Offline || apiValue(t, v) != "v1" {
		t.Fatal("cache not used")
	}
	sw := NewMachineSource(w.Machine, dial, MaxFresh, w.Now)
	if _, err := sw.Vault(w.Ctx, "prod"); err != nil || len(sw.recent) != 0 {
		t.Fatal("a cache hit was kept for reuse")
	}
	w.Clock.Add(1)
	_, err = s.Vault(w.Ctx, "prod")
	want(t, err, machine.ErrExpired)

	refused := errors.New("sign-in refused")
	s = NewMachineSource(w.Machine, func(context.Context) (sync.Transport, error) { return nil, refused }, 0, w.Now)
	_, err = s.Vault(w.Ctx, "prod")
	want(t, err, refused)
}

// TestOfflineWithoutCache: a machine that never fetched has nothing to serve while the server is down (503).
func TestOfflineWithoutCache(t *testing.T) {
	w := newWorld(t)
	s := NewMachineSource(w.Machine, func(context.Context) (sync.Transport, error) {
		return nil, machine.ErrUnreachable
	}, 0, w.Now)
	_, err := s.Vault(w.Ctx, "prod")
	want(t, err, machine.ErrNoCache)
}

// TestSerialised: concurrent fetches are serialised (the machine is not safe for concurrent use) and all succeed; a
// caller whose context ends while it waits gives up with the context's error.
func TestSerialised(t *testing.T) {
	w := newWorld(t)
	w.Put(machineworld.APIKey("API", "v1"))
	s := NewMachineSource(w.Machine, w.Dial, 0, w.Now)
	var wg gosync.WaitGroup
	errs := make(chan error, 8)
	for range cap(errs) {
		wg.Go(func() {
			_, err := s.Vault(w.Ctx, "prod")
			errs <- err
		})
	}
	wg.Wait()
	for range cap(errs) {
		ok(t, <-errs)
	}
	s.lock <- struct{}{} // another fetch is running
	ctx, cancel := context.WithCancel(w.Ctx)
	cancel()
	_, err := s.Vault(ctx, "prod")
	want(t, err, context.Canceled)
	_, err = s.Owner(ctx)
	want(t, err, context.Canceled)
}

// TestOwner (22 BR-40): the owner's account log is synced live, without the cache.
func TestOwner(t *testing.T) {
	w := newWorld(t)
	w.Put(machineworld.APIKey("API", "v1"))
	s := NewMachineSource(w.Machine, w.Dial, 0, w.Now)
	_, err := s.Vault(w.Ctx, "prod") // the cache is filled
	ok(t, err)
	l, err := s.Owner(w.Ctx)
	ok(t, err)
	if l.Account() != w.Admin.Log().Account() {
		t.Fatal("account")
	}
	keys, id := s.Keys()
	if keys.Kid() != w.Machine.Identity().Keys().Kid() || id != w.Machine.Identity().ID() {
		t.Fatal("keys")
	}
	w.Route = func() (sync.Transport, error) { return nil, machine.ErrUnreachable }
	_, err = s.Owner(w.Ctx)
	want(t, err, machine.ErrUnreachable)
	if len(s.lock) != 0 {
		t.Fatal("machine still held")
	}
}

// TestRotatedVault (07 MS-7): the source reads on after the vault got a new key, and refuses once its machine is
// revoked.
func TestRotatedVault(t *testing.T) {
	w := newWorld(t)
	w.Put(machineworld.APIKey("API", "v1"))
	s := NewMachineSource(w.Machine, w.Dial, 0, w.Now)
	_, err := s.Vault(w.Ctx, "prod")
	ok(t, err)
	ok(t, w.Engine.RotateVault(w.Ctx, w.Admin, w.Vault))
	w.Put(machineworld.APIKey("SECOND", "v2"))
	v, err := s.Vault(w.Ctx, "prod")
	ok(t, err)
	if len(v.Secrets) != 2 || v.Offline {
		t.Fatalf("%d secrets, offline %v", len(v.Secrets), v.Offline)
	}
	_, err = w.Engine.Revoke(w.Ctx, w.Admin, w.Vault, []logs.ID{w.Machine.Identity().ID()})
	ok(t, err)
	_, err = s.Vault(w.Ctx, "prod")
	want(t, err, machine.ErrRevoked)
}
