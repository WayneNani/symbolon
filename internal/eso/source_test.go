package eso

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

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
	w := newWorld(t, "")
	item := logs.NewID()
	w.write(item, apiKey("API", "v1"))
	var calls atomic.Int32
	dial := w.dialer(func() (sync.Transport, error) { return counting{w.session(), &calls}, nil })
	s := NewMachineSource(w.m, dial, 15*time.Second, w.time)
	v, err := s.Vault(w.ctx, "prod")
	ok(t, err)
	if v.Offline || apiValue(t, v) != "v1" {
		t.Fatal("live fetch")
	}
	first := calls.Load()
	w.write(item, apiKey("API", "v2"))
	w.clock += 14
	v, err = s.Vault(w.ctx, "prod")
	ok(t, err)
	if apiValue(t, v) != "v1" || calls.Load() != first {
		t.Fatal("not reused inside the window")
	}
	w.clock++
	v, err = s.Vault(w.ctx, "prod")
	ok(t, err)
	if apiValue(t, v) != "v2" || calls.Load() == first {
		t.Fatal("reused after the window")
	}
	// After the window the decrypted result is dropped from memory, even if the next fetch fails.
	failing := NewMachineSource(w.m, w.dialer(func() (sync.Transport, error) { return nil, errors.New("refused") }),
		15*time.Second, w.time)
	failing.recent["prod"] = recent{secrets: v.Secrets, until: w.time()}
	if _, err := failing.Vault(w.ctx, "prod"); err == nil || len(failing.recent) != 0 {
		t.Fatal("expired result kept")
	}
	// Window 0: every request fetches.
	s0 := NewMachineSource(w.m, dial, 0, w.time)
	before := calls.Load()
	_, err = s0.Vault(w.ctx, "prod")
	ok(t, err)
	_, err = s0.Vault(w.ctx, "prod")
	ok(t, err)
	if calls.Load()-before < 2 {
		t.Fatal("window 0 reused a result")
	}
	// The window is clamped to 0…MaxFresh.
	if NewMachineSource(w.m, dial, -time.Second, w.time).fresh != 0 ||
		NewMachineSource(w.m, dial, time.Hour, w.time).fresh != MaxFresh {
		t.Fatal("window not clamped")
	}
	// Unknown vault name: the machine has no grant.
	_, err = s.Vault(w.ctx, "stage")
	want(t, err, machine.ErrUnknownVault)
}

// TestOffline: KE-10, MS-3. An unreachable server (at dial time or later) is answered from the cache within its TTL
// and never reused from memory; after the TTL it fails closed. A dial failure other than "unreachable" never uses
// the cache.
func TestOffline(t *testing.T) {
	w := newWorld(t, "")
	w.write(logs.NewID(), apiKey("API", "v1"))
	unreachable := fmt.Errorf("%w: connection refused", machine.ErrUnreachable)
	reachable := true
	dial := w.dialer(func() (sync.Transport, error) {
		if !reachable {
			return nil, unreachable
		}
		return w.session(), nil
	})
	s := NewMachineSource(w.m, dial, 0, w.time)
	_, err := s.Vault(w.ctx, "prod")
	ok(t, err)
	reachable = false
	w.clock += machine.DefaultTTL - 1
	v, err := s.Vault(w.ctx, "prod")
	ok(t, err)
	if !v.Offline || apiValue(t, v) != "v1" {
		t.Fatal("cache not used")
	}
	sw := NewMachineSource(w.m, dial, MaxFresh, w.time)
	if _, err := sw.Vault(w.ctx, "prod"); err != nil || len(sw.recent) != 0 {
		t.Fatal("a cache hit was kept for reuse")
	}
	w.clock++
	_, err = s.Vault(w.ctx, "prod")
	want(t, err, machine.ErrExpired)

	refused := errors.New("sign-in refused")
	s = NewMachineSource(w.m, w.dialer(func() (sync.Transport, error) { return nil, refused }), 0, w.time)
	_, err = s.Vault(w.ctx, "prod")
	want(t, err, refused)
}

// TestOfflineWithoutCache: a machine that never fetched has nothing to serve while the server is down (503).
func TestOfflineWithoutCache(t *testing.T) {
	w := newWorld(t, "")
	s := NewMachineSource(w.m, w.dialer(func() (sync.Transport, error) { return nil, machine.ErrUnreachable }), 0,
		w.time)
	_, err := s.Vault(w.ctx, "prod")
	want(t, err, machine.ErrNoCache)
}

// TestMaliciousServer: K1. A forged blob is a validation failure: 502 without a value, even though a cache entry
// exists, and nothing is reused.
func TestMaliciousServer(t *testing.T) {
	w := newWorld(t, "")
	w.write(logs.NewID(), apiKey("API", "v1"))
	honest := true
	dial := w.dialer(func() (sync.Transport, error) {
		if honest {
			return w.session(), nil
		}
		return hook{Transport: w.session(), getBlobs: func(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
			bs, err := w.session().GetBlobs(ctx, v, refs)
			for i := range bs {
				bs[i].Bytes = bytes.Clone(bs[i].Bytes)
				bs[i].Bytes[len(bs[i].Bytes)/2] ^= 1
			}
			return bs, err
		}}, nil
	})
	s := NewMachineSource(w.m, dial, 0, w.time)
	_, err := s.Vault(w.ctx, "prod")
	ok(t, err)
	honest = false
	w.write(logs.NewID(), apiKey("OTHER", "v2"))
	r := newRig(t, s)
	r.h.Now = w.time
	status, body := r.do("GET", get("symbolon://prod/API"), tokenA)
	if status != 502 || body != errBody(codeGateway) {
		t.Fatalf("forged blob: %d %s", status, body)
	}
}

// TestSerialised: concurrent requests are serialised (the machine is not safe for concurrent use) and all succeed;
// a request whose context ends while it waits gives up with the context's error.
func TestSerialised(t *testing.T) {
	w := newWorld(t, "")
	w.write(logs.NewID(), apiKey("API", "v1"))
	s := NewMachineSource(w.m, w.dialer(nil), 0, w.time)
	h := &Handler{Config: mustConfig(t, configJSON(clientJSON("eso", tokenA, false, "symbolon://prod/*"))),
		Source: s, Logger: slog.New(slog.DiscardHandler), Ready: func() bool { return true }, Now: time.Now}
	var wg gosync.WaitGroup
	errs := make(chan string, 8)
	for range 8 {
		wg.Go(func() {
			req := httptest.NewRequest("GET", get("symbolon://prod/API"), nil)
			req.Header.Set("Authorization", "Bearer "+tokenA)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 200 {
				errs <- rec.Body.String()
			}
		})
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	s.lock <- struct{}{} // another fetch is running
	ctx, cancel := context.WithCancel(w.ctx)
	cancel()
	_, err := s.Vault(ctx, "prod")
	want(t, err, context.Canceled)
	<-s.lock
}

// TestRotatedVault (07 MS-7): the provider reads on after the vault got a new key, and refuses once its machine is
// revoked.
func TestRotatedVault(t *testing.T) {
	w := newWorld(t, "")
	w.write(logs.NewID(), apiKey("API", "v1"))
	s := NewMachineSource(w.m, w.dialer(nil), 0, w.time)
	_, err := s.Vault(w.ctx, "prod")
	ok(t, err)
	ok(t, w.e.RotateVault(w.ctx, w.admin, w.vault))
	w.write(logs.NewID(), apiKey("SECOND", "v2"))
	v, err := s.Vault(w.ctx, "prod")
	ok(t, err)
	if len(v.Secrets) != 2 || v.Offline {
		t.Fatalf("%d secrets, offline %v", len(v.Secrets), v.Offline)
	}
	_, err = w.e.Revoke(w.ctx, w.admin, w.vault, []logs.ID{w.m.Identity().ID()})
	ok(t, err)
	_, err = s.Vault(w.ctx, "prod")
	want(t, err, machine.ErrRevoked)
}
