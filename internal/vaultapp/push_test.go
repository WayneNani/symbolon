package vaultapp

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

func pushSub(t *testing.T, endpoint string) sync.PushSubscription {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	must(t, err)
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	return sync.PushSubscription{Endpoint: endpoint, P256dh: k.PublicKey().Bytes(), Auth: auth}
}

// TestPushSubscription: the device's subscription through the session (spec/17 §4).
func TestPushSubscription(t *testing.T) {
	w, x := paired(t)
	ctx := context.Background()
	sub := pushSub(t, "https://push.example.org/upAbc")
	wantCode(t, x.app.RegisterPush(ctx, sub), CodeUnavailable)
	w.srv.SetPushOrigins([]string{"https://push.example.org"})
	cfg, err := x.app.PushConfig(ctx)
	must(t, err)
	if !cfg.Enabled || cfg.Subscribed {
		t.Fatalf("config %+v", cfg)
	}
	must(t, x.app.RegisterPush(ctx, sub))
	if cfg, _ := x.app.PushConfig(ctx); !cfg.Subscribed {
		t.Fatal("not subscribed")
	}
	wantCode(t, x.app.RegisterPush(ctx, pushSub(t, "https://elsewhere.example.org/up")), CodeInvalid)
	must(t, x.app.UnregisterPush(ctx))
	if cfg, _ := x.app.PushConfig(ctx); cfg.Subscribed {
		t.Fatal("subscribed after unregistering")
	}
	// A server that cannot be reached.
	w.net.down = errInjected
	_, err = x.app.PushConfig(ctx)
	wantCode(t, err, CodeUnknown)
	wantCode(t, x.app.RegisterPush(ctx, sub), CodeUnknown)
	w.net.down = nil
	// Locked: nothing reaches the server.
	x.app.Lock()
	_, err = x.app.PushConfig(ctx)
	wantCode(t, err, CodeLocked)
	wantCode(t, x.app.RegisterPush(ctx, sub), CodeLocked)
	wantCode(t, x.app.UnregisterPush(ctx), CodeLocked)
	wantCode(t, x.app.PushReceived(ctx), CodeLocked)
}

// TestPushReceivedOnlySyncs (NT-12): a ping is the normal sync. Any number of forged pings without a change write
// nothing but the device's gossip record (no write that would queue a ping, NT-2), change nothing the user sees,
// and do not count as activity (the idle lock still fires). A real change arrives with the next ping; a sync problem
// is reported by the sync status, not by the ping.
func TestPushReceivedOnlySyncs(t *testing.T) {
	w, x := paired(t)
	ctx := context.Background()
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "neu"})
	must(t, x.app.PushReceived(ctx))
	list, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "neu"})
	must(t, err)
	if len(list) != 1 {
		t.Fatalf("change not synced: %d", len(list))
	}
	snapshot := func() [4]int {
		srv := w.srv.Session(w.phone.acct())
		l, err := srv.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: w.phone.acct()}, 0)
		must(t, err)
		v, err := srv.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: w.phone.personal()}, 0)
		must(t, err)
		h, err := srv.GetHeads(ctx, w.phone.personal(), 0)
		must(t, err)
		return [4]int{len(l), len(v), len(h.Records), len(w.srv.Envelopes(w.phone.acct()))}
	}
	before, writes := snapshot(), w.srv.Writes()
	all, err := x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}})
	must(t, err)
	w.clock.advance(DefaultIdleTimeout / 2)
	for range 20 {
		must(t, x.app.PushReceived(ctx))
	}
	if snapshot() != before || w.srv.Writes()-writes > 20 {
		t.Fatalf("20 pings wrote %v → %v (%d writes)", before, snapshot(), w.srv.Writes()-writes)
	}
	st, err := x.app.SyncStatus()
	must(t, err)
	if st.State != "ok" || len(all) == 0 {
		t.Fatalf("status %+v, %d items", st, len(all))
	}
	w.clock.advance(DefaultIdleTimeout/2 + 1)
	if x.app.LockState() != Locked {
		t.Fatal("pings kept the app unlocked")
	}
	// A failing sync after a ping: the ping succeeds, the status shows the problem.
	_, x2 := paired(t)
	x2.w.net.down = errInjected
	must(t, x2.app.PushReceived(ctx))
	st, err = x2.app.SyncStatus()
	must(t, err)
	if st.State != "error" {
		t.Fatalf("status %+v", st)
	}
}
