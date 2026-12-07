package secretbustest_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus/secretbustest"
)

// TestSecrets runs the key store through the real adapter against the fake service: what the Flatpak smoke test
// relies on (an item in the app's collection, written and read back, locked after each step) holds.
func TestSecrets(t *testing.T) {
	addr := secretbustest.Bus(t)
	s := secretbustest.StartSecrets(t, addr)
	store := keystore.SecretService{API: secretbus.SecretService{Conn: secretbustest.Connect(t, addr)}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const id = "0123456789abcdef0123456789abcdef"
	if _, err := store.Load(ctx, id); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("load before create: %v", err)
	}
	created, err := store.Create(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(ctx, id)
	if err != nil || string(loaded) != string(created) {
		t.Fatalf("load: %v", err)
	}
	items := s.Items()
	if len(items) != 1 || items[0].Collection != keystore.CollectionLabel || items[0].Attributes["store"] != id ||
		items[0].Label == "" {
		t.Fatalf("items %+v", items)
	}
	if err := store.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if len(s.Items()) != 0 {
		t.Fatalf("items after delete %+v", s.Items())
	}
	calls := s.Calls()
	for _, want := range []string{"OpenSession:plain", "CreateCollection", "Unlock", "CreateItem", "Lock", "SearchItems",
		"GetSecret", "Delete"} {
		if !slices.Contains(calls, want) {
			t.Fatalf("calls %v, missing %s", calls, want)
		}
	}
	// Every step ends locked (07 KS-2): the last call is a Lock.
	if calls[len(calls)-1] != "Lock" {
		t.Fatalf("last call %v", calls)
	}
}

// TestLockedAndUnknown: a locked collection refuses items; an unknown collection cannot be unlocked; only the plain
// session is offered.
func TestLockedAndUnknown(t *testing.T) {
	addr := secretbustest.Bus(t)
	secretbustest.StartSecrets(t, addr)
	api := secretbus.SecretService{Conn: secretbustest.Connect(t, addr)}
	ctx := context.Background()
	col, err := api.CreateCollection(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := api.Lock(ctx, col); err != nil {
		t.Fatal(err)
	}
	if err := api.CreateItem(ctx, col, "l", map[string]string{"a": "b"}, []byte("s")); err == nil {
		t.Fatal("item in a locked collection")
	}
	if err := api.Unlock(ctx, "/org/freedesktop/secrets/collection/none"); err == nil {
		t.Fatal("unknown collection unlocked")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(api.Unlock(ctx, col))
	must(api.CreateItem(ctx, col, "l", map[string]string{"a": "b"}, []byte("s")))
	found, err := api.SearchItems(ctx, col, map[string]string{"a": "b"})
	must(err)
	if len(found) != 1 {
		t.Fatalf("found %v", found)
	}
	must(api.Lock(ctx, col))
	if _, err := api.GetSecret(ctx, found[0]); err == nil {
		t.Fatal("secret of a locked collection")
	}
	if err := api.DeleteItem(ctx, found[0]); err == nil {
		t.Fatal("deleted from a locked collection")
	}
}

// TestOwnAndPing: an owned name answers Ping, an unowned one gives ServiceUnknown; ErrorName reads only D-Bus errors.
func TestOwnAndPing(t *testing.T) {
	addr := secretbustest.Bus(t)
	secretbustest.Own(t, addr, "org.example.Owned")
	ctx := context.Background()
	if err := secretbustest.Ping(ctx, addr, "org.example.Owned"); err != nil {
		t.Fatal(err)
	}
	err := secretbustest.Ping(ctx, addr, "org.example.Missing")
	if got := secretbustest.ErrorName(err); got != "org.freedesktop.DBus.Error.ServiceUnknown" {
		t.Fatalf("missing name: %v (%s)", err, got)
	}
	if err := secretbustest.Ping(ctx, "unix:path=/nonexistent/bus", "x.y"); err == nil ||
		secretbustest.ErrorName(err) != "" {
		t.Fatalf("no bus: %v", err)
	}
}
