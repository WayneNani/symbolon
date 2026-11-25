package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
)

// TestUnreachable: only a failure to reach the server lets the machine use its cache (MS-3); everything else fails
// closed.
func TestUnreachable(t *testing.T) {
	if err := unreachable(fmt.Errorf("dial: %w", client.ErrUnavailable)); !errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("unavailable: %v", err)
	}
	other := errors.New("sign-in refused")
	if err := unreachable(other); !errors.Is(err, other) || errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("other: %v", err)
	}
	if unreachable(nil) != nil {
		t.Fatal("nil")
	}
}

// TestDialRefusesInsecureOrigin: the Connect client accepts only an https origin, and that refusal is not
// "unreachable".
func TestDialRefusesInsecureOrigin(t *testing.T) {
	m, err := machine.Prepare(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, err = dial(context.Background(), "http://vault.example.org", nil, logs.ID{}, m.Identity())
	if err == nil || errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("http origin: %v", err)
	}
}

// TestDialUnreachable: a server that does not answer is "unreachable", so the machine may use its cache.
func TestDialUnreachable(t *testing.T) {
	m, err := machine.Prepare(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, err = dial(context.Background(), "https://127.0.0.1:1", nil, logs.ID{}, m.Identity())
	if !errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("closed port: %v", err)
	}
}

// TestEnv: the service gets the Postgres driver and the machine dialer.
func TestEnv(t *testing.T) {
	e := env()
	if e.DB == nil || e.Dial == nil || e.Now == nil {
		t.Fatal(e)
	}
}
