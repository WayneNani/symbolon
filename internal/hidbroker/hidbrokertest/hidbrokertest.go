// Package hidbrokertest holds the D-Bus helpers of the smoke test of the FIDO device broker in its Flatpak sandbox
// (server/internal/e2e/flatpak, OI-280): what a bus knows about the broker's name, and a stand-in broker that hands
// out the read end of a pipe instead of a hidraw node. It is imported by tests only (.golangci.yml
// hidbrokertest-only-in-tests), never by the broker or the app, so no release build carries the stand-in: a broker
// that hands out arbitrary descriptors would be attack surface (the app refuses them, 27 HB-3, which is exactly what
// the smoke test checks). It lives below hidbroker because D-Bus is allowed only there and in secretbus
// (.golangci.yml dbus-only-in-secretbus).
package hidbrokertest

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
	"github.com/WayneNani/symbolon/internal/hidbroker"
)

// State is what a bus knows about the broker's name (27 HB-1).
type State struct {
	// Activatable: the bus has a service file for the name (Flatpak exported it, 27 HB-9).
	Activatable bool
	// Owned: a connection owns the name.
	Owned bool
	// OwnerPID is the process of the owning connection as the bus sees it; for a sandboxed broker that is the
	// xdg-dbus-proxy Flatpak started for it.
	OwnerPID uint32
}

// Query asks the bus at addr about the broker's name.
func Query(ctx context.Context, addr string) (State, error) {
	conn, err := dbus.Connect(addr, dbus.WithContext(ctx))
	if err != nil {
		return State{}, err
	}
	defer func() { _ = conn.Close() }()
	bus := conn.BusObject()
	var s State
	var names []string
	if err := bus.CallWithContext(ctx, "org.freedesktop.DBus.ListActivatableNames", 0).Store(&names); err != nil {
		return State{}, fmt.Errorf("ListActivatableNames: %w", err)
	}
	s.Activatable = slices.Contains(names, hidbroker.Name)
	if err := bus.CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, hidbroker.Name).Store(&s.Owned); err != nil {
		return State{}, fmt.Errorf("NameHasOwner: %w", err)
	}
	if !s.Owned {
		return s, nil
	}
	err = bus.CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixProcessID", 0, hidbroker.Name).Store(&s.OwnerPID)
	if err != nil {
		return State{}, fmt.Errorf("GetConnectionUnixProcessID: %w", err)
	}
	return s, nil
}

// ServeFake serves the broker's interface on the session bus with hidbroker.Serve, the broker's own code, until ctx
// ends: one device whose OpenFIDODevice descriptor is the read end of an empty pipe. Serve owns the name with
// RequestName and gives it up with ReleaseName; ServeFake then checks on the same, still open connection that the
// name has no owner any more, so the release did not come from a closed connection.
func ServeFake(ctx context.Context, log *slog.Logger) error {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return fmt.Errorf("session bus: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := hidbroker.Serve(ctx, conn, pipes{}, log, time.Hour); err != nil {
		return err
	}
	check, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var owned bool
	err = conn.BusObject().CallWithContext(check, "org.freedesktop.DBus.NameHasOwner", 0, hidbroker.Name).Store(&owned)
	switch {
	case err != nil:
		return fmt.Errorf("NameHasOwner after the release: %w", err)
	case owned:
		return fmt.Errorf("%s still has an owner after ReleaseName", hidbroker.Name)
	}
	return nil
}

// FakeProduct is the product name of the stand-in's device.
const FakeProduct = "Symbolon smoke test (a pipe, not a security key)"

// pipes is a hidbroker.Devices with one device that is a pipe.
type pipes struct{}

func (pipes) Nodes() ([]hidraw.Node, []error) {
	return []hidraw.Node{{Name: "hidraw-smoke", Path: "/sys/devices/smoke/hidraw/hidraw-smoke"}}, nil
}

func (pipes) Open(hidraw.Node) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	_ = w.Close() // the reader sees EOF; nothing is ever written
	return r, nil
}

func (pipes) Product(*os.File) (string, error) { return FakeProduct, nil }
