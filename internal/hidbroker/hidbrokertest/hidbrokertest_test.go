package hidbrokertest

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/hidbroker"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus/secretbustest"
)

// TestQueryAndFake: the bus knows the service file but no owner; the stand-in owns the name, lists its one device
// and hands out a pipe; after it ends the name is free again.
func TestQueryAndFake(t *testing.T) {
	services := t.TempDir()
	file := "[D-BUS Service]\nName=" + hidbroker.Name + "\nExec=/bin/false\n"
	if err := os.WriteFile(filepath.Join(services, hidbroker.Name+".service"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := secretbustest.ActivationBus(t, services)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if s, err := Query(ctx, addr); err != nil || s != (State{Activatable: true}) {
		t.Fatalf("before: %+v %v", s, err)
	}

	t.Setenv("DBUS_SESSION_BUS_ADDRESS", addr)
	serve, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- ServeFake(serve, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	var s State
	for {
		var err error
		if s, err = Query(ctx, addr); err != nil {
			t.Fatal(err)
		}
		if s.Owned {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("ServeFake ended: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if s.OwnerPID != uint32(os.Getpid()) {
		t.Fatalf("owner %+v, want this process %d", s, os.Getpid())
	}

	conn := secretbustest.Connect(t, addr)
	obj := conn.Object(hidbroker.Name, hidbroker.Path)
	var devices []hidbroker.Device
	if err := obj.CallWithContext(ctx, hidbroker.Interface+".ListFIDODevices", 0).Store(&devices); err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].Name != FakeProduct || len(devices[0].ID) != 32 {
		t.Fatalf("devices %+v", devices)
	}
	var fd dbus.UnixFD
	if err := obj.CallWithContext(ctx, hidbroker.Interface+".OpenFIDODevice", 0, devices[0].ID).Store(&fd); err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "received")
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || fi.Mode().Type() != os.ModeNamedPipe {
		t.Fatalf("received %v %v, want a pipe", fi, err)
	}
	if n, err := f.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("read %d %v, want EOF", n, err)
	}

	stop()
	if err := <-done; err != nil {
		t.Fatalf("ServeFake: %v", err)
	}
	if s, err := Query(ctx, addr); err != nil || s.Owned {
		t.Fatalf("after: %+v %v", s, err)
	}
}

// TestQueryNoBus: a bus that cannot be reached is an error.
func TestQueryNoBus(t *testing.T) {
	if _, err := Query(context.Background(), "unix:path="+filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("Query without a bus succeeded")
	}
}
