package hidbroker

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus/secretbustest"
)

// TestMain shortens the hand-over delay: Serve waits for it before it returns.
func TestMain(m *testing.M) {
	handOverDelay = 50 * time.Millisecond
	os.Exit(m.Run())
}

// pipeConn is a received descriptor as a ctap.Conn (the test's fromFD; hidraw.FromFD refuses a pipe).
type pipeConn struct{ f *os.File }

func (p pipeConn) WriteReport([]byte) error { return nil }
func (p pipeConn) ReadReport(context.Context) ([]byte, error) {
	b := make([]byte, ctap.ReportSize)
	n, err := p.f.Read(b)
	return b[:n], err
}
func (p pipeConn) Close() error { return p.f.Close() }

func acceptFD(fd int) (ctap.Conn, error) { return pipeConn{os.NewFile(uintptr(fd), "received")}, nil }

// serveOn starts the broker on a private bus and waits until it owns the name; stop ends it (again at cleanup).
func serveOn(t *testing.T, addr string, dev Devices) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	log, _ := logger()
	go func() { done <- Serve(ctx, secretbustest.Connect(t, addr), dev, log, time.Minute) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Serve: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	waitOwned(t, addr, true)
	return stop
}

func waitOwned(t *testing.T, addr string, want bool) {
	t.Helper()
	conn := secretbustest.Connect(t, addr)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		var has bool
		if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, Name).Store(&has); err != nil {
			t.Fatal(err)
		}
		if has == want {
			return
		}
	}
	t.Fatalf("name owned: want %v", want)
}

func clientOn(addr string, fromFD func(int) (ctap.Conn, error)) client {
	return client{connect: func() (*dbus.Conn, error) { return dbus.Connect(addr) }, fromFD: fromFD,
		timeout: 5 * time.Second}
}

// TestOverBus: the app lists the keys and receives one descriptor per key over a real bus; the descriptor is the
// broker's node (data written to the node's other end arrives); hidraw.FromFD refuses a descriptor that is no hidraw
// node (27 HB-3).
func TestOverBus(t *testing.T) {
	addr := secretbustest.Bus(t)
	dev := newFake(t, "hidraw1", "hidraw2")
	stop := serveOn(t, addr, dev)

	conns, err := clientOn(addr, acceptFD).open()
	if err != nil || len(conns) != 2 {
		t.Fatalf("open: %d %v", len(conns), err)
	}
	// The pipes still open in the broker are the ones it handed over (the list opened and closed two before).
	handed := dev.open()
	if len(handed) != 2 {
		t.Fatalf("%d descriptors handed over", len(handed))
	}
	for _, w := range handed {
		if _, err := w.WriteString("ping"); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range conns {
		got, err := c.ReadReport(context.Background())
		if err != nil || string(got) != "ping" {
			t.Fatalf("received descriptor: %q %v", got, err)
		}
		_ = c.Close()
	}

	_, err = clientOn(addr, hidraw.FromFD).open()
	if !errors.Is(err, ctap.ErrDevice) || !strings.Contains(err.Error(), "not a character device") {
		t.Fatalf("FromFD: %v", err)
	}

	// A broker that ends closes the descriptors it still holds.
	stop()
	if left := dev.open(); len(left) != 0 {
		t.Fatalf("%d descriptors left open", len(left))
	}
}

func TestClientErrors(t *testing.T) {
	addr := secretbustest.Bus(t)

	// No owner and nothing to activate (HB-5 "broker unavailable").
	_, err := clientOn(addr, acceptFD).open()
	var de dbus.Error
	if !errors.Is(err, ctap.ErrBrokerUnavailable) || !errors.As(err, &de) ||
		de.Name != "org.freedesktop.DBus.Error.ServiceUnknown" {
		t.Fatalf("no broker: %v", err)
	}
	c := client{connect: func() (*dbus.Conn, error) { return nil, errors.New("no session bus") }}
	if _, err := c.open(); !errors.Is(err, ctap.ErrBrokerUnavailable) {
		t.Fatalf("no bus: %v", err)
	}

	// The broker lists no key: no error, no connection ("no security key" comes from ctap.OpenAll).
	dev := newFake(t)
	serveOn(t, addr, dev)
	if conns, err := clientOn(addr, acceptFD).open(); conns != nil || err != nil {
		t.Fatalf("no key: %v %v", conns, err)
	}

	// The key is listed but the broker refuses to open it.
	addr = secretbustest.Bus(t)
	dev = newFake(t, "hidraw1")
	dev.failAfter = 1
	serveOn(t, addr, dev)
	if _, err := clientOn(addr, acceptFD).open(); !errors.Is(err, ctap.ErrDevice) ||
		!strings.Contains(err.Error(), errRefused) {
		t.Fatalf("refused: %v", err)
	}
}

func TestOpenError(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"refused":      {dbus.Error{Name: errRefused}, ctap.ErrDevice},
		"gone":         {dbus.Error{Name: errUnknownDevice}, ctap.ErrDevice},
		"exiting":      {dbus.Error{Name: errExiting}, ctap.ErrBrokerUnavailable},
		"no reply":     {dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}, ctap.ErrBrokerUnavailable},
		"disconnected": {errors.New("dbus: connection closed by user"), ctap.ErrBrokerUnavailable},
	} {
		got := openError(tc.err)
		if !errors.Is(got, tc.want) || (tc.want == ctap.ErrDevice) == errors.Is(got, ctap.ErrBrokerUnavailable) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestCloseFDs(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	fd, err := unixDup(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	closeFDs([]any{"text", dbus.UnixFD(fd), 7})
	// The descriptor is closed: a second close fails with EBADF.
	if err := os.NewFile(uintptr(fd), "again").Close(); err == nil {
		t.Fatal("descriptor still open")
	}
}

// TestSquatter: a peer that answers with another signature hands nothing over (its descriptors are closed) and
// counts as an unavailable broker.
func TestSquatter(t *testing.T) {
	addr := secretbustest.Bus(t)
	conn := secretbustest.Connect(t, addr)
	list := func() ([]Device, *dbus.Error) { return []Device{{ID: "a"}}, nil }
	open := func(string) (dbus.UnixFD, dbus.UnixFD, *dbus.Error) { return 0, 1, nil }
	_ = conn.ExportMethodTable(map[string]any{"ListFIDODevices": list, "OpenFIDODevice": open}, Path, Interface)
	if _, err := conn.RequestName(Name, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}
	if conns, err := clientOn(addr, acceptFD).open(); conns != nil || !errors.Is(err, ctap.ErrBrokerUnavailable) {
		t.Fatalf("%v %v", conns, err)
	}
	listFD := func() ([]Device, dbus.UnixFD, *dbus.Error) { return nil, 0, nil }
	_ = conn.ExportMethodTable(map[string]any{"ListFIDODevices": listFD}, Path, Interface)
	if _, err := clientOn(addr, acceptFD).open(); !errors.Is(err, ctap.ErrBrokerUnavailable) {
		t.Fatalf("list with a descriptor: %v", err)
	}
}

// TestClientLimit: the client opens at most MaxDevices, whatever a broker lists.
func TestClientLimit(t *testing.T) {
	addr := secretbustest.Bus(t)
	conn := secretbustest.Connect(t, addr)
	var opens atomic.Int32
	list := func() ([]Device, *dbus.Error) {
		out := make([]Device, MaxDevices+3)
		for i := range out {
			out[i] = Device{ID: string(rune('a' + i))}
		}
		return out, nil
	}
	open := func(string) (dbus.UnixFD, *dbus.Error) {
		opens.Add(1)
		return 0, dbus.NewError(errUnknownDevice, nil)
	}
	_ = conn.ExportMethodTable(map[string]any{"ListFIDODevices": list, "OpenFIDODevice": open}, Path, Interface)
	if _, err := conn.RequestName(Name, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}
	if _, err := clientOn(addr, acceptFD).open(); !errors.Is(err, ctap.ErrDevice) || opens.Load() != MaxDevices {
		t.Fatalf("%d opens: %v", opens.Load(), err)
	}
}

func TestServe(t *testing.T) {
	addr := secretbustest.Bus(t)
	log, _ := logger()

	// Idle: the broker gives up the name and returns.
	start := time.Now()
	if err := Serve(context.Background(), secretbustest.Connect(t, addr), newFake(t), log, 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 30*time.Millisecond {
		t.Fatal("returned before the idle time")
	}
	waitOwned(t, addr, false)

	// Another connection owns the name.
	secretbustest.Own(t, addr, Name)
	if err := Serve(context.Background(), secretbustest.Connect(t, addr), newFake(t), log, time.Minute); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("taken: %v", err)
	}

	// A closed connection.
	conn, err := dbus.Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := Serve(context.Background(), conn, newFake(t), log, time.Minute); err == nil ||
		errors.Is(err, ErrNameTaken) {
		t.Fatalf("closed: %v", err)
	}
}

func TestRun(t *testing.T) {
	log, _ := logger()
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "FLATPAK_ID" {
				return v
			}
			return ""
		}
	}
	for _, id := range []string{"", "space.symbolon.Desktop", "other.App"} {
		if err := Run(context.Background(), env(id), newFake(t), log); !errors.Is(err, ErrNotFlatpak) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	io := errors.New("no bus")
	err := run(context.Background(), env(Name), func() (*dbus.Conn, error) { return nil, io }, newFake(t), log)
	if !errors.Is(err, io) {
		t.Fatalf("connect: %v", err)
	}
	addr := secretbustest.Bus(t)
	secretbustest.Own(t, addr, Name)
	err = run(context.Background(), env(Name), func() (*dbus.Conn, error) { return dbus.Connect(addr) }, newFake(t), log)
	if !errors.Is(err, ErrNameTaken) {
		t.Fatalf("taken: %v", err)
	}
	addr = secretbustest.Bus(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = run(ctx, env(Name), func() (*dbus.Conn, error) { return dbus.Connect(addr) }, newFake(t), log)
	if err != nil {
		t.Fatalf("served: %v", err)
	}
}

// TestChain covers every outcome of the path order of 27 HB-5.
func TestChain(t *testing.T) {
	key := []ctap.Conn{pipeConn{}}
	refused := errors.New("x")
	refused = errors.Join(ctap.ErrDevice, refused)
	missing := os.ErrNotExist
	unavailable := ctap.ErrBrokerUnavailable
	opener := func(c []ctap.Conn, err error) (ctap.Opener, *int) {
		calls := 0
		return func() ([]ctap.Conn, error) { calls++; return c, err }, &calls
	}
	for name, tc := range map[string]struct {
		dc, bc       []ctap.Conn
		derr, berr   error
		want         []ctap.Conn
		err          error
		brokerCalled bool
	}{
		"direct":                      {dc: key, want: key},
		"broker":                      {derr: missing, bc: key, want: key, brokerCalled: true},
		"refused direct, broker key":  {derr: refused, bc: key, want: key, brokerCalled: true},
		"refused direct wins":         {derr: refused, berr: unavailable, err: ctap.ErrDevice, brokerCalled: true},
		"broker unavailable":          {derr: missing, berr: unavailable, err: unavailable, brokerCalled: true},
		"broker refused":              {derr: missing, berr: refused, err: ctap.ErrDevice, brokerCalled: true},
		"no key anywhere":             {brokerCalled: true},
		"no FIDO node, no broker":     {berr: unavailable, brokerCalled: true},
		"no FIDO node, broker error":  {berr: refused, err: ctap.ErrDevice, brokerCalled: true},
		"direct missing, broker none": {derr: missing, brokerCalled: true},
	} {
		direct, _ := opener(tc.dc, tc.derr)
		broker, calls := opener(tc.bc, tc.berr)
		got, err := chain(direct, broker)()
		if !reflect.DeepEqual(got, tc.want) || (tc.err == nil) != (err == nil) || !errors.Is(err, tc.err) ||
			(*calls == 1) != tc.brokerCalled {
			t.Errorf("%s: %v %v (broker called %d)", name, got, err, *calls)
		}
	}
}

func TestDesktop(t *testing.T) {
	ptr := func(o ctap.Opener) uintptr { return reflect.ValueOf(o).Pointer() }
	if ptr(Desktop(func(string) string { return "" })) != ptr(hidraw.System) {
		t.Fatal("outside Flatpak: not hidraw.System")
	}
	in := Desktop(func(k string) string { return map[string]string{"FLATPAK_ID": "space.symbolon.Desktop"}[k] })
	if ptr(in) == ptr(hidraw.System) {
		t.Fatal("inside Flatpak: no broker")
	}
	b := Broker()
	if b == nil {
		t.Fatal("Broker")
	}
}

// unixDup duplicates the descriptor of f (the test owns the copy).
func unixDup(f *os.File) (int, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	fd := -1
	var derr error
	if err := raw.Control(func(d uintptr) { fd, derr = syscall.Dup(int(d)) }); err != nil {
		return 0, err
	}
	return fd, derr
}
