package hidbroker

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/ctap"
	"github.com/WayneNani/symbolon/internal/keystore/secretbus/secretbustest"
	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/tpm2/relay"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
)

// fakeTPM counts its Close.
type fakeTPM struct {
	tpm2.Transport
	closed atomic.Int32
}

func (f *fakeTPM) Close() error { f.closed.Add(1); return nil }

// withTPM makes openTPM return d or err; a broker on the bus is started after it and ended before the next one.
func withTPM(t *testing.T, d tpmDevice, err error) {
	old := openTPM
	openTPM = func() (tpmDevice, error) { return d, err }
	t.Cleanup(func() { openTPM = old })
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

// TestTPMOverBus (27 HB-11): the app reaches the TPM through the broker, and nothing but the key store's commands pass;
// the broker closes the TPM when the app closes its end.
func TestTPMOverBus(t *testing.T) {
	d := &fakeTPM{Transport: swtpm.Start(t)}
	addr := secretbustest.Bus(t)
	withTPM(t, d, nil)
	stop := serveOn(t, addr, newFake(t))
	tr, end, err := clientOn(addr, nil).openTPM()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tpm2.ReadProperties(tr); err != nil {
		t.Fatal(err)
	}
	if err := end(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the broker kept the TPM", func() bool { return d.closed.Load() == 1 })

	// A command that is not on the list (TPM2_Clear) ends the relay.
	tr, _, err = clientOn(addr, nil).openTPM()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Send([]byte{0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x26, 0x40, 0, 0, 0x0A}); err == nil {
		t.Fatal("cleared the TPM")
	}
	eventually(t, "the broker kept the TPM after a refusal", func() bool { return d.closed.Load() == 2 })

	// A broker that ends waits for a relay that still runs.
	_, end, err = clientOn(addr, nil).openTPM()
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { _ = end() })
	stop()
	if d.closed.Load() != 3 {
		t.Fatal("ended before the relay")
	}
}

func TestTPMRefusals(t *testing.T) {
	addr := secretbustest.Bus(t)
	c := clientOn(addr, nil)
	if _, _, err := c.openTPM(); !errors.Is(err, ctap.ErrBrokerUnavailable) {
		t.Fatalf("no broker: %v", err)
	}
	for _, x := range []struct{ tpm, want error }{
		{tpm2.ErrNoDevice, tpm2.ErrNoDevice},
		{tpm2.ErrPermission, tpm2.ErrPermission},
		{errors.New("busy"), ctap.ErrBrokerUnavailable},
	} {
		withTPM(t, nil, x.tpm)
		stop := serveOn(t, addr, newFake(t))
		if _, _, err := c.openTPM(); !errors.Is(err, x.want) {
			t.Fatalf("%v: %v", x.tpm, err)
		}
		stop()
	}
	withTPM(t, nil, errors.New("busy"))
	serveOn(t, addr, newFake(t))
	slow := clientOn(addr, nil)
	slow.timeout = 0
	if _, _, err := slow.openTPM(); !errors.Is(err, ctap.ErrBrokerUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("no answer in time: %v", err)
	}
	bad := clientOn("unix:path=/nonexistent", nil)
	if _, _, err := bad.openTPM(); !errors.Is(err, ctap.ErrBrokerUnavailable) {
		t.Fatalf("no bus: %v", err)
	}
}

// odd is a broker whose descriptor is no relay.
type odd struct{ fd dbus.UnixFD }

func (o odd) OpenTPM() (dbus.UnixFD, *dbus.Error) { return o.fd, nil }

// oddPair answers with a second value, which the app does not expect.
type oddPair struct{ fd dbus.UnixFD }

func (o oddPair) OpenTPM() (string, dbus.UnixFD, *dbus.Error) { return "fd", o.fd, nil }

// TestOddBroker: an answer that is no socket, or none of the method, is no broker. The app keeps neither its descriptor nor
// the connection to the bus.
func TestOddBroker(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	fd := dbus.UnixFD(w.Fd())
	for _, broker := range []any{odd{fd}, oddPair{fd}} {
		addr := secretbustest.Bus(t)
		conn := secretbustest.Connect(t, addr)
		if err := conn.Export(broker, Path, TPMInterface); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.RequestName(Name, dbus.NameFlagDoNotQueue); err != nil {
			t.Fatal(err)
		}
		var used *dbus.Conn
		c := clientOn(addr, nil)
		c.connect = func() (*dbus.Conn, error) {
			var err error
			used, err = dbus.Connect(addr)
			return used, err
		}
		if _, _, err := c.openTPM(); !errors.Is(err, ctap.ErrBrokerUnavailable) {
			t.Fatalf("%T: %v", broker, err)
		}
		if used.Connected() {
			t.Fatal("the connection to the bus stays open")
		}
	}
	// Without the app's copies the write end is ours alone: the reader sees the end.
	_ = w.Close()
	_ = r.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("a descriptor stays open: %v", err)
	}
}

// TestRelayWithoutDescriptors: a broker that runs out of descriptors refuses and closes the TPM.
func TestRelayWithoutDescriptors(t *testing.T) {
	d := &fakeTPM{}
	withTPM(t, d, nil)
	pair = func() (net.Conn, *os.File, error) { return nil, nil, syscall.EMFILE }
	t.Cleanup(func() { pair = relay.Pair })
	log, _ := logger()
	touched := 0
	s := newService(newFake(t), log, func() { touched++ }, func(*os.File) bool { return true })
	_, err := s.relayTPM(&gate{})
	if err == nil || err.Name != errRefused || d.closed.Load() != 1 || s.relays != 0 || touched != 1 {
		t.Fatalf("%v, closed %d, running %d, touched %d", err, d.closed.Load(), s.relays, touched)
	}
}

// TestRelayLimits: too many relays, too many descriptors and a broker that ends refuse, close what they opened and count
// nothing.
func TestRelayLimits(t *testing.T) {
	d := &fakeTPM{}
	withTPM(t, d, nil)
	log, text := logger()
	take := true
	var mine []*os.File
	s := newService(newFake(t), log, func() {}, func(f *os.File) bool {
		if take {
			mine = append(mine, f)
		}
		return take
	})
	calls := &gate{}
	for range maxRelays {
		if _, err := s.relayTPM(calls); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.relayTPM(calls); err == nil || err.Name != errRefused || d.closed.Load() != 0 {
		t.Fatalf("one too many: %v", err)
	}
	for _, f := range mine {
		_ = f.Close()
	}
	running := func() int { s.mu.Lock(); defer s.mu.Unlock(); return s.relays }
	eventually(t, "the relays did not end", func() bool { return running() == 0 && d.closed.Load() == maxRelays })
	take = false
	if _, err := s.relayTPM(calls); err == nil || err.Name != errRefused || d.closed.Load() != maxRelays+1 || running() != 0 {
		t.Fatalf("descriptor not taken: %v", err)
	}
	withTPM(t, nil, tpm2.ErrNoDevice)
	if _, err := s.relayTPM(calls); err == nil || err.Name != errNoTPM || running() != 0 {
		t.Fatal(err)
	}
	calls.close() // returns: no call is counted any more
	if _, err := s.relayTPM(calls); err == nil || err.Name != errExiting {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "too many") || strings.Contains(text.String(), "relay ended") {
		t.Fatal(text.String())
	}
}

// TestTPMOpener: the relay is only for the sandbox, and only where it shows no TPM.
func TestTPMOpener(t *testing.T) {
	c := clientOn("unix:path=/nonexistent", nil)
	d := &fakeTPM{}
	withTPM(t, d, nil)
	tr, end, err := tpmOpener(true, c)()
	if err != nil || tr != tpmDevice(d) || end() != nil || d.closed.Load() != 1 {
		t.Fatal(err)
	}
	for _, x := range []struct {
		sandbox   bool
		tpm, want error
	}{
		{false, tpm2.ErrNoDevice, tpm2.ErrNoDevice},
		{true, tpm2.ErrNoDevice, ctap.ErrBrokerUnavailable},
		{true, tpm2.ErrPermission, tpm2.ErrPermission},
	} {
		withTPM(t, nil, x.tpm)
		if _, _, err := tpmOpener(x.sandbox, c)(); !errors.Is(err, x.want) {
			t.Fatalf("%+v: %v", x, err)
		}
	}
}

// TestTPMDevice: outside a sandbox the opener is the device node; this computer may have one or not.
func TestTPMDevice(t *testing.T) {
	_, end, err := TPM(func(string) string { return "" })()
	if err == nil {
		err = end()
	}
	if err != nil && !errors.Is(err, tpm2.ErrNoDevice) && !errors.Is(err, tpm2.ErrPermission) {
		t.Fatal(err)
	}

	// Only the Flatpak sets FLATPAK_ID, and only there the broker is asked.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
	withTPM(t, nil, tpm2.ErrNoDevice)
	for id, want := range map[string]error{"": tpm2.ErrNoDevice, "space.symbolon.Desktop": ctap.ErrBrokerUnavailable} {
		if _, _, err := TPM(func(string) string { return id })(); !errors.Is(err, want) {
			t.Fatalf("FLATPAK_ID=%q: %v", id, err)
		}
	}
}
