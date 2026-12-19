package hidbroker

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
)

// fakeDevices hands out the read ends of pipes for its nodes.
type fakeDevices struct {
	mu       sync.Mutex
	t        *testing.T
	nodes    []hidraw.Node
	refusals []error
	// fail refuses the node with that name; failAfter refuses every open after that many.
	fail       map[string]error
	failAfter  int
	opens      int
	lastOpened string
	product    string
	productErr error
	// writers maps a handed-out read end to its write end.
	writers map[*os.File]*os.File
}

func newFake(t *testing.T, names ...string) *fakeDevices {
	f := &fakeDevices{t: t, fail: map[string]error{}, failAfter: -1, product: "YubiKey 5", writers: map[*os.File]*os.File{}}
	for _, n := range names {
		f.nodes = append(f.nodes, hidraw.Node{Name: n, Path: "/sys/devices/usb/" + n})
	}
	return f
}

func (f *fakeDevices) Nodes() ([]hidraw.Node, []error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nodes, f.refusals
}

func (f *fakeDevices) Open(n hidraw.Node) (*os.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens++
	f.lastOpened = n.Name
	if err := f.fail[n.Name]; err != nil {
		return nil, err
	}
	if f.failAfter >= 0 && f.opens > f.failAfter {
		return nil, errors.New("device changed")
	}
	r, w, err := os.Pipe()
	if err != nil {
		f.t.Fatal(err)
	}
	// The broker closes the read end (list, hand-over); the test closes the write end.
	f.t.Cleanup(func() { _ = w.Close() })
	f.writers[r] = w
	return r, nil
}

func (f *fakeDevices) Product(*os.File) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.product, f.productErr
}

// open returns the write ends of the pipes whose read end is still open in the broker.
func (f *fakeDevices) open() []*os.File {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*os.File
	for r, w := range f.writers {
		if _, err := r.Stat(); err == nil {
			out = append(out, w)
		}
	}
	return out
}

func logger() (*slog.Logger, *bytes.Buffer) {
	var b bytes.Buffer
	return slog.New(slog.NewTextHandler(&b, nil)), &b
}

func TestProductName(t *testing.T) {
	long := strings.Repeat("a", 127) + "é" // 129 bytes: the cut falls inside é
	for in, want := range map[string]string{
		"YubiKey 5":                 "YubiKey 5",
		"Key\x00\x1b[31m\u202eevil": "Key[31mevil",
		"bad\xffutf8":               "bad\ufffdutf8",
		"Cafe\u0301":                "Café",
		"a\u2028b\u2029c\ue000d":    "abcd",
		long:                        strings.Repeat("a", 127),
		strings.Repeat("b", 128):    strings.Repeat("b", 128),
		strings.Repeat("c", 129):    strings.Repeat("c", 128),
		"":                          "",
	} {
		if got := productName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestList: every qualifying node is opened (HB-2 3), named and closed again; refused nodes are logged and skipped;
// the list stops at MaxDevices; a device keeps its id.
func TestList(t *testing.T) {
	dev := newFake(t, "hidraw1", "hidraw2", "hidraw3")
	dev.refusals = []error{errors.New("hidraw9: virtual device (uhid)")}
	dev.fail["hidraw2"] = errors.New("not on the USB bus")
	log, out := logger()
	touched := 0
	s := newService(dev, log, func() { touched++ }, func(*os.File) bool { return true })
	got, derr := s.list()
	if derr != nil || len(got) != 2 || got[0].Name != "YubiKey 5" || len(got[0].ID) != 32 || got[0].ID == got[1].ID {
		t.Fatalf("list: %+v %v", got, derr)
	}
	for r := range dev.writers {
		if _, err := r.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Error("a listed node stayed open")
		}
	}
	for _, want := range []string{"hidraw9: virtual device (uhid)", "node=hidraw2", "not on the USB bus"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
	again, _ := s.list()
	if again[0].ID != got[0].ID || again[1].ID != got[1].ID || touched != 2 {
		t.Fatalf("ids changed: %+v %+v", got, again)
	}

	dev.productErr = errors.New("ioctl")
	dev.product = "ignored"
	if got, _ := s.list(); got[0].Name != "" {
		t.Fatalf("product error: %+v", got)
	}

	many := newFake(t)
	for i := range MaxDevices + 2 {
		many.nodes = append(many.nodes, hidraw.Node{Name: fmt.Sprint("hidraw", i), Path: fmt.Sprint("/p", i)})
	}
	s = newService(many, log, func() {}, func(*os.File) bool { return true })
	if got, _ := s.list(); len(got) != MaxDevices || many.opens != MaxDevices {
		t.Fatalf("limit: %d devices, %d opens", len(got), many.opens)
	}

	s = newService(newFake(t), log, func() {}, func(*os.File) bool { return true })
	if got, derr := s.list(); got == nil || len(got) != 0 || derr != nil {
		t.Fatalf("none: %#v %v", got, derr)
	}
}

// TestOpen: an id opens the node of its device, found again and checked again; the reason of a refusal is logged,
// never returned.
func TestOpen(t *testing.T) {
	dev := newFake(t, "hidraw1", "hidraw2")
	log, out := logger()
	var handed []*os.File
	touched := 0
	full := false
	s := newService(dev, log, func() { touched++ }, func(f *os.File) bool {
		if full {
			return false
		}
		handed = append(handed, f)
		return true
	})
	list, _ := s.list()

	fd, derr := s.open(list[1].ID)
	if derr != nil || len(handed) != 1 || uintptr(fd) != handed[0].Fd() || dev.writers[handed[0]] == nil {
		t.Fatalf("open: %d %v", fd, derr)
	}

	// The device is found by its path, wherever it is in the list now.
	dev.nodes = []hidraw.Node{dev.nodes[1], dev.nodes[0]}
	if _, derr := s.open(list[0].ID); derr != nil || dev.lastOpened != "hidraw1" {
		t.Fatalf("reordered: opened %s, %v", dev.lastOpened, derr)
	}
	dev.nodes = []hidraw.Node{dev.nodes[1], dev.nodes[0]}
	handed = nil

	// An unknown id opens nothing, not even a node without a path.
	dev.nodes = append(dev.nodes, hidraw.Node{Name: "hidraw0"})
	if _, derr := s.open("unknown"); derr == nil || derr.Name != errUnknownDevice || len(handed) != 0 {
		t.Fatalf("unknown id: %v", derr)
	}
	dev.nodes = dev.nodes[:2]
	dev.nodes = dev.nodes[:1]
	if _, derr := s.open(list[1].ID); derr == nil || derr.Name != errUnknownDevice {
		t.Fatalf("device gone: %v", derr)
	}
	dev.fail["hidraw1"] = errors.New("device changed: secret detail")
	if _, derr := s.open(list[0].ID); derr == nil || derr.Name != errRefused || len(derr.Body) != 0 ||
		!strings.Contains(out.String(), "secret detail") {
		t.Fatalf("refused: %v", derr)
	}
	delete(dev.fail, "hidraw1")

	// Unplugged between the scan and the open: gone, not refused.
	for _, gone := range []error{os.ErrNotExist, syscall.ENODEV} {
		dev.fail["hidraw1"] = gone
		if _, derr := s.open(list[0].ID); derr == nil || derr.Name != errUnknownDevice {
			t.Fatalf("unplugged (%v): %v", gone, derr)
		}
	}
	delete(dev.fail, "hidraw1")

	// Too many descriptors held for replies: refused, the file is closed.
	full = true
	before := dev.opens
	if _, derr := s.open(list[0].ID); derr == nil || derr.Name != errRefused || dev.opens != before+1 ||
		!strings.Contains(out.String(), "too many descriptors") {
		t.Fatalf("full: %v", derr)
	}
	if touched != 9 || len(handed) != 0 {
		t.Fatalf("touched %d, handed %d", touched, len(handed))
	}
}

func pipe(t *testing.T) *os.File {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return r
}

func TestHandOver(t *testing.T) {
	h := newHandOver(10*time.Millisecond, 2)
	r := pipe(t)
	if !h.add(r) {
		t.Fatal("add")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := r.Stat(); errors.Is(err, os.ErrClosed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not closed after the delay")
		}
		time.Sleep(time.Millisecond)
	}
	h.close(r) // already closed: nothing happens
	h.mu.Lock()
	left := len(h.files)
	h.mu.Unlock()
	if left != 0 {
		t.Fatal("a closed descriptor stayed in the list")
	}

	h = newHandOver(time.Hour, 2)
	r2, r3 := pipe(t), pipe(t)
	if !h.add(r2) || !h.add(r3) || h.add(pipe(t)) {
		t.Fatal("limit of 2")
	}
	h.closeAll()
	if _, err := r2.Stat(); !errors.Is(err, os.ErrClosed) || len(h.files) != 0 {
		t.Fatal("closeAll left a descriptor open")
	}

	// drain waits for the delays.
	h = newHandOver(30*time.Millisecond, 2)
	h.drain() // nothing held: returns at once
	start := time.Now()
	h.add(pipe(t))
	h.add(pipe(t))
	h.drain()
	if time.Since(start) < 30*time.Millisecond || len(h.files) != 0 {
		t.Fatal("drain returned before the delay")
	}
}

func TestGate(t *testing.T) {
	var g gate
	for range 2 {
		if !g.enter() {
			t.Fatal("enter")
		}
	}
	g.leave()
	closed := make(chan struct{})
	go func() { g.close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("close did not wait for the running call")
	case <-time.After(30 * time.Millisecond):
	}
	g.leave()
	<-closed
	if g.enter() {
		t.Fatal("enter after close")
	}
	var idle gate
	idle.close() // nothing running
}

// TestGuarded: the method table refuses calls once the broker ends.
func TestGuarded(t *testing.T) {
	log, _ := logger()
	dev := newFake(t, "hidraw1")
	calls := &gate{}
	m := guarded(calls, newService(dev, log, func() {}, func(*os.File) bool { return true }))
	list := m["ListFIDODevices"].(func() ([]Device, *dbus.Error))
	open := m["OpenFIDODevice"].(func(string) (dbus.UnixFD, *dbus.Error))
	got, derr := list()
	if derr != nil || len(got) != 1 {
		t.Fatalf("list: %v", derr)
	}
	if _, derr := open(got[0].ID); derr != nil {
		t.Fatalf("open: %v", derr)
	}
	if calls.n != 0 || len(m) != 2 {
		t.Fatalf("running %d, methods %d", calls.n, len(m))
	}
	calls.close()
	if _, derr := list(); derr == nil || derr.Name != errExiting {
		t.Fatalf("list after close: %v", derr)
	}
	if _, derr := open(got[0].ID); derr == nil || derr.Name != errExiting {
		t.Fatalf("open after close: %v", derr)
	}
}

func TestIdle(t *testing.T) {
	i := newIdle(200 * time.Millisecond)
	start := time.Now()
	for range 3 {
		time.Sleep(50 * time.Millisecond)
		i.touch()
	}
	<-i.done
	if time.Since(start) < 350*time.Millisecond {
		t.Fatal("touch did not postpone the end")
	}
	i.fire() // twice: no panic
	i.stop()

	i = newIdle(10 * time.Millisecond)
	i.stop()
	time.Sleep(40 * time.Millisecond)
	select {
	case <-i.done:
		t.Fatal("stopped timer fired")
	default:
	}
}
