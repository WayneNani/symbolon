package hidbroker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// Errors of Run and Serve.
var (
	// ErrNotFlatpak: the broker runs only as the Flatpak space.symbolon.Desktop.Hid (27 HB-9). A broker on the host
	// would need the caller check of HB-10, which this program does not implement.
	ErrNotFlatpak = errors.New("hidbroker: runs only as the Flatpak " + Name + " (spec/27 HB-9)")
	// ErrNameTaken: another connection owns the bus name.
	ErrNameTaken = errors.New("hidbroker: " + Name + " is owned by another connection")
)

// handOverDelay is how long the broker keeps a descriptor it handed over: the reply that carries it is sent after
// the method returns, so the broker cannot close it there (a variable for the tests).
var handOverDelay = 5 * time.Second

// maxHandedOver bounds the descriptors the broker holds for replies: a peer that floods OpenFIDODevice is refused
// instead of exhausting the broker's descriptors.
const maxHandedOver = 64

// errExiting answers a call that arrives while the broker ends (it gave up the name already).
const errExiting = "org.freedesktop.DBus.Error.NoServer"

// Run serves the broker on the session bus until it was idle for IdleTimeout or ctx ends (27 HB-1).
func Run(ctx context.Context, getenv func(string) string, dev Devices, log *slog.Logger) error {
	return run(ctx, getenv, func() (*dbus.Conn, error) { return dbus.ConnectSessionBus() }, dev, log)
}

func run(ctx context.Context, getenv func(string) string, connect func() (*dbus.Conn, error), dev Devices,
	log *slog.Logger) error {
	if getenv("FLATPAK_ID") != Name {
		return ErrNotFlatpak
	}
	conn, err := connect()
	if err != nil {
		return fmt.Errorf("hidbroker: session bus: %w", err)
	}
	defer func() { _ = conn.Close() }()
	return Serve(ctx, conn, dev, log, IdleTimeout)
}

// Serve exports the two methods on conn, owns the bus name and returns after idle without a call, when ctx ends or
// when the name is taken. Before it returns it waits for running calls and TPM relays (at most relay.Lifetime) and for the replies of the descriptors it
// handed over (at most handOverDelay) and closes them.
func Serve(ctx context.Context, conn *dbus.Conn, dev Devices, log *slog.Logger, idle time.Duration) error {
	handed := newHandOver(handOverDelay, maxHandedOver)
	defer handed.closeAll()
	timer := newIdle(idle)
	defer timer.stop()
	s := newService(dev, log, timer.touch, handed.add)
	calls := &gate{}
	methods := guarded(calls, s)
	// Export fails only for an invalid object path or a connection with its own handler; neither is the case here.
	_ = conn.ExportMethodTable(methods, Path, Interface)
	_ = conn.ExportMethodTable(map[string]any{"OpenTPM": func() (dbus.UnixFD, *dbus.Error) { return s.relayTPM(calls) }}, Path,
		TPMInterface)
	reply, err := conn.RequestName(Name, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("hidbroker: request name: %w", err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return ErrNameTaken
	}
	select {
	case <-ctx.Done():
	case <-timer.done:
	}
	// Give up the name first: a call that comes now activates a new broker instead of reaching this one.
	_, _ = conn.ReleaseName(Name)
	calls.close()
	handed.drain()
	return nil
}

// guarded is the method table of 27 HB-1: the two methods of s, counted by calls and refused once it is closed.
func guarded(calls *gate, s *service) map[string]any {
	return map[string]any{
		"ListFIDODevices": func() ([]Device, *dbus.Error) {
			if !calls.enter() {
				return nil, dbus.NewError(errExiting, nil)
			}
			defer calls.leave()
			return s.list()
		},
		"OpenFIDODevice": func(id string) (dbus.UnixFD, *dbus.Error) {
			if !calls.enter() {
				return 0, dbus.NewError(errExiting, nil)
			}
			defer calls.leave()
			return s.open(id)
		},
	}
}

// gate counts the running calls; after close it refuses new ones.
type gate struct {
	mu     sync.Mutex
	n      int
	closed bool
	idle   *sync.Cond
}

func (g *gate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.n++
	return true
}

func (g *gate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n--
	if g.n == 0 && g.idle != nil {
		g.idle.Broadcast()
	}
}

// close refuses new calls and waits for the running ones.
func (g *gate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	g.idle = sync.NewCond(&g.mu)
	for g.n > 0 {
		g.idle.Wait()
	}
}

// idle closes done once no call came for d.
type idle struct {
	d    time.Duration
	mu   sync.Mutex
	t    *time.Timer
	once sync.Once
	done chan struct{}
}

func newIdle(d time.Duration) *idle {
	i := &idle{d: d, done: make(chan struct{})}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.t = time.AfterFunc(d, i.fire)
	return i
}

func (i *idle) fire() { i.once.Do(func() { close(i.done) }) }

func (i *idle) touch() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.t.Reset(i.d)
}

func (i *idle) stop() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.t.Stop()
}

// handOver keeps the descriptors handed over until the reply is surely sent, at most limit at a time.
type handOver struct {
	delay time.Duration
	limit int
	mu    sync.Mutex
	files map[*os.File]struct{}
	empty *sync.Cond
}

func newHandOver(delay time.Duration, limit int) *handOver {
	h := &handOver{delay: delay, limit: limit, files: map[*os.File]struct{}{}}
	h.empty = sync.NewCond(&h.mu)
	return h
}

// add keeps f and closes it after the delay; it reports false (and keeps nothing) when it holds limit already.
func (h *handOver) add(f *os.File) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.files) >= h.limit {
		return false
	}
	h.files[f] = struct{}{}
	time.AfterFunc(h.delay, func() { h.close(f) })
	return true
}

func (h *handOver) close(f *os.File) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.files[f]; ok {
		delete(h.files, f)
		_ = f.Close()
	}
	if len(h.files) == 0 {
		h.empty.Broadcast()
	}
}

// drain waits until every descriptor was closed after its delay.
func (h *handOver) drain() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.files) > 0 {
		h.empty.Wait()
	}
}

func (h *handOver) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for f := range h.files {
		delete(h.files, f)
		_ = f.Close()
	}
}
