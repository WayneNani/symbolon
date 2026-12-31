package portal

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/core/autotype"
)

// privateBus starts a private dbus-daemon for one test, as in internal/dbusapi: no bus of the machine is touched.
// Without dbus-daemon the tests skip, unless SYMBOLON_REQUIRE_DBUS is set (the build container and CI).
func privateBus(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		if os.Getenv("SYMBOLON_REQUIRE_DBUS") != "" {
			t.Fatal("dbus-daemon not installed (SYMBOLON_REQUIRE_DBUS is set)")
		}
		t.Skip("dbus-daemon not installed")
	}
	// A short directory: t.TempDir() carries the test's name, and with a long TMPDIR the bus socket's path passes the
	// 108 bytes of sockaddr_un, so the daemon prints an address nobody can connect to.
	dir, err := os.MkdirTemp("", "bus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	conf := filepath.Join(dir, "bus.conf")
	err = os.WriteFile(conf, []byte(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:dir=`+dir+`</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--config-file="+conf, "--nofork", "--nopidfile", "--print-address=1") //nolint:gosec // G204: the test's own dbus-daemon
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

func connect(t *testing.T, addr string) *dbus.Conn {
	t.Helper()
	c, err := dbus.Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// fakePortal is xdg-desktop-portal's RemoteDesktop on the private bus. Each request answers with code[method]
// (default 0) through a Response signal on the request path. forger, when set, first sends a forged success on the
// same path from another connection, which the client must ignore.
type fakePortal struct {
	t      *testing.T
	conn   *dbus.Conn
	forger *dbus.Conn

	mu        stdsync.Mutex
	code      map[string]uint32
	devices   uint32
	available any // AvailableDeviceTypes; nil: no such property
	version   any
	options   map[string]map[string]dbus.Variant
	sessions  map[dbus.ObjectPath]bool // open sessions
	closes    int
	closed    *stdsync.Cond // closes changed
	stalled   chan struct{} // Session.Close is answered (and stalled reset) when it is closed
	keys      []string
	notifyErr bool
	badHandle string // "wrong", "path" (as an object path), "none"
	badReply  bool   // the method returns another request path than the predicted one
	badBody   string // "short", "code", "results"
	wrongPath bool   // first a Response on another path
	silent    map[string]bool
	fail      map[string]bool // the method answers with a D-Bus error
	events    chan string     // "Start" when Start is called, "request-close" for Request.Close
}

func newFakePortal(t *testing.T, addr string) *fakePortal {
	t.Helper()
	f := &fakePortal{t: t, conn: connect(t, addr), code: map[string]uint32{}, devices: 1, available: uint32(7),
		version: uint32(2), options: map[string]map[string]dbus.Variant{}, sessions: map[dbus.ObjectPath]bool{},
		silent: map[string]bool{}, fail: map[string]bool{}, events: make(chan string, 64)}
	f.closed = stdsync.NewCond(&f.mu)
	reply, err := f.conn.RequestName(busName, dbus.NameFlagDoNotQueue)
	must(t, err)
	if reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal("name taken")
	}
	must(t, f.conn.Export(remote{f}, objPath, ifRemote))
	must(t, f.conn.Export(props{f}, objPath, "org.freedesktop.DBus.Properties"))
	return f
}

func senderPath(s dbus.Sender) string {
	return strings.ReplaceAll(strings.TrimPrefix(string(s), ":"), ".", "_")
}

type remote struct{ f *fakePortal }

type props struct{ f *fakePortal }

func (p props) Get(_, name string) (dbus.Variant, *dbus.Error) {
	p.f.mu.Lock()
	defer p.f.mu.Unlock()
	v := p.f.available
	if name == "version" {
		v = p.f.version
	}
	if v == nil {
		return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", nil)
	}
	return dbus.MakeVariant(v), nil
}

type request struct {
	f *fakePortal
}

func (r request) Close() *dbus.Error {
	r.f.events <- "request-close"
	return nil
}

type session struct {
	f    *fakePortal
	path dbus.ObjectPath
}

func (s session) Close() *dbus.Error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	for s.f.stalled != nil {
		stalled := s.f.stalled
		s.f.mu.Unlock()
		<-stalled
		s.f.mu.Lock()
	}
	s.f.closes++
	s.f.closed.Broadcast()
	delete(s.f.sessions, s.path)
	return nil
}

// answer records the options, exports the request and sends its Response after the method returned.
func (f *fakePortal) answer(sender dbus.Sender, method string, opts map[string]dbus.Variant, results map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.options[method] = opts
	if f.fail[method] {
		return "", dbus.NewError("org.freedesktop.DBus.Error.Failed", nil)
	}
	token, _ := opts["handle_token"].Value().(string)
	path := dbus.ObjectPath(requestPrefix + senderPath(sender) + "/" + token)
	must(f.t, f.conn.Export(request{f}, path, ifRequest))
	if f.silent[method] {
		return path, nil
	}
	code, wrongPath, badBody, forger := f.code[method], f.wrongPath, f.badBody, f.forger
	go func() {
		if forger != nil {
			_ = forger.Emit(path, ifRequest+".Response", uint32(0), results)
		}
		if wrongPath {
			_ = f.conn.Emit(path+"x", ifRequest+".Response", uint32(0), results)
			_ = f.conn.Emit(path, ifRequest+".Other", uint32(0), results)
		}
		switch badBody {
		case "short":
			_ = f.conn.Emit(path, ifRequest+".Response", uint32(0))
		case "code":
			_ = f.conn.Emit(path, ifRequest+".Response", "0", results)
		case "results":
			_ = f.conn.Emit(path, ifRequest+".Response", uint32(0), "none")
		default:
			_ = f.conn.Emit(path, ifRequest+".Response", code, results)
		}
	}()
	if f.badReply {
		return path + "x", nil
	}
	return path, nil
}

func (r remote) CreateSession(sender dbus.Sender, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	f := r.f
	token, _ := opts["session_handle_token"].Value().(string)
	sp := dbus.ObjectPath(sessionPrefix + senderPath(sender) + "/" + token)
	f.mu.Lock()
	bad := f.badHandle
	res := map[string]dbus.Variant{"session_handle": dbus.MakeVariant(string(sp))}
	switch bad {
	case "wrong":
		sp += "x"
		res["session_handle"] = dbus.MakeVariant(string(sp))
	case "path":
		res["session_handle"] = dbus.MakeVariant(sp)
	case "none":
		res = map[string]dbus.Variant{}
	}
	if f.code["CreateSession"] == 0 {
		f.sessions[sp] = true
		must(f.t, f.conn.Export(session{f, sp}, sp, ifSession))
	}
	f.mu.Unlock()
	return f.answer(sender, "CreateSession", opts, res)
}

func (r remote) SelectDevices(sender dbus.Sender, _ dbus.ObjectPath, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	return r.f.answer(sender, "SelectDevices", opts, map[string]dbus.Variant{})
}

func (r remote) Start(sender dbus.Sender, _ dbus.ObjectPath, parent string, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	r.f.mu.Lock()
	devices := r.f.devices
	r.f.mu.Unlock()
	if parent != "" {
		return "", dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
	}
	defer func() { r.f.events <- "Start" }()
	return r.f.answer(sender, "Start", opts, map[string]dbus.Variant{"devices": dbus.MakeVariant(devices)})
}

func (r remote) NotifyKeyboardKeysym(_ dbus.ObjectPath, _ map[string]dbus.Variant, keysym int32, state uint32) *dbus.Error {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	if r.f.notifyErr {
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil)
	}
	s := "up"
	if state == 1 {
		s = "down"
	}
	r.f.keys = append(r.f.keys, string(rune(keysym))+s)
	return nil
}

// set changes the fake under its lock.
func (f *fakePortal) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// opts returns the options of the last call of a method.
func (f *fakePortal) opts(method string) map[string]dbus.Variant {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.options[method]
}

func (f *fakePortal) closeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closes
}

// waitCloses waits until the portal has got n calls of Session.Close: Client.Close does not wait for them.
func (f *fakePortal) waitCloses(t *testing.T, n int) {
	t.Helper()
	late := false
	timer := time.AfterFunc(10*time.Second, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		late = true
		f.closed.Broadcast()
	})
	defer timer.Stop()
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.closes < n && !late {
		f.closed.Wait()
	}
	if f.closes != n {
		t.Fatalf("closes %d, want %d", f.closes, n)
	}
}

func (f *fakePortal) openSessions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

func setup(t *testing.T) (*fakePortal, *Client, string) {
	t.Helper()
	addr := privateBus(t)
	f := newFakePortal(t, addr)
	return f, New(connect(t, addr), rand.Reader), addr
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestSessionReason(t *testing.T) {
	cases := []struct {
		typ, display, want string
	}{
		{"wayland", "wayland-0", ""},
		{"wayland", "", ReasonNotWayland},
		{"x11", ":0", ReasonX11},
		{"tty", "", ReasonNotWayland},
		{"", "wayland-0", ReasonNotWayland},
	}
	for _, c := range cases {
		env := map[string]string{"XDG_SESSION_TYPE": c.typ, "WAYLAND_DISPLAY": c.display}
		if got := SessionReason(func(k string) string { return env[k] }); got != c.want {
			t.Fatalf("%+v: %q", c, got)
		}
	}
}

func TestOpenAndType(t *testing.T) {
	f, c, addr := setup(t)
	f.set(func() { f.forger = connect(t, addr) }) // forged answers from another sender are ignored (TY-21)
	must(t, c.Available())
	must(t, c.Open(ctx(t)))
	// Keyboard only, nothing persisted (TY-10).
	sel := f.opts("SelectDevices")
	if sel["types"].Value() != uint32(1) || sel["persist_mode"].Value() != uint32(0) {
		t.Fatalf("SelectDevices options %v", sel)
	}
	if _, ok := sel["restore_token"]; ok {
		t.Fatal("restore token requested")
	}
	must(t, c.Open(ctx(t))) // already open: no second dialog
	if f.openSessions() != 1 {
		t.Fatalf("%d sessions", f.openSessions())
	}
	must(t, c.Key(ctx(t), 'a', true))
	must(t, c.Key(ctx(t), 'a', false))
	f.mu.Lock()
	keys := strings.Join(f.keys, ",")
	f.mu.Unlock()
	if keys != "adown,aup" {
		t.Fatalf("keys %v", keys)
	}
	c.Close()
	c.Close()
	f.waitCloses(t, 1)
	if f.openSessions() != 0 {
		t.Fatal("session left open")
	}
	if err := c.Key(ctx(t), 'a', true); !errors.Is(err, autotype.ErrClosed) {
		t.Fatalf("Key after Close: %v", err)
	}
}

func TestOpenVersion1(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.version = nil }) // a portal without the property: version 1, no persist_mode
	must(t, c.Open(ctx(t)))
	if _, ok := f.opts("SelectDevices")["persist_mode"]; ok {
		t.Fatal("persist_mode sent to a version 1 portal")
	}
	c.Close()
	f.set(func() { f.version = uint32(1) })
	must(t, c.Open(ctx(t)))
	if _, ok := f.opts("SelectDevices")["persist_mode"]; ok {
		t.Fatal("persist_mode sent to a version 1 portal")
	}
}

func TestAvailable(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.available = uint32(2) }) // pointer only
	if err := c.Available(); !errors.Is(err, autotype.ErrUnavailable) {
		t.Fatal(err)
	}
	f.set(func() { f.available = nil })
	if err := c.Available(); !errors.Is(err, autotype.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestNoPortal(t *testing.T) {
	addr := privateBus(t)
	c := New(connect(t, addr), rand.Reader)
	if err := c.Open(ctx(t)); !errors.Is(err, autotype.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestDenied(t *testing.T) {
	for _, method := range []string{"CreateSession", "SelectDevices", "Start"} {
		f, c, _ := setup(t)
		f.set(func() { f.code[method] = 1 })
		if err := c.Open(ctx(t)); !errors.Is(err, autotype.ErrDenied) {
			t.Fatalf("%s: %v", method, err)
		}
		// A session that was created is closed again (TY-10).
		if f.openSessions() != 0 {
			t.Fatalf("%s: session left open", method)
		}
		f.set(func() { f.code[method] = 2 })
		if err := c.Open(ctx(t)); !errors.Is(err, autotype.ErrDenied) {
			t.Fatalf("%s: %v", method, err)
		}
	}
}

func TestNoKeyboardGranted(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.devices = 2 })
	if err := c.Open(ctx(t)); !errors.Is(err, autotype.ErrUnavailable) {
		t.Fatal(err)
	}
	if f.openSessions() != 0 {
		t.Fatal("session left open")
	}
}

func TestSessionHandle(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.badHandle = "path" }) // an object path instead of a string is accepted
	must(t, c.Open(ctx(t)))
	c.Close()
	for _, bad := range []string{"wrong", "none"} {
		f.set(func() { f.badHandle = bad })
		if err := c.Open(ctx(t)); !errors.Is(err, errSession) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	if f.closeCount() != 2 { // the session of "path" and the unexpected one of "wrong"
		t.Fatalf("closes %d", f.closeCount())
	}
}

func TestBadAnswers(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.wrongPath = true }) // signals on other paths or members are ignored
	must(t, c.Open(ctx(t)))
	c.Close()
	f.set(func() { f.wrongPath = false })
	for _, b := range []string{"short", "code", "results"} {
		f.set(func() { f.badBody = b })
		if err := c.Open(ctx(t)); !errors.Is(err, errAnswer) {
			t.Fatalf("%s: %v", b, err)
		}
	}
	f.set(func() { f.badBody = "" })
	f.set(func() { f.badReply = true })
	if err := c.Open(ctx(t)); !errors.Is(err, errAnswer) {
		t.Fatal(err)
	}
}

// wait waits for the next event of the fake that is want.
func (f *fakePortal) wait(t *testing.T, want string) {
	t.Helper()
	for {
		select {
		case ev := <-f.events:
			if ev == want {
				return
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no %s", want)
		}
	}
}

// TestOpenCancel: the run is cancelled while the user has not answered (the request is closed, and so is the
// session) and while the call is under way.
func TestOpenCancel(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.silent["Start"] = true })
	cx, cancel := context.WithCancel(context.Background())
	c.stage = func(stage, method string) {
		if stage == "wait" && method == "Start" {
			cancel()
		}
	}
	if err := c.Open(cx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	f.wait(t, "request-close")
	if f.openSessions() != 0 {
		t.Fatal("session left open")
	}
	cx, cancel = context.WithCancel(context.Background())
	c.stage = func(stage, method string) {
		if stage == "call" && method == "SelectDevices" {
			cancel()
		}
	}
	if err := c.Open(cx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if f.openSessions() != 0 {
		t.Fatal("session left open")
	}
	// A cancelled context fails the match at once.
	if err := c.Open(cx); err == nil {
		t.Fatal("opened with a cancelled context")
	}
}

// TestCloseDuringOpen: a Close while the dialog is open (the app locked) closes the session the dialog grants.
func TestCloseDuringOpen(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.silent["Start"] = true })
	errc := make(chan error, 1)
	go func() { errc <- c.Open(ctx(t)) }()
	f.wait(t, "Start")
	c.Close()
	// Answer now, as the portal would after the user clicked.
	f.mu.Lock()
	token, _ := f.options["Start"]["handle_token"].Value().(string)
	f.mu.Unlock()
	path := dbus.ObjectPath(requestPrefix + c.sender() + "/" + token)
	must(t, f.conn.Emit(path, ifRequest+".Response", uint32(0), map[string]dbus.Variant{"devices": dbus.MakeVariant(uint32(1))}))
	if err := <-errc; !errors.Is(err, autotype.ErrClosed) {
		t.Fatal(err)
	}
	if f.openSessions() != 0 {
		t.Fatal("session left open")
	}
}

// TestCloseDoesNotWait (07 KS-5a): Close, which the lock calls, returns while the portal does not answer, both for an
// open session and while Open closes one that came too late.
func TestCloseDoesNotWait(t *testing.T) {
	f, c, _ := setup(t)
	must(t, c.Open(ctx(t)))
	stalled := make(chan struct{})
	f.set(func() { f.stalled = stalled })
	c.Close()
	if n := f.closeCount(); n != 0 {
		t.Fatalf("Close waited for the portal (%d)", n)
	}
	if err := c.Key(ctx(t), 'a', true); !errors.Is(err, autotype.ErrClosed) {
		t.Fatal(err)
	}
	f.set(func() { f.stalled = nil })
	close(stalled)
	f.waitCloses(t, 1)
}

func TestClosedByPortal(t *testing.T) {
	f, c, addr := setup(t)
	dropped := make(chan struct{}, 1)
	c.dropped = func() { dropped <- struct{}{} }
	must(t, c.Open(ctx(t)))
	f.mu.Lock()
	var sp dbus.ObjectPath
	for p := range f.sessions {
		sp = p
	}
	f.mu.Unlock()
	// A forged Closed from another sender and a Closed of another path are ignored.
	must(t, connect(t, addr).Emit(sp, ifSession+".Closed", map[string]dbus.Variant{}))
	must(t, f.conn.Emit(sp+"x", ifSession+".Closed", map[string]dbus.Variant{}))
	must(t, f.conn.Emit(sp, ifSession+".Other", map[string]dbus.Variant{}))
	must(t, c.Key(ctx(t), 'b', true))
	must(t, f.conn.Emit(sp, ifSession+".Closed", map[string]dbus.Variant{}))
	select {
	case <-dropped:
	case <-time.After(10 * time.Second):
		t.Fatal("not dropped")
	}
	if err := c.Key(ctx(t), 'b', false); !errors.Is(err, autotype.ErrClosed) {
		t.Fatal(err)
	}
	c.drop(sp) // a second drop of the same session changes nothing
	// A new Open asks again.
	must(t, c.Open(ctx(t)))
}

func TestNotifyError(t *testing.T) {
	f, c, _ := setup(t)
	must(t, c.Open(ctx(t)))
	f.set(func() { f.notifyErr = true })
	if err := c.Key(ctx(t), 'a', true); err == nil {
		t.Fatal("no error")
	}
	f.waitCloses(t, 1) // the session is ended after an error of the portal
	if err := c.Key(ctx(t), 'a', true); !errors.Is(err, autotype.ErrClosed) {
		t.Fatal(err)
	}
}

func TestWatchFails(t *testing.T) {
	f, c, _ := setup(t)
	must(t, c.Open(ctx(t)))
	// A watch whose context ended cannot add its match and returns at once.
	done, stop := context.WithCancel(context.Background())
	stop()
	c.watch(done, "/x", "")
	_ = f
}

func TestToken(t *testing.T) {
	c := New(nil, bytes.NewReader(nil))
	defer func() {
		if recover() == nil {
			t.Fatal("no panic without randomness")
		}
	}()
	c.token()
}

func TestMethodFails(t *testing.T) {
	f, c, _ := setup(t)
	f.set(func() { f.fail["SelectDevices"] = true })
	if err := c.Open(ctx(t)); !errors.Is(err, autotype.ErrUnavailable) {
		t.Fatal(err)
	}
	if f.openSessions() != 0 {
		t.Fatal("session left open")
	}
	// A request whose match cannot be added (the context ended) fails before the call.
	done, stop := context.WithCancel(context.Background())
	stop()
	if _, err := c.request(done, "", ifRemote, "Start", map[string]dbus.Variant{}); err == nil {
		t.Fatal("request with a cancelled context")
	}
}

// TestSignals: signals of other paths or members never answer a request or close the session (the connection's
// channel also carries the signals of the other matches).
func TestSignals(t *testing.T) {
	ok := map[string]dbus.Variant{}
	path := dbus.ObjectPath("/r")
	cases := []struct {
		sig  dbus.Signal
		done bool
	}{
		{dbus.Signal{Sender: ":1.2", Path: path, Name: ifRequest + ".Response", Body: []any{uint32(0), ok}}, false},
		{dbus.Signal{Sender: ":1.1", Path: "/other", Name: ifRequest + ".Response", Body: []any{uint32(0), ok}}, false},
		{dbus.Signal{Sender: ":1.1", Path: path, Name: ifSession + ".Closed", Body: []any{ok}}, false},
		{dbus.Signal{Sender: ":1.1", Path: path, Name: ifRequest + ".Response", Body: []any{uint32(0), ok}}, true},
	}
	for _, c := range cases {
		if _, done, _ := response(&c.sig, ":1.1", path); done != c.done {
			t.Fatalf("%+v: done %v", c.sig, done)
		}
	}
	closed := []struct {
		sig  dbus.Signal
		want bool
	}{
		{dbus.Signal{Sender: ":1.2", Path: path, Name: ifSession + ".Closed"}, false},
		{dbus.Signal{Sender: ":1.1", Path: "/other", Name: ifSession + ".Closed"}, false},
		{dbus.Signal{Sender: ":1.1", Path: path, Name: ifRequest + ".Response"}, false},
		{dbus.Signal{Sender: ":1.1", Path: path, Name: ifSession + ".Closed"}, true},
	}
	for _, c := range closed {
		if closedSignal(&c.sig, ":1.1", path) != c.want {
			t.Fatalf("%+v", c.sig)
		}
	}
}
