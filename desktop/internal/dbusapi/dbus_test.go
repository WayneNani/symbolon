package dbusapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// privateBus starts a private dbus-daemon for one test (no session or system bus of the machine is touched) and
// returns its address. The build container and the CI job install dbus-daemon; without it the D-Bus tests cannot
// run and fail rather than skip in CI (SYMBOLON_REQUIRE_DBUS is set there).
func privateBus(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		if os.Getenv("SYMBOLON_REQUIRE_DBUS") != "" {
			t.Fatal("dbus-daemon not installed (SYMBOLON_REQUIRE_DBUS is set)")
		}
		t.Skip("dbus-daemon not installed")
	}
	// A minimal configuration: no service directories, so nothing of the machine can be activated. The directory
	// is short: the bus socket's path must fit 108 bytes (t.TempDir adds the test name).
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

// fakeSecrets is a Secret Service on the private bus with prompts (the user's answer is dismiss) and locked
// collections whose items cannot be read.

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// fakeLogind is logind on the private bus: session "c1" of the caller.
type fakeLogind struct{}

func (fakeLogind) GetSession(id string) (dbus.ObjectPath, *dbus.Error) {
	if id != "c1" {
		return "", dbus.NewError("org.freedesktop.login1.NoSuchSession", nil)
	}
	return dbus.ObjectPath("/org/freedesktop/login1/session/" + id), nil
}

// sessionProps answers the session id: "c1", or another value.
type sessionProps struct{ id any }

func (p sessionProps) Get(iface, name string) (dbus.Variant, *dbus.Error) {
	return dbus.MakeVariant(p.id), nil
}

func TestWatchLock(t *testing.T) {
	addr := privateBus(t)
	srv := connect(t, addr)
	must(t, srv.Export(fakeLogind{}, logindPath, ifManager))
	must(t, srv.Export(sessionProps{id: "c1"}, autoSession, ifProperties))
	_, err := srv.RequestName(logindName, dbus.NameFlagDoNotQueue)
	must(t, err)
	client := connect(t, addr)
	got := make(chan Reason, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	must(t, WatchLock(ctx, client, func(r Reason) { got <- r }))

	own := dbus.ObjectPath("/org/freedesktop/login1/session/c1")
	other := dbus.ObjectPath("/org/freedesktop/login1/session/c2")
	emit := func(p dbus.ObjectPath, name string, body ...any) { must(t, srv.Emit(p, name, body...)) }
	emit(other, ifLoginSess+".Lock")                      // another session: ignored
	emit(logindPath, ifManager+".PrepareForSleep", false) // resume: ignored
	emit(own, ifProperties+".PropertiesChanged", ifLoginSess, map[string]dbus.Variant{"Active": dbus.MakeVariant(true)}, []string{})
	emit(own, ifProperties+".PropertiesChanged", ifLoginSess, map[string]dbus.Variant{propLockedHnt: dbus.MakeVariant(false)}, []string{})
	emit(own, ifLoginSess+".Lock")
	emit(own, ifProperties+".PropertiesChanged", ifLoginSess, map[string]dbus.Variant{propLockedHnt: dbus.MakeVariant(true)}, []string{})
	emit(logindPath, ifManager+".PrepareForSleep", true)
	want := []Reason{ReasonLock, ReasonLocked, ReasonSuspend}
	for _, w := range want {
		select {
		case r := <-got:
			if r != w {
				t.Fatalf("got %s, want %s", r, w)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no %s", w)
		}
	}
	select {
	case r := <-got:
		t.Fatalf("unexpected %s", r)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestClassifySignal(t *testing.T) {
	own := dbus.ObjectPath("/s/own")
	for _, c := range []struct {
		sig  dbus.Signal
		lock bool
	}{
		{dbus.Signal{Name: "x.Other", Path: own}, false},
		{dbus.Signal{Name: ifLoginSess + ".Lock", Path: "/s/other"}, false},
		{dbus.Signal{Name: ifProperties + ".PropertiesChanged", Path: own, Body: []any{ifLoginSess, map[string]dbus.Variant{"Active": dbus.MakeVariant(true)}}}, false},
		{dbus.Signal{Name: ifManager + ".PrepareForSleep", Path: "/wrong", Body: []any{true}}, false},
		{dbus.Signal{Name: ifManager + ".PrepareForSleep", Path: logindPath}, false},
		{dbus.Signal{Name: ifProperties + ".PropertiesChanged", Path: "/wrong"}, false},
		{dbus.Signal{Name: ifProperties + ".PropertiesChanged", Path: own, Body: []any{"x"}}, false},
		{dbus.Signal{Name: ifProperties + ".PropertiesChanged", Path: own, Body: []any{"other.iface", map[string]dbus.Variant{}}}, false},
	} {
		if _, lock := classifySignal(&c.sig, own); lock != c.lock {
			t.Fatalf("%+v: %v", c.sig, lock)
		}
	}
}

func TestWatchLockWithoutLogind(t *testing.T) {
	addr := privateBus(t)
	if err := WatchLock(context.Background(), connect(t, addr), func(Reason) {}); err == nil {
		t.Fatal("watch without logind")
	}
	// A session id of the wrong type, a session logind does not know.
	for _, id := range []any{uint32(7), "c9"} {
		srv := connect(t, addr)
		must(t, srv.Export(fakeLogind{}, logindPath, ifManager))
		must(t, srv.Export(sessionProps{id: id}, autoSession, ifProperties))
		_, err := srv.RequestName(logindName, dbus.NameFlagDoNotQueue)
		must(t, err)
		if err := WatchLock(context.Background(), connect(t, addr), func(Reason) {}); err == nil {
			t.Fatalf("session id %v accepted", id)
		}
		_, err = srv.ReleaseName(logindName)
		must(t, err)
	}
}

// inhibitLogind is a logind that grants inhibitors (the write end of a pipe each) or refuses them; hold delays the
// answer until the test sends on it.
type inhibitLogind struct {
	fakeLogind
	conn  *dbus.Conn
	calls chan []string
	hold  chan bool // true: granted
	pipes chan *os.File
}

func (l *inhibitLogind) Inhibit(msg dbus.Message, what, who, why, mode string) (dbus.UnixFD, *dbus.Error) {
	l.calls <- []string{what, who, why, mode}
	if !<-l.hold {
		return 0, dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", nil)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return 0, dbus.MakeFailedError(err)
	}
	// The answer is sent by hand: only then the fake can close its own copy of the write end, so that the reader sees
	// the end once the app closed the last one. The error returned below is a second answer, which the client drops.
	reply := &dbus.Message{Type: dbus.TypeMethodReply, Body: []any{dbus.UnixFD(w.Fd())},
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldReplySerial: dbus.MakeVariant(msg.Serial()),
			dbus.FieldDestination: msg.Headers[dbus.FieldSender],
			dbus.FieldSignature:   dbus.MakeVariant(dbus.ParseSignatureMust("h")),
		}}
	l.conn.Send(reply, nil)
	_ = w.Close()
	l.pipes <- r
	return 0, dbus.NewError("org.freedesktop.DBus.Error.Failed", nil)
}

func recv[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("no %s", what)
		panic("unreachable")
	}
}

// ended reports whether the write end of the pipe is closed everywhere, waiting up to d.
func ended(t *testing.T, r *os.File, d time.Duration) bool {
	t.Helper()
	must(t, r.SetReadDeadline(time.Now().Add(d)))
	_, err := r.Read(make([]byte, 1))
	return errors.Is(err, io.EOF)
}

// TestSleepInhibitor (07 KS-5b): the inhibitor is held while the app may be open, released once the app is locked and
// taken again after the system woke up; without one the lock works all the same.
func TestSleepInhibitor(t *testing.T) {
	addr := privateBus(t)
	srv := connect(t, addr)
	l := &inhibitLogind{conn: srv, calls: make(chan []string, 8), hold: make(chan bool, 8), pipes: make(chan *os.File, 8)}
	must(t, srv.Export(l, logindPath, ifManager))
	must(t, srv.Export(sessionProps{id: "c1"}, autoSession, ifProperties))
	_, err := srv.RequestName(logindName, dbus.NameFlagDoNotQueue)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	locking, locked := make(chan Reason), make(chan struct{})
	must(t, WatchLock(ctx, connect(t, addr), func(r Reason) { locking <- r; <-locked }))
	sleep := func(on bool) { must(t, srv.Emit(logindPath, ifManager+".PrepareForSleep", on)) }
	call := recv(t, "Inhibit", l.calls)
	if call[0] != "sleep" || call[1] != "Symbolon" || call[2] == "" || call[3] != "delay" {
		t.Fatalf("Inhibit%q", call)
	}
	l.hold <- true
	pipe := recv(t, "descriptor", l.pipes)
	own := dbus.ObjectPath("/org/freedesktop/login1/session/c1")
	must(t, srv.Emit(own, ifLoginSess+".Lock")) // a screen lock keeps it
	recv(t, "lock", locking)
	locked <- struct{}{}
	sleep(true)
	recv(t, "lock", locking)
	if ended(t, pipe, 50*time.Millisecond) {
		t.Fatal("released before the app is locked")
	}
	locked <- struct{}{}
	if !ended(t, pipe, 10*time.Second) {
		t.Fatal("not released after the lock")
	}
	// Taken again after the sleep; a second wake-up does not take another one. Granted during the next sleep: given
	// back at once.
	sleep(false)
	recv(t, "Inhibit", l.calls)
	sleep(false)
	sleep(true) // its lock does not wait for the pending answer
	recv(t, "lock", locking)
	locked <- struct{}{}
	l.hold <- true
	if !ended(t, recv(t, "descriptor", l.pipes), 10*time.Second) {
		t.Fatal("held during the sleep")
	}
	if len(l.calls) != 0 {
		t.Fatal("asked twice")
	}
	// Refused: the app locks without it and asks again after the next sleep that follows the answer.
	sleep(false)
	recv(t, "Inhibit", l.calls)
	l.hold <- false
	for again, n := false, 0; !again; n++ {
		if n == 10 {
			t.Fatal("not asked again after a refusal")
		}
		sleep(true)
		recv(t, "lock", locking)
		locked <- struct{}{}
		sleep(false)
		select {
		case <-l.calls:
			again = true
		case <-time.After(time.Second): // the answer came after the wake-up
		}
	}
	l.hold <- true
	pipe = recv(t, "descriptor", l.pipes)
	cancel()
	if !ended(t, pipe, 10*time.Second) {
		t.Fatal("not released at the end")
	}
}

// TestWatchLockConnectionLost: the end of the system bus ends the watch.
func TestWatchLockConnectionLost(t *testing.T) {
	addr := privateBus(t)
	srv := connect(t, addr)
	l := &inhibitLogind{conn: srv, calls: make(chan []string, 1), hold: make(chan bool, 1), pipes: make(chan *os.File, 1)}
	must(t, srv.Export(l, logindPath, ifManager))
	must(t, srv.Export(sessionProps{id: "c1"}, autoSession, ifProperties))
	_, err := srv.RequestName(logindName, dbus.NameFlagDoNotQueue)
	must(t, err)
	client := connect(t, addr)
	must(t, WatchLock(context.Background(), client, func(Reason) { t.Error("locked") }))
	recv(t, "Inhibit", l.calls)
	pong := make(chan *dbus.Call, 1)
	l.hold <- true
	pipe := recv(t, "descriptor", l.pipes)
	// The service answers after the descriptor, on the same connection; the bus itself could overtake it.
	client.Object(logindName, logindPath).Go("org.freedesktop.DBus.Peer.Ping", 0, pong)
	must(t, recv(t, "answer", pong).Err)
	must(t, client.Close())
	if !ended(t, pipe, 10*time.Second) {
		t.Fatal("not released")
	}
}

func TestInhibitorHeldOnce(t *testing.T) {
	in := inhibitor{fd: 1 << 20} // no manager: asking would panic
	in.sleep(false)
	if in.asked != nil || in.fd != 1<<20 {
		t.Fatalf("asked for a second one: %+v", in)
	}
}
