package dbusapi

import (
	"bufio"
	"context"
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
