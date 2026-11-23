package dbusapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/keystore"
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
	// A minimal configuration: no service directories, so nothing of the machine can be activated.
	dir := t.TempDir()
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
type fakeSecrets struct {
	mu      sync.Mutex
	conn    *dbus.Conn
	cols    map[dbus.ObjectPath]*fakeColl
	order   []dbus.ObjectPath
	dismiss bool
	prompts int
	n       int
	calls   []string
	// fail makes the named method answer with a D-Bus error; promptAll makes Lock, CreateItem and Delete ask through
	// a prompt as well; directCreate creates collections without a prompt; badTypes answers properties with values
	// of the wrong type.
	fail         map[string]bool
	promptAll    bool
	directCreate bool
	badTypes     bool
}

var errFailed = dbus.NewError("org.freedesktop.Secret.Error.Failed", nil)

// failed records a call and reports whether it must fail; f.mu is held.
func (f *fakeSecrets) failed(name string) bool {
	f.record(name)
	return f.fail[name]
}

type fakeColl struct {
	f      *fakeSecrets
	path   dbus.ObjectPath
	label  string
	locked bool
	items  map[dbus.ObjectPath]*fakeItem
}

type fakeItem struct {
	c      *fakeColl
	path   dbus.ObjectPath
	attrs  map[string]string
	secret []byte
}

type fakeService struct{ f *fakeSecrets }

func (f *fakeSecrets) record(s string) { f.calls = append(f.calls, s) }

func (s fakeService) OpenSession(alg string, _ dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.f.record("OpenSession:" + alg)
	if s.f.fail["OpenSession"] {
		return dbus.Variant{}, "", errFailed
	}
	if alg != "plain" {
		return dbus.Variant{}, "", dbus.NewError("org.freedesktop.DBus.Error.NotSupported", nil)
	}
	s.f.n++
	p := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/session/s%d", s.f.n))
	must(nil, s.f.conn.Export(fakeSession{}, p, ifSession))
	return dbus.MakeVariant(""), p, nil
}

type fakeSession struct{}

func (fakeSession) Close() *dbus.Error { return nil }

func (s fakeService) CreateCollection(props map[string]dbus.Variant, _ string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.f.failed("CreateCollection") {
		return "", "", errFailed
	}
	label, _ := props[propLabel].Value().(string)
	create := func() dbus.Variant {
		s.f.n++
		c := &fakeColl{f: s.f, path: dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/c%d", s.f.n)),
			label: label, items: map[dbus.ObjectPath]*fakeItem{}}
		s.f.cols[c.path] = c
		s.f.order = append(s.f.order, c.path)
		must(nil, s.f.conn.Export(c, c.path, ifCollection))
		must(nil, s.f.conn.Export(collProps{c}, c.path, ifProperties))
		return dbus.MakeVariant(c.path)
	}
	if s.f.directCreate {
		v := create()
		return v.Value().(dbus.ObjectPath), "/", nil
	}
	return "/", s.f.newPrompt(create), nil
}

func (s fakeService) Unlock(objs []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.f.failed("Unlock") {
		return nil, "", errFailed
	}
	c := s.f.cols[objs[0]]
	if !c.locked {
		return objs, "/", nil
	}
	return nil, s.f.newPrompt(func() dbus.Variant {
		c.locked = false
		return dbus.MakeVariant(objs)
	}), nil
}

func (s fakeService) Lock(objs []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.f.failed("Lock") {
		return nil, "", errFailed
	}
	c := s.f.cols[objs[0]]
	if s.f.promptAll {
		return nil, s.f.newPrompt(func() dbus.Variant { c.locked = true; return dbus.MakeVariant(objs) }), nil
	}
	c.locked = true
	return objs, "/", nil
}

type serviceProps struct{ f *fakeSecrets }

func (p serviceProps) Get(iface, name string) (dbus.Variant, *dbus.Error) {
	p.f.mu.Lock()
	defer p.f.mu.Unlock()
	if p.f.badTypes {
		return dbus.MakeVariant("not a list"), nil
	}
	return dbus.MakeVariant(append([]dbus.ObjectPath{}, p.f.order...)), nil
}

type collProps struct{ c *fakeColl }

func (p collProps) Get(iface, name string) (dbus.Variant, *dbus.Error) {
	p.c.f.mu.Lock()
	defer p.c.f.mu.Unlock()
	if p.c.f.failed("Label") {
		return dbus.Variant{}, errFailed
	}
	return dbus.MakeVariant(p.c.label), nil
}

var errLocked = dbus.NewError("org.freedesktop.Secret.Error.IsLocked", nil)

func (c *fakeColl) SearchItems(attrs map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if c.f.failed("SearchItems") {
		return nil, errFailed
	}
	out := []dbus.ObjectPath{}
	for p, it := range c.items {
		match := true
		for k, v := range attrs {
			match = match && it.attrs[k] == v
		}
		if match {
			out = append(out, p)
		}
	}
	return out, nil
}

func (c *fakeColl) CreateItem(props map[string]dbus.Variant, sec secret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if c.f.failed("CreateItem") {
		return "", "", errFailed
	}
	if c.locked {
		return "", "", errLocked
	}
	attrs, _ := props[propItemAttrs].Value().(map[string]string)
	if replace {
		for p, it := range c.items {
			if fmt.Sprint(it.attrs) == fmt.Sprint(attrs) {
				delete(c.items, p)
			}
		}
	}
	c.f.n++
	it := &fakeItem{c: c, path: dbus.ObjectPath(fmt.Sprintf("%s/i%d", c.path, c.f.n)), attrs: attrs, secret: sec.Value}
	c.items[it.path] = it
	must(nil, c.f.conn.Export(it, it.path, ifItem))
	if c.f.promptAll {
		return "/", c.f.newPrompt(func() dbus.Variant { return dbus.MakeVariant(it.path) }), nil
	}
	return it.path, "/", nil
}

func (it *fakeItem) GetSecret(session dbus.ObjectPath) (secret, *dbus.Error) {
	it.c.f.mu.Lock()
	defer it.c.f.mu.Unlock()
	if it.c.f.failed("GetSecret") {
		return secret{}, errFailed
	}
	if it.c.locked {
		return secret{}, errLocked
	}
	return secret{Session: session, Parameters: []byte{}, Value: it.secret, ContentType: "text/plain"}, nil
}

func (it *fakeItem) Delete() (dbus.ObjectPath, *dbus.Error) {
	it.c.f.mu.Lock()
	defer it.c.f.mu.Unlock()
	if it.c.f.failed("Delete") {
		return "", errFailed
	}
	if it.c.locked {
		return "", errLocked
	}
	if it.c.f.promptAll {
		return it.c.f.newPrompt(func() dbus.Variant { delete(it.c.items, it.path); return dbus.MakeVariant("") }), nil
	}
	delete(it.c.items, it.path)
	return "/", nil
}

// newPrompt exports a prompt that runs done unless the user dismisses it; f.mu is held.
func (f *fakeSecrets) newPrompt(done func() dbus.Variant) dbus.ObjectPath {
	f.n++
	p := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/prompt/p%d", f.n))
	must(nil, f.conn.Export(fakePrompt{f: f, path: p, done: done}, p, ifPrompt))
	return p
}

type fakePrompt struct {
	f    *fakeSecrets
	path dbus.ObjectPath
	done func() dbus.Variant
}

func (p fakePrompt) Prompt(string) *dbus.Error {
	p.f.mu.Lock()
	fail := p.f.failed("Prompt")
	p.f.mu.Unlock()
	if fail {
		return errFailed
	}
	go func() {
		p.f.mu.Lock()
		p.f.prompts++
		dismissed := p.f.dismiss
		result := dbus.MakeVariant("")
		if !dismissed {
			result = p.done()
		}
		p.f.mu.Unlock()
		_ = p.f.conn.Emit(p.path, ifPrompt+".Completed", dismissed, result)
	}()
	return nil
}

func (p fakePrompt) Dismiss() *dbus.Error { return nil }

func must(t *testing.T, err error) {
	if err == nil {
		return
	}
	if t == nil {
		panic(err)
	}
	t.Helper()
	t.Fatal(err)
}

func startSecrets(t *testing.T, addr string) *fakeSecrets {
	t.Helper()
	conn := connect(t, addr)
	f := &fakeSecrets{conn: conn, cols: map[dbus.ObjectPath]*fakeColl{}, fail: map[string]bool{}}
	must(t, conn.Export(fakeService{f}, secretsPath, ifService))
	must(t, conn.Export(serviceProps{f}, secretsPath, ifProperties))
	reply, err := conn.RequestName(secretsName, dbus.NameFlagDoNotQueue)
	must(t, err)
	if reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal("name taken")
	}
	return f
}

const testID = "0123456789abcdef0123456789abcdef"

// TestSecretServiceOverDBus runs the key store (internal/keystore) through this adapter against the fake service on
// a real bus: marshalling, prompts, the lock after every read (07 KS-2) and the plain session (KS-3).
func TestSecretServiceOverDBus(t *testing.T) {
	addr := privateBus(t)
	f := startSecrets(t, addr)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", addr)
	client, err := NewSecretService()
	must(t, err)
	store := keystore.SecretService{API: client}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := store.Load(ctx, testID); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("load before create: %v", err)
	}
	created, err := store.Create(ctx, testID)
	must(t, err)
	loaded, err := store.Load(ctx, testID)
	must(t, err)
	if string(created) != string(loaded) || len(loaded) != keystore.SecretSize {
		t.Fatal("secret differs")
	}
	f.mu.Lock()
	col := f.cols[f.order[0]]
	if !col.locked || col.label != keystore.CollectionLabel || f.prompts != 2 {
		t.Fatalf("collection %+v, prompts %d", col, f.prompts)
	}
	calls := strings.Join(f.calls, ",")
	f.mu.Unlock()
	if !strings.Contains(calls, "OpenSession:plain") || strings.Contains(calls, "dh-ietf") {
		t.Fatalf("calls %s", calls)
	}
	// A dismissed prompt is a cancel; the collection stays locked.
	f.mu.Lock()
	f.dismiss = true
	f.mu.Unlock()
	if _, err := store.Load(ctx, testID); !errors.Is(err, keystore.ErrCancelled) {
		t.Fatalf("dismissed: %v", err)
	}
	f.mu.Lock()
	f.dismiss = false
	f.mu.Unlock()
	must(t, store.Delete(ctx, testID))
	if _, err := store.Load(ctx, testID); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	// A cancelled context ends a prompt wait.
	f.mu.Lock()
	col.locked = true
	f.mu.Unlock()
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if err := client.Unlock(cctx, string(col.path)); err == nil {
		t.Fatal("unlock with a cancelled context")
	}
}

func TestSecretServiceUnavailable(t *testing.T) {
	addr := privateBus(t)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", addr)
	if _, err := NewSecretService(); !errors.Is(err, keystore.ErrUnavailable) {
		t.Fatalf("without a service: %v", err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
	if _, err := NewSecretService(); !errors.Is(err, keystore.ErrUnavailable) {
		t.Fatalf("without a bus: %v", err)
	}
	client := SecretService{Conn: connect(t, addr)}
	if _, err := client.Collections(context.Background()); !errors.Is(err, keystore.ErrUnavailable) {
		t.Fatalf("collections: %v", err)
	}
	if _, err := client.CreateCollection(context.Background(), "x"); err == nil {
		t.Fatal("create without a service")
	}
}

// TestSecretServiceFaults fails each method of the service once and checks that the key store reports an error
// and leaves the collection locked; prompts for every step and collections without a prompt work as well.
func TestSecretServiceFaults(t *testing.T) {
	addr := privateBus(t)
	f := startSecrets(t, addr)
	client := SecretService{Conn: connect(t, addr)}
	store := keystore.SecretService{API: client}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	set := func(fn func()) { f.mu.Lock(); defer f.mu.Unlock(); fn() }
	set(func() { f.promptAll, f.directCreate = true, true })
	_, err := store.Create(ctx, testID)
	must(t, err)
	_, err = store.Load(ctx, testID)
	must(t, err)
	must(t, store.Delete(ctx, testID))
	set(func() { f.promptAll = false })
	_, err = store.Create(ctx, testID)
	must(t, err)
	for _, m := range []string{"Unlock", "Lock", "SearchItems", "CreateItem", "GetSecret", "Delete", "OpenSession", "Prompt", "Label"} {
		set(func() { f.fail[m] = true; f.promptAll = m == "Prompt" })
		_, cerr := store.Create(ctx, testID)
		_, lerr := store.Load(ctx, testID)
		derr := store.Delete(ctx, testID)
		set(func() { f.fail[m] = false; f.promptAll = false })
		if cerr == nil && lerr == nil && derr == nil {
			t.Fatalf("%s: no operation failed", m)
		}
		if _, err := store.Create(ctx, testID); err != nil {
			t.Fatalf("%s: store broken afterwards: %v", m, err)
		}
	}
	set(func() { f.fail["CreateCollection"] = true; f.order = nil })
	if _, err := store.Create(ctx, testID); err == nil {
		t.Fatal("create collection did not fail")
	}
	set(func() { f.fail["CreateCollection"] = false; f.badTypes = true })
	if _, err := client.Collections(ctx); err == nil {
		t.Fatal("a Collections property of the wrong type was accepted")
	}
}

func TestCompleted(t *testing.T) {
	p := dbus.ObjectPath("/p")
	for _, c := range []struct {
		sig  dbus.Signal
		done bool
		err  error
	}{
		{dbus.Signal{Path: "/other", Name: ifPrompt + ".Completed", Body: []any{false, dbus.MakeVariant("")}}, false, nil},
		{dbus.Signal{Path: p, Name: "x.Other", Body: []any{false, dbus.MakeVariant("")}}, false, nil},
		{dbus.Signal{Path: p, Name: ifPrompt + ".Completed", Body: []any{false}}, false, nil},
		{dbus.Signal{Path: p, Name: ifPrompt + ".Completed", Body: []any{true, dbus.MakeVariant("")}}, true, keystore.ErrCancelled},
		{dbus.Signal{Path: p, Name: ifPrompt + ".Completed", Body: []any{false, dbus.MakeVariant("r")}}, true, nil},
	} {
		done, _, err := completed(&c.sig, p)
		if done != c.done || !errors.Is(err, c.err) {
			t.Fatalf("%+v: %v %v", c.sig, done, err)
		}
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
