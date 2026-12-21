// Package secretbustest holds D-Bus helpers for tests (never imported by production code): a private dbus-daemon,
// a well-behaved Secret Service that records what reached it, bus names to probe a D-Bus filter with, and the probe
// itself. The adapter's own tests (internal/keystore/secretbus) and the smoke test of the Flatpak sandbox
// (server/internal/e2e/flatpak, OI-162) use it. It lives below secretbus because D-Bus is allowed only there
// (.golangci.yml dbus-only-in-secretbus).
package secretbustest

import (
	"bufio"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
)

// Names of the Secret Service API, as internal/keystore/secretbus uses them (that package cannot be imported here:
// its own tests import this one).
const (
	secretsName   = "org.freedesktop.secrets"
	secretsPath   = dbus.ObjectPath("/org/freedesktop/secrets")
	ifService     = "org.freedesktop.Secret.Service"
	ifCollection  = "org.freedesktop.Secret.Collection"
	ifItem        = "org.freedesktop.Secret.Item"
	ifSession     = "org.freedesktop.Secret.Session"
	ifProperties  = "org.freedesktop.DBus.Properties"
	propLabel     = ifCollection + ".Label"
	propItemAttrs = ifItem + ".Attributes"
)

// Bus starts a private dbus-daemon for one test (no session or system bus of the machine is touched) and returns
// its address. Without dbus-daemon the test is skipped, unless SYMBOLON_REQUIRE_DBUS is set (the build container and
// the CI jobs set it), then it fails. The configuration has no service directories, so nothing can be activated,
// and lets every connection own and call every name: a filter under test is the only filter.
func Bus(t testing.TB) string {
	t.Helper()
	return startBus(t, "")
}

// ActivationBus is Bus with one service directory: the daemon starts the services whose D-Bus service files lie
// there when a name of theirs is called (the smoke test of the Flatpak sandbox points it at the files Flatpak
// exports, OI-280). It is a session bus, so the daemon hands its own address to what it starts. What the daemon
// and the services it started wrote to stderr is logged when the test fails.
func ActivationBus(t testing.TB, serviceDir string) string {
	t.Helper()
	return startBus(t, serviceDir)
}

func startBus(t testing.TB, serviceDir string) string {
	t.Helper()
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		if os.Getenv("SYMBOLON_REQUIRE_DBUS") != "" {
			t.Fatal("dbus-daemon not installed (SYMBOLON_REQUIRE_DBUS is set)")
		}
		t.Skip("dbus-daemon not installed")
	}
	// The directory is short: the bus socket's path must fit 108 bytes (t.TempDir adds the test name).
	dir, err := os.MkdirTemp("", "bus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	services := ""
	if serviceDir != "" {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(serviceDir)) // a strings.Builder does not fail
		services = "<servicedir>" + b.String() + "</servicedir>"
	}
	conf := filepath.Join(dir, "bus.conf")
	err = os.WriteFile(conf, []byte(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:dir=`+dir+`</listen><auth>EXTERNAL</auth>`+services+`
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--config-file="+conf, "--nofork", "--nopidfile", "--print-address=1") //nolint:gosec // G204: dbus-daemon from PATH with a configuration written here (tests only)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if serviceDir != "" {
		// A file, not a pipe: a service the daemon started may outlive it and keep a pipe open.
		logFile, err := os.Create(filepath.Join(dir, "stderr")) //nolint:gosec // G304: in the directory made above
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = logFile.Close() }() // the daemon has its own copy
		cmd.Stderr = logFile
		t.Cleanup(func() {
			if b, err := os.ReadFile(logFile.Name()); t.Failed() && err == nil && len(b) > 0 {
				t.Logf("stderr of the bus and the services it started:\n%s", b)
			}
		})
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	// The daemon prints its address once it listens.
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

// Connect opens a connection to the bus at addr, closed when the test ends.
func Connect(t testing.TB, addr string) *dbus.Conn {
	t.Helper()
	c, err := dbus.Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// Own claims name on the bus at addr for the rest of the test. The connection answers
// org.freedesktop.DBus.Peer.Ping (godbus does that for every connection), so Ping reaches it.
func Own(t testing.TB, addr, name string) {
	t.Helper()
	c := Connect(t, addr)
	reply, err := c.RequestName(name, dbus.NameFlagDoNotQueue)
	if err != nil {
		t.Fatal(err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("%s is taken", name)
	}
}

// Ping calls org.freedesktop.DBus.Peer.Ping on name at "/" over the bus at addr. It returns nil if the owner of
// the name answered, else the error (a D-Bus error keeps its name in the message).
func Ping(ctx context.Context, addr, name string) error {
	c, err := dbus.Connect(addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return c.Object(name, "/").CallWithContext(ctx, "org.freedesktop.DBus.Peer.Ping", 0).Err
}

// ErrorName returns the D-Bus error name of err ("" if it is no D-Bus error).
func ErrorName(err error) string {
	var e dbus.Error
	if errors.As(err, &e) {
		return e.Name
	}
	var p *dbus.Error
	if errors.As(err, &p) {
		return p.Name
	}
	return ""
}

// Item is one item of the Secret Service.
type Item struct {
	Collection string // label of its collection
	Label      string
	Attributes map[string]string
}

// Secrets is a Secret Service on a test bus without prompts: CreateCollection, Unlock, Lock, CreateItem and
// Delete act at once. Items of a locked collection cannot be read, created or deleted. It records the methods
// called (Calls) and the items it holds (Items).
type Secrets struct {
	mu    sync.Mutex
	conn  *dbus.Conn
	cols  []*collection
	n     int
	calls []string
}

type collection struct {
	s      *Secrets
	path   dbus.ObjectPath
	label  string
	locked bool
	items  []*item
}

type item struct {
	c      *collection
	path   dbus.ObjectPath
	label  string
	attrs  map[string]string
	secret []byte
}

// secret is the Secret struct of the API: (session, parameters, value, content type).
type secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

var errLocked = dbus.NewError("org.freedesktop.Secret.Error.IsLocked", nil)

// StartSecrets serves a Secret Service as org.freedesktop.secrets on the bus at addr until the test ends.
func StartSecrets(t testing.TB, addr string) *Secrets {
	t.Helper()
	conn := Connect(t, addr)
	s := &Secrets{conn: conn}
	for _, err := range []error{conn.Export(service{s}, secretsPath, ifService),
		conn.Export(serviceProps{s}, secretsPath, ifProperties)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	reply, err := conn.RequestName(secretsName, dbus.NameFlagDoNotQueue)
	if err != nil {
		t.Fatal(err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal(secretsName + " is taken")
	}
	return s
}

// Calls returns the names of the methods called so far, in order ("OpenSession:plain" with the algorithm).
func (s *Secrets) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// Items returns the items of every collection.
func (s *Secrets) Items() []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Item
	for _, c := range s.cols {
		for _, it := range c.items {
			out = append(out, Item{Collection: c.label, Label: it.label, Attributes: it.attrs})
		}
	}
	return out
}

// export exports v at p on the service's connection; s.mu is held. Exporting on an open connection does not fail.
func (s *Secrets) export(v any, p dbus.ObjectPath, iface string) {
	if err := s.conn.Export(v, p, iface); err != nil {
		panic(err)
	}
}

// collection returns the collection at p; s.mu is held.
func (s *Secrets) collection(p dbus.ObjectPath) *collection {
	for _, c := range s.cols {
		if c.path == p {
			return c
		}
	}
	return nil
}

var errNoObject = dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", nil)

type service struct{ s *Secrets }

func (v service) OpenSession(alg string, _ dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	v.s.mu.Lock()
	defer v.s.mu.Unlock()
	v.s.calls = append(v.s.calls, "OpenSession:"+alg)
	if alg != "plain" {
		return dbus.Variant{}, "", dbus.NewError("org.freedesktop.DBus.Error.NotSupported", nil)
	}
	v.s.n++
	p := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/session/s%d", v.s.n))
	v.s.export(session{}, p, ifSession)
	return dbus.MakeVariant(""), p, nil
}

type session struct{}

func (session) Close() *dbus.Error { return nil }

func (v service) CreateCollection(props map[string]dbus.Variant, _ string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	v.s.mu.Lock()
	defer v.s.mu.Unlock()
	v.s.calls = append(v.s.calls, "CreateCollection")
	label, _ := props[propLabel].Value().(string)
	v.s.n++
	c := &collection{s: v.s, path: dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/c%d", v.s.n)),
		label: label}
	v.s.cols = append(v.s.cols, c)
	v.s.export(c, c.path, ifCollection)
	v.s.export(collProps{c}, c.path, ifProperties)
	return c.path, "/", nil
}

// setLocked locks or unlocks the collections named in objs.
func (v service) setLocked(name string, objs []dbus.ObjectPath, locked bool) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	v.s.mu.Lock()
	defer v.s.mu.Unlock()
	v.s.calls = append(v.s.calls, name)
	for _, p := range objs {
		c := v.s.collection(p)
		if c == nil {
			return nil, "", errNoObject
		}
		c.locked = locked
	}
	return objs, "/", nil
}

func (v service) Unlock(objs []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return v.setLocked("Unlock", objs, false)
}

func (v service) Lock(objs []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return v.setLocked("Lock", objs, true)
}

type serviceProps struct{ s *Secrets }

func (p serviceProps) Get(_, _ string) (dbus.Variant, *dbus.Error) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	paths := []dbus.ObjectPath{}
	for _, c := range p.s.cols {
		paths = append(paths, c.path)
	}
	return dbus.MakeVariant(paths), nil
}

type collProps struct{ c *collection }

func (p collProps) Get(_, _ string) (dbus.Variant, *dbus.Error) {
	p.c.s.mu.Lock()
	defer p.c.s.mu.Unlock()
	return dbus.MakeVariant(p.c.label), nil
}

func (c *collection) SearchItems(attrs map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	c.s.calls = append(c.s.calls, "SearchItems")
	out := []dbus.ObjectPath{}
	for _, it := range c.items {
		match := true
		for k, v := range attrs {
			match = match && it.attrs[k] == v
		}
		if match {
			out = append(out, it.path)
		}
	}
	return out, nil
}

func (c *collection) CreateItem(props map[string]dbus.Variant, sec secret, _ bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	c.s.calls = append(c.s.calls, "CreateItem")
	if c.locked {
		return "", "", errLocked
	}
	label, _ := props[ifItem+".Label"].Value().(string)
	attrs, _ := props[propItemAttrs].Value().(map[string]string)
	c.s.n++
	it := &item{c: c, path: dbus.ObjectPath(fmt.Sprintf("%s/i%d", c.path, c.s.n)), label: label, attrs: attrs,
		secret: sec.Value}
	c.items = append(c.items, it)
	c.s.export(it, it.path, ifItem)
	return it.path, "/", nil
}

func (it *item) GetSecret(session dbus.ObjectPath) (secret, *dbus.Error) {
	it.c.s.mu.Lock()
	defer it.c.s.mu.Unlock()
	it.c.s.calls = append(it.c.s.calls, "GetSecret")
	if it.c.locked {
		return secret{}, errLocked
	}
	return secret{Session: session, Parameters: []byte{}, Value: it.secret, ContentType: "text/plain"}, nil
}

func (it *item) Delete() (dbus.ObjectPath, *dbus.Error) {
	it.c.s.mu.Lock()
	defer it.c.s.mu.Unlock()
	it.c.s.calls = append(it.c.s.calls, "Delete")
	if it.c.locked {
		return "", errLocked
	}
	for i, x := range it.c.items {
		if x == it {
			it.c.items = append(it.c.items[:i], it.c.items[i+1:]...)
			break
		}
	}
	return "/", nil
}
