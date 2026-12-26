package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

func TestSystemEnv(t *testing.T) {
	t.Parallel()
	e := systemEnv()
	if e.stdin == nil || e.net == nil || e.exec == nil || e.hidden == nil || e.environ == nil {
		t.Fatal("system env incomplete")
	}
	noErr(t, sleepCtx(context.Background(), time.Nanosecond))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("sleep: %v", err)
	}
}

func TestReadInput(t *testing.T) {
	t.Parallel()
	if s, err := readLine(bufio.NewReader(strings.NewReader("last"))); err != nil || s != "last" {
		t.Fatalf("line without newline: %q %v", s, err)
	}
	if _, err := readLine(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, errInput) {
		t.Fatalf("empty input: %v", err)
	}
	if s, _ := readLine(bufio.NewReader(strings.NewReader("a\r\n"))); s != "a" {
		t.Fatalf("crlf: %q", s)
	}
	// A pipe is not a terminal: hidden input falls back to a line read.
	r, w, err := os.Pipe()
	noErr(t, err)
	_, _ = w.WriteString("secret\n")
	_ = w.Close()
	e := &env{stdin: r, stderr: &strings.Builder{}}
	if s, err := hiddenTerminal(e, "x: "); err != nil || s != "secret" {
		t.Fatalf("hidden from pipe: %q %v", s, err)
	}
	e = &env{stdin: strings.NewReader("plain\n"), stderr: &strings.Builder{}}
	if s, _ := hiddenTerminal(e, "x: "); s != "plain" {
		t.Fatal("hidden from reader")
	}
}

func TestExecChild(t *testing.T) {
	t.Parallel()
	e := &env{stdin: strings.NewReader(""), stdout: &strings.Builder{}, stderr: &strings.Builder{}}
	code, err := execChild(context.Background(), e, "sh", []string{"-c", "exit 3"}, nil)
	if err != nil || code != 3 {
		t.Fatalf("exit 3: %d %v", code, err)
	}
	code, err = execChild(context.Background(), e, "sh", []string{"-c", "test \"$X\" = y"}, []string{"X=y"})
	if err != nil || code != 0 {
		t.Fatalf("environment: %d %v", code, err)
	}
	if code, err := execChild(context.Background(), e, "/nonexistent/binary", nil, nil); err == nil || code != 127 {
		t.Fatalf("missing binary: %d %v", code, err)
	}
	if exitCode(3).Error() != "exit status 3" {
		t.Fatal("exit code text")
	}
}

func TestHomeDir(t *testing.T) {
	t.Parallel()
	get := func(m map[string]string) *env { return &env{getenv: func(k string) string { return m[k] }} }
	cases := []struct {
		vars map[string]string
		want string
	}{
		{map[string]string{"SYMBOLON_HOME": "/s", "XDG_DATA_HOME": "/x", "HOME": "/h"}, "/s"},
		{map[string]string{"XDG_DATA_HOME": "/x", "HOME": "/h"}, "/x/symbolon"},
		{map[string]string{"HOME": "/h"}, "/h/.local/share/symbolon"},
	}
	for _, c := range cases {
		h, err := homeDir(get(c.vars))
		if err != nil || h.dir != c.want {
			t.Fatalf("%v: %v %v", c.vars, h, err)
		}
	}
	if _, err := homeDir(get(nil)); err == nil {
		t.Fatal("no home accepted")
	}
	w := newWorld(t)
	c := w.cli()
	r := c.run("", "status")
	if r.code == 0 {
		t.Fatal("status without device")
	}
}

func TestLocalFiles(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	dev := filepath.Join(a.home, fileDevice)
	orig, err := os.ReadFile(dev)
	noErr(t, err)
	noErr(t, os.WriteFile(dev, []byte{0xff}, 0o600))
	a.fail("does not decode", "", "status")
	noErr(t, os.WriteFile(dev, orig, 0o600))

	ps := filepath.Join(a.home, filePlatform)
	secret, err := os.ReadFile(ps)
	noErr(t, err)
	noErr(t, os.WriteFile(ps, secret[:5], 0o600))
	a.fail("wrong size", "", "status")
	other := append([]byte{}, secret...)
	other[0] ^= 1
	noErr(t, os.WriteFile(ps, other, 0o600))
	a.fail("saved device state rejected", "", "status")
	a.fail("a file is damaged", "", "status")
	noErr(t, os.WriteFile(ps, secret, 0o600))

	st := filepath.Join(a.home, dirSync, sync.StateFile)
	noErr(t, os.WriteFile(st, []byte{0xa0}, 0o600))
	a.fail("invalid client state", "", "status")
	_ = os.Remove(st)
	a.fail("is missing", "", "status") // a lost state file is not replaced on its own (07 CS-23)

	m := w.cli()
	noErr(t, os.MkdirAll(filepath.Join(m.home, dirMachine), 0o700))
	noErr(t, os.WriteFile(filepath.Join(m.home, dirMachine, "machine-identity"), []byte{0xa0}, 0o600))
	m.fail("platform-secret is missing", "", "machine", "status")
	noErr(t, os.WriteFile(filepath.Join(m.home, filePlatform), secret, 0o600))
	m.fail("invalid machine state", "", "read", "symbolon://prod/x")
	m.fail("invalid machine state", "", "machine", "status")
	m.fail("a file is damaged", "", "machine", "status")
	m.fail("invalid machine state", "", "machine", "accept", "--name", "prod")
}

func TestParsers(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]uint64{"72h": 72 * 3600, "30d": 30 * 24 * 3600, "90m": 5400} {
		got, err := parseTTL(in)
		if err != nil || got != want {
			t.Fatalf("%s: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "x", "1ms", "xd"} {
		if _, err := parseTTL(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	id := logs.NewID()
	got, err := parseID(strings.ToUpper(id.String()))
	if err != nil || got != id {
		t.Fatal("parseID upper case")
	}
	for _, in := range []string{"", "zz" + id.String()[2:], id.String()[:30] + "g0"} {
		if _, err := parseID(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	if joinIDs([]logs.ID{{1}, {2}}) != "01000000, 02000000" {
		t.Fatal("joinIDs")
	}
	if !errors.Is(devicelayer.Classify(logs.ErrRollback), sync.ErrRollback) || !errors.Is(devicelayer.Classify(logs.ErrFork), sync.ErrFork) {
		t.Fatal("Classify")
	}
	if devicelayer.Classify(errInput) != errInput {
		t.Fatal("Classify passes other errors")
	}
	p := &items.Plain{Type: items.TypeNote, Title: "t", Notes: "n"}
	if v, secret, ok := fieldValue(p, "notes"); v != "n" || !secret || !ok {
		t.Fatal("notes field")
	}
	if v, _, ok := fieldValue(p, "title"); v != "t" || !ok {
		t.Fatal("title field")
	}
	if _, _, ok := fieldValue(p, "url"); ok {
		t.Fatal("url of an item without URLs")
	}
	if describe(machine.ErrExpired) == machine.ErrExpired.Error() {
		t.Fatal("describe adds hints")
	}
	// A later entry format (03 EV-2, OI-154) asks for an update, not for an integrity check first.
	if d := describe(fmt.Errorf("vault: %w", logs.ErrUnsupportedVersion)); !strings.HasPrefix(d, "update needed") {
		t.Fatalf("version hint: %q", d)
	}
	// A clock refusal (spec/05 SV-11) says what to do and keeps the difference the server reports.
	if d := describe(&client.ClockError{Offset: -2 * time.Minute}); !strings.HasPrefix(d, "this device's clock") ||
		!strings.Contains(d, "NTP") || !strings.Contains(d, "2m0s behind this device's") {
		t.Fatalf("clock hint: %q", d)
	}
}

func TestClientConnector(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := defaultConnector()
	if _, err := c.Anonymous(ctx, "https://vault.example.org"); err != nil {
		t.Fatalf("anonymous: %v", err)
	}
	if _, err := c.Anonymous(ctx, "not a url"); err == nil {
		t.Fatal("bad url accepted")
	}
	if _, err := c.SignIn(ctx, "http://insecure.example.org", logs.ID{}, logs.ID{}, nil); err == nil {
		t.Fatal("http accepted")
	}
	if _, err := c.CreateAccount(ctx, "ftp://x", "", "", nil, nil); err == nil {
		t.Fatal("bad url accepted")
	}
	if _, err := c.Resolve(ctx, "", ""); err == nil {
		t.Fatal("empty url accepted")
	}
	if _, err := c.DialMachine(ctx, "", logs.ID{}, nil); err == nil {
		t.Fatal("empty url accepted")
	}
	// A server that cannot be reached: every call that sends a request fails.
	off := clientConnector{rt: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errInjected })}
	if _, err := off.SignIn(ctx, origin, logs.NewID(), logs.NewID(), crypto.GenerateAuthorityKeys()); err == nil {
		t.Fatal("sign-in without a server")
	}
	d, out, err := account.Create(options(make(crypto.Secret, 32), logs.StorageSoftware, "x", nil))
	noErr(t, err)
	if _, err := off.CreateAccount(ctx, origin, "invite", "alice", out.Account[0], d.Keys()); err == nil {
		t.Fatal("create without a server")
	}
	if _, err := off.Resolve(ctx, origin, "alice"); err == nil {
		t.Fatal("resolve without a server")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestDialMachineUnreachable: the production connector reports a server that answers Unavailable as
// machine.ErrUnreachable (MS-3; the rules are tested in core/client).
func TestDialMachineUnreachable(t *testing.T) {
	t.Parallel()
	c := clientConnector{rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	prep, err := machine.Prepare(make(crypto.Secret, 32))
	noErr(t, err)
	if _, err := c.DialMachine(context.Background(), origin, logs.NewID(), prep.Identity()); !errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("dial: %v", err)
	}
}

type protoMessage = proto.Message

func protoMarshal(m proto.Message) ([]byte, error) { return proto.Marshal(m) }
