package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sshagent"
)

// readyWriter is a writer that reports its first write (the agent prints SSH_AUTH_SOCK once it listens).
type readyWriter struct {
	mu    stdsync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  stdsync.Once
}

func (s *readyWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.once.Do(func() { close(s.ready) })
	return s.buf.Write(p)
}

func (s *readyWriter) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// lockedBuf is a bytes.Buffer safe for the agent's goroutines.
type lockedBuf struct {
	mu  stdsync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runningAgent is a `symbolon ssh-agent` running in a goroutine.
type runningAgent struct {
	path   string
	cancel context.CancelFunc
	done   chan int
	out    *readyWriter
	errb   *lockedBuf
	mu     stdsync.Mutex
	execs  []execCall
}

// startAgent runs the agent of c with the given extra environment until stop. The agent's clock is fixed and its
// waits block until the context ends, so no sync runs on its own.
func startAgent(t *testing.T, c *cli, vars map[string]string) *runningAgent {
	t.Helper()
	dir, err := os.MkdirTemp("", "sa")
	noErr(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ra := &runningAgent{path: filepath.Join(dir, "s", "agent.sock"), done: make(chan int, 1),
		out: &readyWriter{ready: make(chan struct{})}, errb: &lockedBuf{}}
	e := c.env("", &bytes.Buffer{}, &bytes.Buffer{})
	e.stdout, e.stderr = ra.out, ra.errb
	base := e.getenv
	e.getenv = func(k string) string {
		if v, ok := vars[k]; ok {
			return v
		}
		return base(k)
	}
	now := time.Unix(c.w.clock, 0)
	e.now = func() time.Time { return now }
	var slept stdsync.Once
	e.sleep = func(ctx context.Context, _ time.Duration) error {
		woke := false
		if vars["wake-once"] != "" {
			slept.Do(func() { woke = true })
		}
		if woke {
			return nil // one periodic sync, then wait for the end
		}
		<-ctx.Done()
		return ctx.Err()
	}
	e.exec = func(ctx context.Context, _ *env, name string, args, environ []string) (int, error) {
		ra.mu.Lock()
		defer ra.mu.Unlock()
		ra.execs = append(ra.execs, execCall{name, args, environ})
		switch name {
		case "fail":
			return 1, nil
		case "missing":
			return 127, errors.New("exec: not found")
		case "hang":
			ra.mu.Unlock()
			<-ctx.Done() // until the agent stops
			ra.mu.Lock()
			return 0, nil
		}
		return 0, nil
	}
	interval := "0"
	if vars["wake-once"] != "" {
		interval = "1m"
	}
	ctx, cancel := context.WithCancel(context.Background())
	ra.cancel = cancel
	go func() {
		ra.done <- run(ctx, []string{"ssh-agent", "--socket", ra.path, "--sync", interval}, e)
	}()
	select {
	case <-ra.out.ready:
	case code := <-ra.done:
		t.Fatalf("agent exited with %d: %s", code, ra.errb.String())
	}
	return ra
}

// stop ends the agent and returns its exit code.
func (ra *runningAgent) stop() int {
	ra.cancel()
	return <-ra.done
}

// agentClient speaks the agent protocol over the socket.
type agentClient struct {
	t *testing.T
	c net.Conn
}

func (ra *runningAgent) dial(t *testing.T) *agentClient {
	t.Helper()
	c, err := net.Dial("unix", ra.path)
	noErr(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return &agentClient{t: t, c: c}
}

func wireString(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

// call sends one message and returns the answer's type and body.
func (a *agentClient) call(typ byte, body []byte) (byte, []byte) {
	a.t.Helper()
	m := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
	_, err := a.c.Write(append(append(m, typ), body...))
	noErr(a.t, err)
	var h [4]byte
	_, err = io.ReadFull(a.c, h[:])
	noErr(a.t, err)
	resp := make([]byte, binary.BigEndian.Uint32(h[:]))
	_, err = io.ReadFull(a.c, resp)
	noErr(a.t, err)
	return resp[0], resp[1:]
}

// identities returns the comments of the listed keys.
func (a *agentClient) identities() []string {
	a.t.Helper()
	typ, body := a.call(11, nil)
	if typ != 12 {
		a.t.Fatalf("identities answer %d", typ)
	}
	n := binary.BigEndian.Uint32(body)
	body = body[4:]
	var out []string
	for range n {
		l := binary.BigEndian.Uint32(body)
		body = body[4+l:]
		l = binary.BigEndian.Uint32(body)
		out = append(out, string(body[4:4+l]))
		body = body[4+l:]
	}
	return out
}

// sign asks for a signature and reports whether the agent signed.
func (a *agentClient) sign(blob, data []byte) bool {
	a.t.Helper()
	body := binary.BigEndian.AppendUint32(wireString(wireString(nil, blob), data), 0)
	typ, _ := a.call(13, body)
	return typ == 14
}

func sshsigData(ns string) []byte {
	b := wireString([]byte("SSHSIG"), []byte(ns))
	b = wireString(b, nil)
	b = wireString(b, []byte("sha512"))
	return wireString(b, make([]byte, 64))
}

// publicBlob returns the key blob of an item's public key line.
func publicBlob(t *testing.T, line string) []byte {
	t.Helper()
	b, _, err := crypto.ParseSSHAuthorizedKey(strings.TrimSpace(line))
	noErr(t, err)
	return b
}

func TestSSHAgentServes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	blob := publicBlob(t, keyLine(t, a.must("", "ssh-key", "generate", "--title", "laptop", "--comment", "alice@example.org")))
	a.must("", "ssh-key", "generate", "--title", "other")
	if out := a.must("", "ssh-key", "load", "laptop", "--no-confirm", "--namespace", "git"); !strings.Contains(out, "no confirmation, signature namespaces git") {
		t.Fatalf("load: %q", out)
	}
	a.must("", "ssh-key", "load", "other") // needs a confirmation: not loaded without SSH_ASKPASS

	ra := startAgent(t, a, nil)
	if !strings.Contains(ra.out.String(), "SSH_AUTH_SOCK='"+ra.path+"'; export SSH_AUTH_SOCK;") {
		t.Fatalf("stdout %q", ra.out.String())
	}
	cl := ra.dial(t)
	if ids := cl.identities(); len(ids) != 1 || ids[0] != "alice@example.org" {
		t.Fatalf("identities %v", ids)
	}
	if !cl.sign(blob, sshsigData("git")) {
		t.Fatal("git signature refused")
	}
	if cl.sign(blob, sshsigData("file")) {
		t.Fatal("signature in a namespace that is not allowed")
	}
	if code := ra.stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	errs := ra.errb.String()
	if !strings.Contains(errs, "needs a confirmation and SSH_ASKPASS is not set") || !strings.Contains(errs, "keys are dropped") {
		t.Fatalf("stderr %q", errs)
	}
	log := a.must("", "ssh-key", "log")
	if !strings.Contains(log, "signature, namespace git") || !strings.Contains(log, "refused (namespace)") {
		t.Fatalf("log %q", log)
	}
	if _, err := os.Lstat(ra.path); !os.IsNotExist(err) {
		t.Fatal("socket left behind")
	}

	// unload
	a.must("", "ssh-key", "unload", "laptop")
	a.fail("is not loaded", "", "ssh-key", "unload", "laptop")
	ra = startAgent(t, a, nil)
	if ids := ra.dial(t).identities(); len(ids) != 0 {
		t.Fatalf("unloaded key listed: %v", ids)
	}
	ra.stop()
}

func TestSSHAgentAskpass(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	blob := publicBlob(t, keyLine(t, a.must("", "ssh-key", "generate", "--title", "laptop")))
	a.must("", "ssh-key", "load", "laptop", "--namespace", "git")
	ra := startAgent(t, a, map[string]string{"SSH_ASKPASS": "/usr/bin/ssh-askpass"})
	cl := ra.dial(t)
	if ids := cl.identities(); len(ids) != 1 || !strings.HasPrefix(ids[0], "SHA256:") {
		t.Fatalf("identities %v", ids)
	}
	if !cl.sign(blob, sshsigData("git")) {
		t.Fatal("confirmed signature refused")
	}
	ra.stop()
	ra.mu.Lock()
	c := ra.execs[0]
	ra.mu.Unlock()
	if c.name != "/usr/bin/ssh-askpass" || !strings.Contains(c.args[0], `namespace "git"`) ||
		c.environ[len(c.environ)-1] != "SSH_ASKPASS_PROMPT=confirm" {
		t.Fatalf("askpass %+v", c)
	}
	for _, askpass := range []string{"fail", "missing"} {
		ra = startAgent(t, a, map[string]string{"SSH_ASKPASS": askpass})
		if ra.dial(t).sign(blob, sshsigData("git")) {
			t.Fatalf("%s: signed", askpass)
		}
		ra.stop()
	}
	// A dialog that does not answer: the request is refused when the agent stops.
	ra = startAgent(t, a, map[string]string{"SSH_ASKPASS": "hang"})
	cl = ra.dial(t)
	signed := make(chan bool, 1)
	go func() {
		body := binary.BigEndian.AppendUint32(wireString(wireString(nil, blob), sshsigData("git")), 0)
		m := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
		_, _ = cl.c.Write(append(append(m, 13), body...))
		var h [5]byte
		_, err := io.ReadFull(cl.c, h[:])
		signed <- err == nil && h[4] == 14
	}()
	for {
		ra.mu.Lock()
		n := len(ra.execs)
		ra.mu.Unlock()
		if n > 0 {
			break
		}
		runtime.Gosched()
	}
	ra.stop()
	if <-signed {
		t.Fatal("unanswered dialog signed")
	}
}

func TestSSHAgentTimeoutAndErrors(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	// The lifetime ends at once with the test's wait: the agent stops by itself.
	dir, err := os.MkdirTemp("", "sa")
	noErr(t, err)
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "s", "a.sock")
	r := a.run("", "ssh-agent", "--socket", path, "--timeout", "1h", "--sync", "0")
	if r.code != 0 || !strings.Contains(r.err, "keys are dropped") {
		t.Fatalf("timeout: %d %q", r.code, r.err)
	}
	// A second agent on a live socket stops.
	ra := startAgent(t, a, nil)
	r = a.run("", "ssh-agent", "--socket", ra.path, "--sync", "0")
	if r.code == 0 || !strings.Contains(r.err, "already listening") {
		t.Fatalf("second agent: %d %q", r.code, r.err)
	}
	ra.stop()
	a.fail("XDG_RUNTIME_DIR is not set", "", "ssh-agent")
	a.fail("takes no arguments", "", "ssh-agent", "x")
	a.fail("invalid usage", "", "ssh-agent", "--bogus")
	w.cli().fail("no Symbolon device", "", "ssh-agent", "--socket", path)
	a.fail("unsafe socket path", "", "ssh-agent", "--socket", filepath.Join(dir, "s"))
}

func TestSSHKeyLoadOptions(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "ssh-key", "generate", "--title", "laptop")
	host := mustKey(t)
	hostFile := writeKey(t, host.AuthorizedKey("web-01"), "")
	out := a.must("", "ssh-key", "load", "laptop", "--allow-forwarding", "--allow-sha1", "--host", hostFile,
		"--ca", hostFile)
	if !strings.Contains(out, "confirmation per use, forwarding allowed, SHA-1 allowed, 2 allowed destinations") {
		t.Fatalf("load: %q", out)
	}
	// Loading again replaces the setting.
	if out := a.must("", "ssh-key", "load", "laptop"); !strings.HasSuffix(out, "confirmation per use.\n") {
		t.Fatalf("reload: %q", out)
	}
	a.fail("invalid namespace", "", "ssh-key", "load", "laptop", "--namespace", "a b")
	a.fail("no such file", "", "ssh-key", "load", "laptop", "--host", filepath.Join(t.TempDir(), "x"))
	a.fail("unsupported or malformed", "", "ssh-key", "load", "laptop", "--ca", writeKey(t, "garbage", ""))
	a.must("", "item", "add", "--type", "note", "--title", "a note")
	a.fail("not a loadable ssh-key item", "", "ssh-key", "load", "a note")
	a.fail("no item", "", "ssh-key", "load", "nope")
	a.fail("no item", "", "ssh-key", "unload", "nope")
	a.fail("invalid usage", "", "ssh-key", "unload", "--bogus")
	a.fail("invalid usage", "", "ssh-key", "log", "--bogus")
	w.cli().fail("no Symbolon device", "", "ssh-key", "log")
}

// TestSSHAgentKeySet: what the agent loads from the settings (SA-5, SA-7, SA-17).
func TestSSHAgentKeySet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	k := mustKey(t)
	a.must("", "item", "add", "--type", "ssh-key", "--title", "changed", "--private-key", writeKey(t, k.MarshalOpenSSH("", nil), ""))
	a.must("", "item", "add", "--type", "ssh-key", "--title", "trashed", "--private-key", writeKey(t, mustKey(t).MarshalOpenSSH("", nil), ""))
	a.must("pw\n", "item", "add", "--type", "ssh-key", "--title", "locked", "--private-key", writeKey(t, k.MarshalOpenSSH("", []byte("pw")), ""),
		"--passphrase")
	a.must("", "ssh-key", "generate", "--title", "fine")
	for _, n := range []string{"changed", "trashed", "locked", "fine"} {
		a.must("", "ssh-key", "load", n, "--no-confirm")
	}
	a.must("", "item", "edit", "changed", "--private-key", writeKey(t, mustKey(t).MarshalOpenSSH("", nil), ""))
	a.must("y\n", "item", "rm", "trashed")

	x := openTestDevice(t, a)
	keys, notes, err := x.agentKeys(false)
	noErr(t, err)
	if len(keys) != 2 || len(notes) != 2 {
		t.Fatalf("keys %d, notes %q", len(keys), notes)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "the key in the item changed") || !strings.Contains(joined, "not a loadable ssh-key item") {
		t.Fatalf("notes %q", joined)
	}
	// The encrypted key stays parsed; the plain one is parsed per signature.
	enc := 0
	for _, kk := range keys {
		if kk.Signer.(itemSigner).key != nil {
			enc++
		}
		if _, err := kk.Signer.Sign([]byte("x"), crypto.SSHTypeEd25519); err != nil {
			t.Fatal(err)
		}
	}
	if enc != 1 {
		t.Fatalf("%d parsed keys", enc)
	}
	// A setting whose item is gone, or whose vault is no longer accessible.
	s, err := x.settings()
	noErr(t, err)
	s.Keys = append(s.Keys, keySetting{Vault: x.personal(), Item: [16]byte{1}}, keySetting{Vault: [16]byte{2}, Item: [16]byte{3}})
	noErr(t, x.saveSettings(s))
	_, notes, err = x.agentKeys(true)
	noErr(t, err)
	if j := strings.Join(notes, "\n"); !strings.Contains(j, "the item is gone") || !strings.Contains(j, "no access to its vault") {
		t.Fatalf("notes %q", j)
	}
	// A signer whose item no longer parses fails.
	if _, err := (itemSigner{plain: &items.Plain{Type: items.TypeLogin}}).Sign(nil, ""); err == nil {
		t.Fatal("signer of a login")
	}
}

// openTestDevice opens the device of c in-process.
func openTestDevice(t *testing.T, c *cli) *device {
	t.Helper()
	x, err := openDevice(context.Background(), c.env("", &bytes.Buffer{}, &bytes.Buffer{}))
	noErr(t, err)
	return x
}

// TestSSHAgentSync: the sync before a sign request after the interval (SA-19). A transport failure keeps the keys,
// a rollback locks the agent; plaintexts outside the schema are not loaded.
func TestSSHAgentSync(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "ssh-key", "generate", "--title", "laptop")
	a.must("", "ssh-key", "load", "laptop", "--no-confirm")
	x := openTestDevice(t, a)
	errb := &bytes.Buffer{}
	x.e.stderr = errb
	r := &agentRun{e: x.e, x: x, interval: time.Minute, last: x.e.now()}
	r.ag = sshagent.New(sshagent.Config{Now: x.e.now})
	noErr(t, r.reload())
	if r.ag.Locked() {
		t.Fatal("no keys")
	}
	calls := w.calls
	r.refresh(context.Background()) // within the interval: no sync
	if w.calls != calls {
		t.Fatal("synced within the interval")
	}
	w.clock += 60
	w.failAt = w.calls + 1
	r.refresh(context.Background())
	if r.ag.Locked() || !strings.Contains(errb.String(), "sync failed, keys kept") {
		t.Fatalf("transport failure: %q", errb.String())
	}
	w.failAt = 0
	r.refresh(context.Background()) // r.last moved: no sync
	w.clock += 60
	r.refresh(context.Background())
	if r.ag.Locked() {
		t.Fatal("honest sync locked")
	}
	(&agentRun{interval: 0}).refresh(context.Background()) // no interval: nothing to do
	// A rolled-back server locks the agent.
	w.logTamper = func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind == logs.KindAccount {
			return nil // less than the device has seen
		}
		return out
	}
	w.clock += 60
	r.refresh(context.Background())
	if !r.ag.Locked() || !strings.Contains(errb.String(), "ssh-agent: locked") {
		t.Fatalf("rollback: %q", errb.String())
	}
	w.logTamper = nil
	// A failing read of the items during the reload fails the reload.
	x.e.entries, w.readFailAt, w.reads = w.entries, 1, 0
	if err := r.reload(); err == nil {
		t.Fatal("reload with a failing read")
	}
	w.readFailAt = 0
	// The log file of another device does not open.
	noErr(t, x.h.files().Save(fileSSHLog, []byte{0xa0}))
	r.log(sshagent.Event{})
	if !strings.Contains(errb.String(), "log: ") {
		t.Fatal("log failure not reported")
	}
}

// TestSSHAgentRevocation: a key in a vault shared with alice is dropped once alice's device sees the revocation
// (SA-17).
func TestSSHAgentRevocation(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.cli(), w.cli()
	a.initAccount("alice")
	b.initAccount("bob")
	a.must("", "org", "create", "family")
	b.must("", "org", "join", invitationRE.FindString(a.must("", "org", "invite", "family")))
	a.must("y\n", "org", "admit", "family")
	a.must("", "vault", "create", "--shared", "ops")
	a.must("", "ssh-key", "generate", "--title", "deploy", "--vault", "ops")
	a.must("", "share", "ops", "--with", "bob")
	b.must("", "ssh-key", "load", "deploy", "--vault", "ops", "--no-confirm")
	x := openTestDevice(t, b)
	keys, _, err := x.agentKeys(false)
	noErr(t, err)
	if len(keys) != 1 {
		t.Fatal("shared key not loaded")
	}
	a.must("", "unshare", "ops", "--with", "bob")
	errb := &bytes.Buffer{}
	x.e.stderr = errb
	r := &agentRun{e: x.e, x: x, interval: time.Minute}
	r.ag = sshagent.New(sshagent.Config{Now: x.e.now})
	r.ag.Load(keys)
	r.sync(context.Background())
	if r.ag.Locked() {
		return // a sync error counted as revocation also drops the key
	}
	if !strings.Contains(errb.String(), "no access to its vault") {
		t.Fatalf("revoked key still loaded: %q", errb.String())
	}
}

func TestSSHLocalFiles(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.cli()
	a.initAccount("alice")
	a.must("", "ssh-key", "generate", "--title", "k")
	x := openTestDevice(t, a)
	// A stored settings file whose counter differs from its content, or that was tampered with.
	s := &agentSettings{V: sshFileV, Counter: 5}
	noErr(t, x.saveSSHFile(fileSSHAgent, 6, s))
	if _, err := x.settings(); err == nil {
		t.Fatal("counter mismatch accepted")
	}
	noErr(t, x.saveSSHFile(fileSSHLog, 6, &agentLog{V: sshFileV, Counter: 5}))
	if err := x.record(nil); err == nil {
		t.Fatal("log counter mismatch accepted")
	}
	b, err := x.h.files().Load(fileSSHAgent)
	noErr(t, err)
	b[len(b)-1] ^= 1
	noErr(t, x.h.files().Save(fileSSHAgent, b))
	if _, err := x.settings(); err == nil {
		t.Fatal("tampered file accepted")
	}
	noErr(t, x.h.files().Save(fileSSHAgent, make([]byte, maxSSHFile+1)))
	if _, err := x.settings(); err == nil {
		t.Fatal("oversized file accepted")
	}
	// A file sealed for another name does not open under this one.
	noErr(t, x.saveSSHFile(fileSSHLog, 1, &agentSettings{V: sshFileV, Counter: 1}))
	b, _ = x.h.files().Load(fileSSHLog)
	noErr(t, x.h.files().Save(fileSSHAgent, b))
	if _, err := x.settings(); err == nil {
		t.Fatal("file of another name accepted")
	}
	// The sealed content must decode.
	noErr(t, x.saveSSHFile(fileSSHAgent, 1, "text"))
	if _, err := x.settings(); err == nil {
		t.Fatal("content of another shape accepted")
	}
	noErr(t, x.saveSSHFile(fileSSHAgent, 1, &agentSettings{V: sshFileV, Counter: 1}))
	// Old log entries are dropped at the next write.
	noErr(t, x.h.files().Save(fileSSHLog, nil))
	noErr(t, x.saveSSHFile(fileSSHLog, 1, &agentLog{V: sshFileV, Counter: 1, Entries: []logEntry{
		{Time: uint64(x.e.now().Add(-91 * 24 * time.Hour).Unix()), Fingerprint: "old"},
		{Time: uint64(x.e.now().Add(-89 * 24 * time.Hour).Unix()), Fingerprint: "recent"}}}))
	noErr(t, x.record([]sshagent.Event{{Time: x.e.now(), Fingerprint: "new", Kind: crypto.SSHSignUserauth, User: "git"}}))
	l := &agentLog{}
	_, err = x.loadSSHFile(fileSSHLog, l)
	noErr(t, err)
	if len(l.Entries) != 2 || l.Entries[0].Fingerprint != "recent" || l.Entries[1].Fingerprint != "new" {
		t.Fatalf("log %+v", l.Entries)
	}
	if out := a.must("", "ssh-key", "log"); !strings.Contains(out, "login as git to -") || !strings.Contains(out, "refused ()") {
		t.Fatalf("log output %q", out)
	}
	// Storage failures.
	freshSweep(t, faultLoad, w, func(w *world) result { return w.of(a).run("", "ssh-key", "log") })
	freshSweep(t, faultSave, w, func(w *world) result {
		return w.of(a).run("", "ssh-key", "load", "k", "--no-confirm")
	})
}

func TestDescribePolicy(t *testing.T) {
	t.Parallel()
	if d := describePolicy(sshagent.Policy{Confirm: true, Restricted: true}); d != "confirmation per use, 0 allowed destinations" {
		t.Fatal(d)
	}
	if shellQuote("a'b") != `'a'\''b'` || orNone("x") != "x" {
		t.Fatal("quoting")
	}
}

// TestSSHAgentStartFaults: every failure while the agent starts (transport, storage, item reads, plaintexts
// outside the schema) ends with a message; a periodic sync runs while it serves.
func TestSSHAgentStartFaults(t *testing.T) {
	t.Parallel()
	base := newWorld(t)
	a := base.cli()
	a.initAccount("alice")
	a.must("", "ssh-key", "generate", "--title", "laptop")
	a.must("", "ssh-key", "load", "laptop", "--no-confirm")
	start := func(w *world) result {
		dir, err := os.MkdirTemp("", "sa")
		noErr(t, err)
		defer func() { _ = os.RemoveAll(dir) }()
		return w.of(a).run("", "ssh-agent", "--socket", filepath.Join(dir, "a.sock"), "--timeout", "1h", "--sync", "0")
	}
	for _, f := range []fault{faultCall, faultLoad, faultRead, faultAlien} {
		freshSweep(t, f, base, start)
	}
	freshSweep(t, faultSave, base, func(w *world) result { return w.of(a).run("", "ssh-key", "unload", "laptop") })

	ra := startAgent(t, a, map[string]string{"wake-once": "1"})
	if ids := ra.dial(t).identities(); len(ids) != 1 {
		t.Fatalf("identities %v", ids)
	}
	ra.stop()

	// A tampered settings file stops load, unload and the agent.
	noErr(t, os.WriteFile(filepath.Join(a.home, fileSSHAgent), []byte{0xa0}, 0o600))
	a.fail("does not open", "", "ssh-key", "load", "laptop")
	a.fail("does not open", "", "ssh-key", "unload", "laptop")
	a.fail("does not open", "", "ssh-agent", "--socket", filepath.Join(t.TempDir(), "a.sock"), "--sync", "0")
	a.fail("invalid usage", "", "ssh-key", "load", "--bogus")
}
