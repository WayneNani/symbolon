package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const origin = "https://vault.example.org"

// world is one in-process memserver, a clock and the hooks the commands call while they wait.
type world struct {
	t        *testing.T
	clock    int64
	srv      *memserver.Server
	handles  map[string]logs.ID
	down     bool  // machine sessions are unreachable
	dialErr  error // machine sessions fail with this error
	anonErr  error // anonymous sessions fail with this error
	sleepErr error // waiting fails with this error (an interrupted wait)
	// recoveryTamper rewrites the recovery material the server hands out (a lying server)
	recoveryTamper func(*sync.RecoveryMaterial)
	asOf           int         // > 0: account sessions read the store as it was after this write (rollback)
	onSleep        func() bool // called by sleep; returns false to stop calling it
	revoked        []logs.ID
	execs          []execCall
	calls          int // transport calls of account sessions so far
	failAt         int // > 0: the failAt-th call fails with errInjected
	// storage operations of the data directories so far, and the one to fail (> 0); see storeSweep
	saves, saveFailAt, loads, loadFailAt int
	// machines: requests, registered bundles and TK envelopes (05 §10), as the server keeps them
	mreqs      map[logs.ID]*memRequest
	mbundles   map[logs.ID]*crypto.Bundle
	menvs      map[[2]logs.ID][]sync.Envelope
	mgrants    map[logs.ID][]logs.ID
	mreqTamper func([]byte) []byte                        // rewrites machine requests the admin lists (a lying server)
	logTamper  func(id logs.LogID, out [][]byte) [][]byte // rewrites logs account sessions read (a lying server)
	envFail    bool                                       // TK envelope uploads to member accounts fail
	appendFail logs.Kind                                  // appends to logs of this kind fail ("" none)
}

type memRequest struct {
	account       logs.ID
	request, poll []byte
	answer        []byte
}

var errInjected = errors.New("injected transport failure")

// hit counts one transport call and reports whether it is the one to fail.
func (w *world) hit() error {
	w.calls++
	if w.failAt > 0 && w.calls == w.failAt {
		return errInjected
	}
	return nil
}

type execCall struct {
	name    string
	args    []string
	environ []string
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, clock: 1_800_000_000, handles: map[string]logs.ID{}, mreqs: map[logs.ID]*memRequest{},
		mbundles: map[logs.ID]*crypto.Bundle{}, menvs: map[[2]logs.ID][]sync.Envelope{}, mgrants: map[logs.ID][]logs.ID{}}
	w.srv = memserver.New(func() uint64 { return uint64(w.clock) })
	return w
}

// memConnector is the Connector over the memserver.
type memConnector struct{ w *world }

type memConn struct {
	*memserver.Session
	w *world
}

func (c memConn) RevokeAuthority(_ context.Context, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	c.w.revoked = append(c.w.revoked, id)
	return nil
}

func (c memConn) GrantMachine(_ context.Context, vault, m logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	c.w.srv.SetRole(vault, m, memserver.RoleRead)
	c.w.mgrants[m] = append(c.w.mgrants[m], vault)
	return nil
}

func (c memConn) ListMachineRequests(context.Context) ([]client.MachineRequest, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	var out []client.MachineRequest
	for id, r := range c.w.mreqs {
		if r.account != c.Account() || r.answer != nil {
			continue
		}
		b := r.request
		if c.w.mreqTamper != nil {
			b = c.w.mreqTamper(b)
		}
		out = append(out, client.MachineRequest{Machine: id, Request: b})
	}
	return out, nil
}

func (c memConn) CompleteMachineRequest(_ context.Context, m logs.ID, response []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	r, ok := c.w.mreqs[m]
	if !ok {
		return sync.ErrNotFound
	}
	r.answer = response
	return nil
}

func (c memConn) RegisterMachine(_ context.Context, m logs.ID, b *crypto.Bundle) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	c.w.mbundles[m] = b
	return nil
}

func (c memConn) ListMachines(context.Context) ([]client.RegisteredMachine, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	var out []client.RegisteredMachine
	for id, b := range c.w.mbundles {
		out = append(out, client.RegisteredMachine{Machine: id, Bundle: b})
	}
	return out, nil
}

func (c memConn) PutMachineEnvelope(_ context.Context, vault, m logs.ID, seq uint64, env []byte) (uint64, error) {
	if err := c.w.hit(); err != nil {
		return 0, err
	}
	k := [2]logs.ID{vault, m}
	c.w.menvs[k] = append(c.w.menvs[k], sync.Envelope{ID: logs.NewID(), LogSeq: &seq, Payload: env})
	return uint64(len(c.w.menvs[k])), nil
}

func (c memConn) CreateShareLink(ctx context.Context, id logs.ID, meta, blob, verifier []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CreateShareLink(ctx, id, meta, blob, verifier)
}

func (c memConn) ListShareLinks(ctx context.Context) ([]client.ShareLinkInfo, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	list, err := c.Session.ListShareLinks(ctx)
	var out []client.ShareLinkInfo
	for _, l := range list {
		var views []time.Time
		for _, v := range l.Views {
			views = append(views, time.Unix(int64(v), 0))
		}
		out = append(out, client.ShareLinkInfo{ID: l.ID, Created: time.Unix(int64(l.Created), 0),
			Expires: time.Unix(int64(l.Expires), 0), MaxViews: uint32(l.MaxViews), Views: views, Failed: uint32(l.Failed),
			State: l.State})
	}
	return out, err
}

func (c memConn) RevokeShareLink(ctx context.Context, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.RevokeShareLink(ctx, id)
}

// memAnon is the anonymous transport with the machine rendezvous.
type memAnon struct {
	*memserver.Session
	w *world
}

func (a memAnon) CreateMachineRequest(_ context.Context, account, m logs.ID, request []byte) ([]byte, error) {
	poll := []byte(m.String())
	a.w.mreqs[m] = &memRequest{account: account, request: request, poll: poll}
	return poll, nil
}

func (a memAnon) TakeMachineResponse(_ context.Context, m logs.ID, poll []byte) (bool, []byte, error) {
	r, ok := a.w.mreqs[m]
	if !ok || !bytes.Equal(r.poll, poll) {
		return false, nil, sync.ErrNotFound
	}
	if r.answer == nil {
		return false, nil, nil
	}
	delete(a.w.mreqs, m)
	return true, r.answer, nil
}

// Anonymous transport calls of joining devices count as transport calls (fault sweeps); recoveryTamper rewrites
// the recovery material (a lying server).
func (a memAnon) FetchRecovery(ctx context.Context, handle string) (sync.RecoveryMaterial, error) {
	if err := a.w.hit(); err != nil {
		return sync.RecoveryMaterial{}, err
	}
	m, err := a.Session.FetchRecovery(ctx, handle)
	if err == nil && a.w.recoveryTamper != nil {
		a.w.recoveryTamper(&m)
	}
	return m, err
}

func (a memAnon) CreatePairing(ctx context.Context, pid, account logs.ID, req []byte) ([]byte, error) {
	if err := a.w.hit(); err != nil {
		return nil, err
	}
	return a.Session.CreatePairing(ctx, pid, account, req)
}

func (a memAnon) TakePairingResponse(ctx context.Context, pid logs.ID, poll []byte) (bool, []byte, error) {
	if err := a.w.hit(); err != nil {
		return false, nil, err
	}
	return a.Session.TakePairingResponse(ctx, pid, poll)
}

// memMachine is a machine session over the memserver.
type memMachine struct {
	*memserver.Session
	w  *world
	id logs.ID
}

func (m memMachine) Grants(context.Context) ([]logs.ID, error) { return m.w.mgrants[m.id], nil }

func (m memMachine) MachineEnvelopes(_ context.Context, vault logs.ID) ([]sync.Envelope, error) {
	return m.w.menvs[[2]logs.ID{vault, m.id}], nil
}

func (m memConnector) session(account logs.ID) memConn {
	s := m.w.srv.Session(account)
	if m.w.asOf > 0 {
		s = s.AsOf(m.w.asOf)
	}
	return memConn{Session: s, w: m.w}
}

func (m memConnector) Anonymous(context.Context, string) (Anon, error) {
	if m.w.anonErr != nil {
		return nil, m.w.anonErr
	}
	return memAnon{Session: m.w.srv.Session(logs.ID{}), w: m.w}, nil
}

func (m memConnector) SignIn(_ context.Context, _ string, account, _ logs.ID, _ *crypto.AuthorityKeys) (Conn, error) {
	if err := m.w.hit(); err != nil {
		return nil, err
	}
	return m.session(account), nil
}

func (m memConnector) CreateAccount(_ context.Context, _, _, handle string, genesis *logs.Entry,
	_ *crypto.AuthorityKeys) (Conn, error) {
	if err := m.w.hit(); err != nil {
		return nil, err
	}
	acct := genesis.Log.ID
	m.w.handles[handle] = acct
	m.w.srv.SetHandle(acct, handle)
	return m.session(acct), nil
}

func (m memConnector) Resolve(_ context.Context, _, handle string) (logs.ID, error) {
	if err := m.w.hit(); err != nil {
		return logs.ID{}, err
	}
	id, ok := m.w.handles[handle]
	if !ok {
		return logs.ID{}, sync.ErrNotFound
	}
	return id, nil
}

func (m memConnector) DialMachine(_ context.Context, _ string, _ logs.ID, id *machine.Identity) (MachineConn, error) {
	if m.w.down {
		return nil, fmt.Errorf("%w: connection refused", machine.ErrUnreachable)
	}
	if m.w.dialErr != nil {
		return nil, m.w.dialErr
	}
	if _, registered := m.w.mbundles[id.ID()]; !registered {
		return nil, client.ErrUnauthenticated
	}
	return memMachine{Session: m.w.srv.Session(id.ID()), w: m.w, id: id.ID()}, nil
}

// cli is one local installation (data directory) driven by in-process command runs.
type cli struct {
	w    *world
	home string
	out  *bytes.Buffer // stdout of the running command (readable from hooks)
}

func (w *world) cli() *cli { return &cli{w: w, home: w.t.TempDir()} }

// result is the outcome of one command run.
type result struct {
	out, err string
	code     int
}

// run runs one command with the given stdin.
func (c *cli) run(stdin string, args ...string) result {
	c.w.t.Helper()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c.out = out
	e := c.env(stdin, out, errb)
	code := run(context.Background(), args, e)
	return result{out: out.String(), err: errb.String(), code: code}
}

// env returns the environment of one command run of this installation.
func (c *cli) env(stdin string, out, errb *bytes.Buffer) *env {
	vars := map[string]string{"SYMBOLON_HOME": c.home, "PATH": "/usr/bin:/bin"}
	return &env{stdin: strings.NewReader(stdin), stdout: out, stderr: errb,
		getenv: func(k string) string { return vars[k] },
		now:    func() time.Time { return time.Unix(c.w.clock, 0) },
		sleep: func(context.Context, time.Duration) error {
			if c.w.sleepErr != nil {
				return c.w.sleepErr // the wait was interrupted (Ctrl-C)
			}
			c.w.clock += 2
			if c.w.onSleep != nil && !c.w.onSleep() {
				c.w.onSleep = nil
			}
			return nil
		},
		net:    memConnector{c.w},
		hidden: func(e *env, prompt string) (string, error) { return readLine(e.reader()) },
		exec: func(_ context.Context, _ *env, name string, args, environ []string) (int, error) {
			c.w.execs = append(c.w.execs, execCall{name, args, environ})
			if name == "fail" {
				return 3, nil
			}
			if name == "missing" {
				return 127, errors.New("exec: \"missing\": executable file not found")
			}
			return 0, nil
		},
		environ: func() []string { return []string{"HOME=/home/test", "PAYMENT_API_KEY=outer"} },
		store:   c.w.store,
	}
}

var errDisk = errors.New("injected storage failure")

// faultStore is a FileStore whose saves and loads fail when the world says so.
type faultStore struct {
	sync.FileStore
	w *world
}

func (w *world) store(dir string) sync.Store { return faultStore{sync.FileStore{Dir: dir}, w} }

func (f faultStore) Save(name string, data []byte) error {
	f.w.saves++
	if f.w.saveFailAt > 0 && f.w.saves == f.w.saveFailAt {
		return errDisk
	}
	return f.FileStore.Save(name, data)
}

func (f faultStore) Load(name string) ([]byte, error) {
	f.w.loads++
	if f.w.loadFailAt > 0 && f.w.loads == f.w.loadFailAt {
		return nil, errDisk
	}
	return f.FileStore.Load(name)
}

// storeSweep is the storage counterpart of sweep: it runs fn once to count the saves (loads with load set) of the
// data directories, then once per operation with that one failing. Every run must end with success or an error
// message, never a panic.
func (w *world) storeSweep(load bool, fn func() result) {
	w.t.Helper()
	count, failAt := &w.saves, &w.saveFailAt
	if load {
		count, failAt = &w.loads, &w.loadFailAt
	}
	*count, *failAt = 0, 0
	if r := fn(); r.code != 0 {
		w.t.Fatalf("store sweep: the reference run failed: %s", r.err)
	}
	total := *count
	for n := 1; n <= total; n++ {
		*count, *failAt = 0, n
		r := fn()
		if r.code != 0 && r.err == "" {
			w.t.Fatalf("store sweep, operation %d: failed without a message", n)
		}
	}
	*count, *failAt = 0, 0
}

// must runs a command that must succeed.
func (c *cli) must(stdin string, args ...string) string {
	c.w.t.Helper()
	r := c.run(stdin, args...)
	if r.code != 0 {
		c.w.t.Fatalf("symbolon %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.out, r.err)
	}
	return r.out
}

// fail runs a command that must fail with stderr containing want.
func (c *cli) fail(want, stdin string, args ...string) result {
	c.w.t.Helper()
	r := c.run(stdin, args...)
	if r.code == 0 {
		c.w.t.Fatalf("symbolon %s: succeeded, want failure %q\nstdout: %s", strings.Join(args, " "), want, r.out)
	}
	if !strings.Contains(r.err, want) {
		c.w.t.Fatalf("symbolon %s: stderr %q does not contain %q", strings.Join(args, " "), r.err, want)
	}
	return r
}

var codeLine = regexp.MustCompile(`(?m)^\s+\d\. (\S+)$`)

// initAccount runs `symbolon init` and returns the printed recovery codes.
func (c *cli) initAccount(handle string) []string {
	c.w.t.Helper()
	// The first typed-back code is wrong, the second is right.
	out := c.runInit(handle)
	var codes []string
	for _, m := range codeLine.FindAllStringSubmatch(out, -1) {
		codes = append(codes, m[1])
	}
	if len(codes) != 8 {
		c.w.t.Fatalf("init printed %d codes:\n%s", len(codes), out)
	}
	return codes
}

func (c *cli) runInit(handle string) string {
	c.w.t.Helper()
	r := c.tryInit(handle)
	if r.code != 0 {
		c.w.t.Fatalf("init: exit %d\n%s\n%s", r.code, r.out, r.err)
	}
	return r.out
}

func (c *cli) tryInit(handle string) result {
	// Recovery codes are random; type back a malformed one first, then read the real one from the output
	// through a stdin reader that is filled lazily.
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c.out = out
	in := &lazyStdin{lines: []string{"invite-123", "not-a-code"}, out: out}
	vars := map[string]string{"SYMBOLON_HOME": c.home}
	e := &env{stdin: in, stdout: out, stderr: errb, getenv: func(k string) string { return vars[k] },
		now: func() time.Time { return time.Unix(c.w.clock, 0) }, net: memConnector{c.w},
		hidden: func(e *env, prompt string) (string, error) { return readLine(e.reader()) }, store: c.w.store}
	code := run(context.Background(), []string{"init", "--server", origin, "--handle", handle, "--name", "laptop"}, e)
	return result{out: out.String(), err: errb.String(), code: code}
}

// lazyStdin serves fixed lines, then the first recovery code found in out.
type lazyStdin struct {
	lines []string
	out   *bytes.Buffer
	buf   []byte
}

func (l *lazyStdin) Read(p []byte) (int, error) {
	if len(l.buf) == 0 {
		switch {
		case len(l.lines) > 0:
			l.buf = []byte(l.lines[0] + "\n")
			l.lines = l.lines[1:]
		default:
			m := codeLine.FindStringSubmatch(l.out.String())
			if m == nil {
				return 0, errors.New("no code printed")
			}
			l.buf = []byte(m[1] + "\n")
			l.lines = nil
			l.out = &bytes.Buffer{} // only once
		}
	}
	n := copy(p, l.buf[:1]) // one byte at a time keeps bufio from reading ahead
	l.buf = l.buf[n:]
	return n, nil
}

// statusField returns the value of a "Key: value" line of `symbolon status`.
func statusField(out, key string) string {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// lastCode returns the value after "label: " in out.
func lastCode(out, label string) string {
	m := regexp.MustCompile(regexp.QuoteMeta(label)+`:\s+(\S+)`).FindAllStringSubmatch(out, -1)
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1][1]
}

// Transport methods of memConn with fault injection.

func (c memConn) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	out, err := c.Session.GetLog(ctx, id, from)
	if err != nil || c.w.logTamper == nil {
		return out, err
	}
	return c.w.logTamper(id, out), nil
}

func (c memConn) PutVaultEnvelope(ctx context.Context, v, account logs.ID, seq uint64, payload []byte) (uint64, error) {
	if err := c.w.hit(); err != nil {
		return 0, err
	}
	if c.w.envFail {
		return 0, errInjected
	}
	return c.Session.PutVaultEnvelope(ctx, v, account, seq, payload)
}

func (c memConn) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	if id.Kind == c.w.appendFail {
		return errInjected
	}
	return c.Session.AppendLog(ctx, id, e)
}

func (c memConn) CreateVault(ctx context.Context, v logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CreateVault(ctx, v)
}

func (c memConn) GetHeads(ctx context.Context, v logs.ID, from uint64) ([][]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetHeads(ctx, v, from)
}

func (c memConn) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutHead(ctx, v, h)
}

func (c memConn) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetBlobs(ctx, v, refs)
}

func (c memConn) PutBlob(ctx context.Context, v logs.ID, b sync.BlobData) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutBlob(ctx, v, b)
}

func (c memConn) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	if err := c.w.hit(); err != nil {
		return 0, err
	}
	return c.Session.PutEnvelope(ctx, e)
}

func (c memConn) GetEnvelopes(ctx context.Context, r []byte, after uint64) ([]sync.Envelope, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetEnvelopes(ctx, r, after)
}

func (c memConn) CreatePairing(ctx context.Context, pid, account logs.ID, req []byte) ([]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.CreatePairing(ctx, pid, account, req)
}

func (c memConn) GetPairingRequest(ctx context.Context, pid logs.ID) ([]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetPairingRequest(ctx, pid)
}

func (c memConn) CompletePairing(ctx context.Context, pid logs.ID, resp []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CompletePairing(ctx, pid, resp)
}

func (c memConn) TakePairingResponse(ctx context.Context, pid logs.ID, poll []byte) (bool, []byte, error) {
	if err := c.w.hit(); err != nil {
		return false, nil, err
	}
	return c.Session.TakePairingResponse(ctx, pid, poll)
}

func (c memConn) CreateConfirmation(ctx context.Context, cid logs.ID, req []byte) ([]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.CreateConfirmation(ctx, cid, req)
}

func (c memConn) GetConfirmationRequest(ctx context.Context, cid logs.ID) ([]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetConfirmationRequest(ctx, cid)
}

func (c memConn) CompleteConfirmation(ctx context.Context, cid logs.ID, resp []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CompleteConfirmation(ctx, cid, resp)
}

func (c memConn) TakeConfirmationResponse(ctx context.Context, cid logs.ID, poll []byte) (bool, []byte, error) {
	if err := c.w.hit(); err != nil {
		return false, nil, err
	}
	return c.Session.TakeConfirmationResponse(ctx, cid, poll)
}

func (c memConn) PutGossip(ctx context.Context, rec []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutGossip(ctx, rec)
}

func (c memConn) GetGossip(ctx context.Context) ([][]byte, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetGossip(ctx)
}

// sweep runs fn once to count its transport calls, then once per call with that call failing. Every run must end
// with success or an error message, never a panic; the state may drift between runs like after real outages.
func (w *world) sweep(fn func() result) {
	w.t.Helper()
	w.calls, w.failAt = 0, 0
	r := fn()
	if r.code != 0 {
		w.t.Fatalf("sweep: the reference run failed: %s", r.err)
	}
	total := w.calls
	for n := 1; n <= total; n++ {
		w.calls, w.failAt = 0, n
		r := fn()
		if r.code != 0 && r.err == "" {
			w.t.Fatalf("sweep, call %d: failed without a message", n)
		}
		if r.code != 0 && w.calls < n { // a failure before the injected one: state left by an earlier run
			w.t.Errorf("sweep, call %d: the run failed after %d calls, before the injected failure: %s", n, w.calls, r.err)
		}
	}
	w.calls, w.failAt = 0, 0
}

// quiet runs setup steps without fault injection and without counting their calls.
func (w *world) quiet(fn func()) {
	calls, failAt, saves, saveFailAt, loads, loadFailAt := w.calls, w.failAt, w.saves, w.saveFailAt, w.loads, w.loadFailAt
	w.failAt, w.saveFailAt, w.loadFailAt = 0, 0, 0
	fn()
	w.calls, w.failAt, w.saves, w.saveFailAt, w.loads, w.loadFailAt = calls, failAt, saves, saveFailAt, loads, loadFailAt
}
