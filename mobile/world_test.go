package mobile

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/rpid"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/vaultapp"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// The test world: one memserver, a manual clock and the account's existing device ("laptop", a genesis device as
// the CLI creates it). No network: every transport is the in-process memserver. internal/vaultapp tests the logic
// with fault injection; these tests check the translation of the surface.

const (
	origin = "https://vault.example.org"
	handle = "alice"
)

type world struct {
	t      testing.TB
	ctx    context.Context
	clock  *fakeClock
	srv    *memserver.Server
	laptop *device
}

type device struct {
	w   *world
	d   *account.Device
	eng *sync.Engine
	// codes are the recovery codes of the account's first set.
	codes []string
}

func newWorld(t testing.TB) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), clock: &fakeClock{now: time.Unix(1_800_000_000, 0)}}
	w.srv = memserver.New(w.now)
	d, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{7}, 32),
		Storage: logs.StorageSoftware, Name: "laptop", Now: w.now})
	must(t, err)
	texts, codes, err := d.AddRecoveryCodes()
	must(t, err)
	eng, err := sync.Open(sync.Config{Transport: w.srv.Session(d.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: d, Holder: d.Authority(), Server: origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.now})
	must(t, err)
	must(t, eng.Publish(w.ctx, out))
	must(t, eng.Publish(w.ctx, codes))
	_, err = eng.LoadKeyring(w.ctx, d)
	must(t, err)
	w.srv.SetHandle(d.Log().Account(), handle)
	w.laptop = &device{w: w, d: d, eng: eng, codes: texts}
	return w
}

func (w *world) now() uint64 { return uint64(w.clock.Now().Unix()) }

func (o *device) personal() logs.ID {
	pv, _ := o.d.Log().PersonalVault()
	return pv
}

// put writes new items into the personal vault in one head.
func (o *device) put(ps ...*items.Plain) {
	o.w.t.Helper()
	o.putIn(o.personal(), ps...)
}

// putIn writes new items into vault v in one head.
func (o *device) putIn(v logs.ID, ps ...*items.Plain) {
	o.w.t.Helper()
	ids := make([]logs.ID, len(ps))
	for i := range ids {
		ids[i] = logs.NewID()
	}
	o.putIDs(v, ids, ps...)
}

// putIDs writes new items with the given ids into vault v in one head.
func (o *device) putIDs(v logs.ID, ids []logs.ID, ps ...*items.Plain) {
	t, ctx := o.w.t, o.w.ctx
	t.Helper()
	_, err := o.eng.SyncVault(ctx, v)
	must(t, err)
	pos, epoch := o.eng.Position(v)
	tk, err := o.eng.Keys().TK(items.ID(v), epoch)
	must(t, err)
	sealed := make([]*items.Sealed, 0, len(ps))
	for i, p := range ps {
		k := o.eng.VaultState(v).NextRevisionKey(items.ID(ids[i]))
		s, err := items.Seal(k, tk, o.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos,
			Author: o.eng.Author()}, p)
		must(t, err)
		sealed = append(sealed, s)
	}
	step, err := o.eng.NextHead(v, o.d.Identity(), sealed)
	must(t, err)
	_, err = o.eng.WriteHead(ctx, v, step, sealed)
	must(t, err)
}

func (o *device) approve(code string) error {
	if _, err := o.eng.SyncAccount(o.w.ctx); err != nil {
		return err
	}
	return o.eng.ApprovePairing(o.w.ctx, o.d, code, func(*account.PairingRequest) bool { return true })
}

// memNet is the connector over the memserver; down makes every call fail as unreachable; relay, when set, replaces
// the open agent requests the server lists (a server that chooses which envelope it lists, spec/23 AG-10).
// noWindow: no device of the account has "add device" open; otherwise the account's pairing window is opened right
// before the new device's request (05 PR-11), as that screen does.
type memNet struct {
	w        *world
	down     bool
	relay    func([]sync.AgentListing) []sync.AgentListing
	noWindow bool
	handles  map[string]logs.ID // other accounts at the server, by name
	// deletionErr is the server's answer to the deletion of the account.
	deletionErr error
	// appendErr is the server's answer to every new log entry.
	appendErr error
}

var errDown = errors.New("server down")

func (n *memNet) Anonymous(context.Context, string) (sync.Transport, error) {
	return windowed{Session: n.w.srv.Session(logs.ID{}), n: n}, nil
}

// windowed is the anonymous rendezvous transport of the new device.
type windowed struct {
	*memserver.Session
	n *memNet
}

func (a windowed) CreatePairing(ctx context.Context, pid, acct logs.ID, req []byte) ([]byte, error) {
	if !a.n.noWindow {
		if err := a.n.w.srv.Session(acct).OpenPairingWindow(ctx); err != nil {
			return nil, err
		}
	}
	return a.Session.CreatePairing(ctx, pid, acct, req)
}

func (n *memNet) SignIn(_ context.Context, _ string, acct, authority logs.ID, _ *crypto.AuthorityKeys) (vaultapp.Conn, error) {
	if n.down {
		return nil, errDown
	}
	return linkless{Session: n.w.srv.DeviceSession(acct, authority), n: n}, nil
}

// linkless is a device session with share and request links as the server reports them, and agent requests through the
// net's relay.
type linkless struct {
	*memserver.Session
	n *memNet
}

func (l linkless) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if l.n.appendErr != nil {
		return l.n.appendErr
	}
	return l.Session.AppendLog(ctx, id, e)
}

func (l linkless) ListAgentRequests(ctx context.Context) ([]sync.AgentListing, error) {
	list, err := l.Session.ListAgentRequests(ctx)
	if l.n.relay != nil {
		return l.n.relay(list), err
	}
	return list, err
}

func (l linkless) ListMachines(context.Context) ([]client.RegisteredMachine, error) {
	var out []client.RegisteredMachine
	for id, b := range l.Machines() {
		out = append(out, client.RegisteredMachine{Machine: id, Bundle: b})
	}
	return out, nil
}

func (linkless) GrantMachine(context.Context, logs.ID, logs.ID) error { return errDown }

func (linkless) ExportServerData(context.Context) ([]byte, error) { return []byte("{}"), nil }

func (l linkless) VaultAudit(ctx context.Context, v logs.ID, limit int) ([]client.AuditRecord, error) {
	recs, _, err := l.Session.VaultAudit(ctx, v, 0, limit)
	out := make([]client.AuditRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, client.AuditRecord{At: time.Unix(int64(r.At), 0), Account: r.Account, Machine: r.Machine,
			Kind: r.Kind, Object: r.Object})
	}
	return out, err
}

func (l linkless) ListShareLinks(ctx context.Context) ([]client.ShareLinkInfo, error) {
	list, err := l.Session.ListShareLinks(ctx)
	var out []client.ShareLinkInfo
	for _, s := range list {
		var views []time.Time
		for _, v := range s.Views {
			views = append(views, time.Unix(int64(v), 0))
		}
		out = append(out, client.ShareLinkInfo{ID: s.ID, Created: time.Unix(int64(s.Created), 0),
			Expires: time.Unix(int64(s.Expires), 0), MaxViews: uint32(s.MaxViews), Views: views, State: s.State,
			Email: s.Email, CodesSent: uint32(s.CodesSent), CodeFailures: uint32(s.CodeFailures)})
	}
	return out, err
}

func (l linkless) ListRequestLinks(ctx context.Context) ([]client.RequestLinkInfo, error) {
	list, err := l.Session.ListRequestLinks(ctx)
	var out []client.RequestLinkInfo
	for _, r := range list {
		out = append(out, client.RequestLinkInfo{ID: r.ID, Expires: time.Unix(int64(r.Expires), 0),
			MaxSubmissions: uint32(r.MaxSubmissions), Submissions: uint32(r.Submissions), Pending: uint32(r.Pending), State: r.State,
			Email: r.Email, CodesSent: uint32(r.CodesSent), CodeFailures: uint32(r.CodeFailures)})
	}
	return out, err
}

func (l linkless) RequestInbox(ctx context.Context, id logs.ID) ([]byte, []client.RequestSubmission, error) {
	state, subs, err := l.Session.RequestInbox(ctx, id)
	var out []client.RequestSubmission
	for _, s := range subs {
		out = append(out, client.RequestSubmission{Seq: uint32(s.Seq), Received: time.Unix(int64(s.Received), 0), Enc: s.Enc, Ct: s.Ct})
	}
	return state, out, err
}

func (l linkless) DeleteRequestSubmission(ctx context.Context, id logs.ID, seq uint32) error {
	return l.Session.DeleteRequestSubmission(ctx, id, int(seq))
}

func (linkless) RevokeCredential(context.Context, []byte) error { return errDown }
func (linkless) ListAuthorities(context.Context) (sync.Registrations, error) {
	return sync.Registrations{}, errDown
}
func (linkless) OpenMachineWindow(context.Context) error { return errDown }
func (linkless) ListMachineRequests(context.Context) ([]client.MachineRequest, error) {
	return nil, errDown
}
func (linkless) RegisterMachine(context.Context, logs.ID, *crypto.Bundle) error { return errDown }
func (linkless) CompleteMachineRequest(context.Context, logs.ID, []byte) error  { return errDown }
func (linkless) RevokeAuthority(context.Context, logs.ID) error                 { return nil }
func (l linkless) DeleteAccount(ctx context.Context, handle string) ([]client.DeletionBlocker, error) {
	if l.n.deletionErr != nil {
		return nil, l.n.deletionErr
	}
	bs, err := l.Session.DeleteAccount(ctx, handle)
	var out []client.DeletionBlocker
	for _, b := range bs {
		out = append(out, client.DeletionBlocker{Org: b.Org, ID: b.ID, Members: uint32(b.Members)})
	}
	if errors.Is(err, memserver.ErrBlocked) {
		err = client.ErrBlocked
	}
	return out, err
}

func (n *memNet) Resolve(_ context.Context, _, handle string) (logs.ID, error) {
	if id, ok := n.handles[handle]; ok {
		return id, nil
	}
	return n.w.laptop.d.Log().Account(), nil
}

func (n *memNet) CreateAccount(_ context.Context, _, _, handle string, genesis *logs.Entry,
	_ *crypto.AuthorityKeys) (vaultapp.Conn, error) {
	id := genesis.Log.ID
	n.handles = map[string]logs.ID{handle: id}
	n.w.srv.SetHandle(id, handle)
	return linkless{Session: n.w.srv.DeviceSession(id, logs.ID{}), n: n}, nil
}

func (n *memNet) RelyingParty(context.Context, string) (string, error) { return rpid.Default, nil }

// fakeClock fires timers when the test advances it; Sleep advances it and runs onSleep once.
type fakeClock struct {
	mu      stdsync.Mutex
	now     time.Time
	timers  []*fakeTimer
	onSleep func()
}

type fakeTimer struct {
	c    *fakeClock
	at   time.Time
	f    func()
	done bool
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) vaultapp.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	pending := !t.done
	t.done = true
	return pending
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	hook := c.onSleep
	c.onSleep = nil
	c.mu.Unlock()
	c.advance(d)
	if hook != nil {
		hook()
	}
	return ctx.Err()
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.done && !t.at.After(c.now) {
			t.done = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		t.f()
	}
}

// fakeKeys is the app's KeyStore: secrets in memory, errors on demand.
type fakeKeys struct {
	mu        stdsync.Mutex
	hardware  bool
	secrets   map[string][]byte
	loadErr   error
	createErr error
	deleteErr error
	short     bool
	loads     int
}

func newKeys() *fakeKeys { return &fakeKeys{secrets: map[string][]byte{}} }

func (k *fakeKeys) Kind() string   { return "android-keystore" }
func (k *fakeKeys) Hardware() bool { return k.hardware }

func (k *fakeKeys) Create(id string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.createErr != nil {
		return nil, k.createErr
	}
	s := bytes.Repeat([]byte{byte(len(k.secrets) + 1)}, 32)
	k.secrets[id] = s
	return bytes.Clone(s), nil
}

func (k *fakeKeys) Load(id string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.loads++
	if k.loadErr != nil {
		return nil, k.loadErr
	}
	s, ok := k.secrets[id]
	if !ok {
		return nil, errors.New(KeyStoreNotFound)
	}
	if k.short {
		return bytes.Clone(s[:16]), nil
	}
	return bytes.Clone(s), nil
}

func (k *fakeKeys) Delete(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.secrets, id)
	return k.deleteErr
}

type fakeClip struct {
	mu   stdsync.Mutex
	text string
}

func (c *fakeClip) SetSensitiveText(s string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.text = s
	return nil
}

func (c *fakeClip) GetText() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text, nil
}

func (c *fakeClip) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text
}

type fakeOpener struct{ opened []string }

func (o *fakeOpener) OpenURL(u string) error {
	o.opened = append(o.opened, u)
	return nil
}

type fakeListener struct {
	mu     stdsync.Mutex
	states []string
	synced chan string // the calls of Synced; nil: not recorded
}

func (l *fakeListener) Synced(code string) {
	if l.synced != nil {
		l.synced <- code
	}
}

func (l *fakeListener) LockChanged(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.states = append(l.states, s)
}

// phone is the mobile app under test with its fakes.
type phone struct {
	w    *world
	dir  string
	app  *App
	keys *fakeKeys
	clip *fakeClip
	urls *fakeOpener
	lock *fakeListener
	net  *memNet
}

func (w *world) phone() *phone {
	p := &phone{w: w, dir: filepath.Join(w.t.TempDir(), "files", "symbolon"), keys: newKeys(), clip: &fakeClip{},
		urls: &fakeOpener{}, lock: &fakeListener{}, net: &memNet{w: w}}
	app, err := open(p.dir, p.keys, p.clip, p.urls, p.lock, nil, p.net, w.clock)
	must(w.t, err)
	p.app = app
	return p
}

// pair pairs the phone with the laptop: start, the laptop approves while the phone waits, await.
func (p *phone) pair() {
	p.w.t.Helper()
	code, err := p.app.StartPairing(origin, handle, "Pixel")
	must(p.w.t, err)
	p.w.clock.mu.Lock()
	p.w.clock.onSleep = func() { must(p.w.t, p.w.laptop.approve(code)) }
	p.w.clock.mu.Unlock()
	must(p.w.t, p.app.AwaitPairing())
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantCode(t testing.TB, err error, code vaultapp.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("want %s, got no error", code)
	}
	if err.Error() != string(code) {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func login(title, url, user, password string) *items.Plain {
	return &items.Plain{Type: items.TypeLogin, Title: title, URLs: []string{url}, Fields: []items.Field{
		{Kind: items.KindUsername, Value: user}, {Kind: items.KindPassword, Value: password}}}
}
