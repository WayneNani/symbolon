package vaultapp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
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
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const (
	origin = "https://vault.example.org"
	handle = "alice"
)

var errInjected = errors.New("injected failure")

// world is one memserver, a fake clock and the account's existing device ("phone", a genesis device as the CLI
// creates it). No network: every transport is the in-process memserver.
type world struct {
	t     *testing.T
	ctx   context.Context
	clock *fakeClock
	srv   *memserver.Server
	phone *other
	net   *memNet
	rpid  string // the RP ID of a newly opened other device's state (sync.Config.RPID)
}

// other is a device of the account outside the app (the CLI or a phone).
type other struct {
	w     *world
	d     *account.Device
	eng   *sync.Engine
	codes []string // the recovery codes of the account's first set
	store *sync.MemStore
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), clock: newFakeClock()}
	w.srv = memserver.New(func() uint64 { return uint64(w.clock.Now().Unix()) })
	w.net = &memNet{w: w, handles: map[string]logs.ID{}}
	w.phone = w.account(handle, "phone")
	return w
}

// account creates an account with recovery codes on its first device, as the CLI's init does.
func (w *world) account(h, device string) *other {
	w.t.Helper()
	d, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{7}, 32),
		Storage: logs.StorageSoftware, Name: device, Now: w.now})
	must(w.t, err)
	texts, codes, err := d.AddRecoveryCodes()
	must(w.t, err)
	o := &other{w: w, d: d, codes: texts}
	o.open()
	must(w.t, o.eng.Publish(w.ctx, out))
	must(w.t, o.eng.Publish(w.ctx, codes))
	_, err = o.eng.LoadKeyring(w.ctx, d)
	must(w.t, err)
	w.net.handles[h] = d.Log().Account()
	w.srv.SetHandle(d.Log().Account(), h)
	return o
}

func (o *other) acct() logs.ID { return o.d.Log().Account() }

func (w *world) now() uint64 { return uint64(w.clock.Now().Unix()) }

func (o *other) open() {
	o.w.t.Helper()
	o.store = sync.NewMemStore()
	o.connect()
}

// connect opens the device's engine on its state and the server of now.
func (o *other) connect() {
	o.w.t.Helper()
	e, err := sync.Open(sync.Config{Transport: o.w.srv.Session(o.d.Log().Account()), Store: o.store,
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: o.d, Holder: o.d.Authority(), Server: origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: o.w.now, RPID: o.w.rpid})
	must(o.w.t, err)
	o.eng = e
}

func (o *other) personal() logs.ID {
	pv, _ := o.d.Log().PersonalVault()
	return pv
}

// put writes an item revision into a vault of the account, as the other device.
func (o *other) put(vault, item logs.ID, p *items.Plain) {
	o.w.t.Helper()
	ctx := o.w.ctx
	_, err := o.eng.SyncVault(ctx, vault)
	must(o.w.t, err)
	k := o.eng.VaultState(vault).NextRevisionKey(items.ID(item))
	if k.Rev() > 0 {
		cur, err := o.eng.Open(vault, item)
		must(o.w.t, err)
		cp, err := cur.Plain()
		must(o.w.t, err)
		if len(cp.Attachments) > 0 {
			p.Attachments, err = k.CarryAttachments(cur, cp.Attachments)
			must(o.w.t, err)
		}
	}
	pos, epoch := o.eng.Position(vault)
	tk, err := o.eng.Keys().TK(items.ID(vault), epoch)
	must(o.w.t, err)
	s, err := items.Seal(k, tk, o.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: o.eng.Author()}, p)
	must(o.w.t, err)
	step, err := o.eng.NextHead(vault, o.d.Identity(), []*items.Sealed{s})
	must(o.w.t, err)
	_, err = o.eng.WriteHead(ctx, vault, step, []*items.Sealed{s})
	must(o.w.t, err)
}

// approve approves the pairing code on the other device (05 §3 steps 3–4).
func (o *other) approve(code string) error {
	_, err := o.eng.SyncAccount(o.w.ctx)
	if err != nil {
		return err
	}
	return o.eng.ApprovePairing(o.w.ctx, o.d, code, func(*account.PairingRequest) bool { return true })
}

// memNet is the Connector over the memserver; its fields inject failures.
type memNet struct {
	ahead                          ahead                   // what was asked ahead of a sync (04 SY-11)
	window                         bool                    // the machine window was opened
	asking                         []client.MachineRequest // the machines that wait
	reads                          []client.AuditRecord    // what VaultAudit answers; nil: what the server recorded
	w                              *world
	handles                        map[string]logs.ID
	resolveErr, anonErr, signInErr error
	failAt, calls                  int // > 0: the failAt-th transport call of account sessions fails
	hide                           []logs.ID
	fewVault                       logs.ID // its last fewHeads heads are withheld
	fewHeads                       int
	listErr                        error
	onPutHead                      func() // runs before a head is stored (a concurrent writer)
	asOf                           int    // > 0: sessions read the server as it was after this write (a rollback)
	down                           error  // every counted call fails with it (server unreachable)
	// logTamper rewrites the logs sessions read (a lying server); onGossip runs before gossip is read and may fail
	// it; notReady makes the rendezvous answer "not ready" forever.
	logTamper func([][]byte) [][]byte
	onGossip  func() error
	notReady  bool
	// noWindow: no device of the account has "add device" open. Otherwise the account's pairing window is opened
	// right before the new device's request (05 PR-11), as the other device's "add device" does; the window rule
	// itself is the memserver's and the harness's (TestRule_PR11_PairingWindow).
	noWindow bool
	// relayTamper rewrites the proposals the relay lists (a lying server, 13 QR-8).
	relayTamper func([]sync.RelayedProposal) []sync.RelayedProposal
	// relayErr fails the relay listing, inviteErr creating and listing invitations.
	relayErr, inviteErr error
	// stateTamper and subsTamper rewrite a request's state and its submissions (a lying server, 18 §6).
	stateTamper func([]byte) []byte
	// deleteErr fails the deletion of request submissions; revokeErr the revocation of authorities.
	deleteErr, revokeErr error
	revoked              []logs.ID
	revokedCreds         [][]byte
	// registrations rewrites what the server lists as registered (05 RV-8); vetoErr fails the veto of an emergency
	// request and emergencyErr the listing.
	registrations         func(sync.Registrations) (sync.Registrations, error)
	vetoErr, emergencyErr error
	setupErr              error // fails the upload of an emergency setup
	sharesCut             bool  // the list of emergency shares is incomplete
	emergencies           func(sync.EmergencyRequestList) sync.EmergencyRequestList
	// deletionErr refuses the deletion of the account.
	deletionErr error
	// onRevoke runs after an authority was revoked (the server goes down right after, say).
	onRevoke func()
	// onAnonymous runs before the server answers without a session.
	onAnonymous func()
	// onSignIn runs before a sign-in and may fail it.
	onSignIn func(ctx context.Context) error
	// createErr fails CreateAccount; rpID is the RP ID the server reports ("" the default), rpErr fails asking for it.
	createErr, rpErr error
	rpID             string
	// wa is the server's side of the passkey registration (keyauthority_test.go); wl hooks its sign-in
	// (signinkeys_test.go).
	wa fakeWebAuthn
	wl loginHooks
	// recoveryTamper rewrites the recovery material the server serves (a lying server, 05 §4).
	recoveryTamper func(*sync.RecoveryMaterial)
	// appendFailAt > 0 fails the appendFailAt-th log append from now on (appends counts them).
	appendFailAt, appends int
	// onAppend runs once before a log append (another device is faster, say).
	onAppend func()
	// dropAppends: log appends are acknowledged and not kept (04 SY-9).
	dropAppends bool
	// hideLog makes the server refuse the account log of this account.
	hideLog logs.ID
	// noLogs are vaults whose log cannot be fetched; noHeads is a vault that takes no head.
	noLogs   []logs.ID
	purgeErr error // answers every PurgeItem
	noHeads  logs.ID
	// headLost is what the app sees of a head that the server took.
	headLost error
	// orgRoleErr fails every change of a server-side role in an org, after the entry it follows (05 SH-9); vaultRoleErr
	// fails those in a vault from the next log append on.
	orgRoleErr, vaultRoleErr error
	roleErrFrom              int
	// idpCalls are the changes of the IdP mirror: "link <vault>", "set" and "clear" (24 IP-15). resetErr fails ResetIdPSubject.
	idpCalls []string
	resetErr error
	// accessErr fails the listing of access requests; treeTamper rewrites the tree head (a lying server, spec/20).
	accessErr  error
	treeTamper func(tlog.Served) tlog.Served
	subsTamper func([]client.RequestSubmission) []client.RequestSubmission
}

func (n *memNet) Anonymous(context.Context, string) (sync.Transport, error) {
	if n.onAnonymous != nil {
		n.onAnonymous()
	}
	if n.anonErr != nil {
		return nil, n.anonErr
	}
	return &memAnon{Session: n.w.srv.Session(logs.ID{}), n: n}, nil
}

// memAnon is the anonymous rendezvous transport; its calls count like those of sessions.
type memAnon struct {
	*memserver.Session
	n *memNet
}

func (a *memAnon) CreatePairing(ctx context.Context, pid, acct logs.ID, req []byte) ([]byte, error) {
	if err := (&memConn{n: a.n}).hit(); err != nil {
		return nil, err
	}
	if !a.n.noWindow {
		if err := a.n.w.srv.Session(acct).OpenPairingWindow(ctx); err != nil {
			return nil, err
		}
	}
	return a.Session.CreatePairing(ctx, pid, acct, req)
}

func (a *memAnon) FetchRecovery(ctx context.Context, h string) (sync.RecoveryMaterial, error) {
	m, err := a.Session.FetchRecovery(ctx, h)
	if err == nil && a.n.recoveryTamper != nil {
		a.n.recoveryTamper(&m)
	}
	return m, err
}

func (a *memAnon) TakePairingResponse(ctx context.Context, pid logs.ID, poll []byte) (bool, []byte, error) {
	if err := (&memConn{n: a.n}).hit(); err != nil {
		return false, nil, err
	}
	if a.n.notReady {
		return false, nil, nil
	}
	return a.Session.TakePairingResponse(ctx, pid, poll)
}

func (n *memNet) SignIn(ctx context.Context, _ string, acct, authority logs.ID, _ *crypto.AuthorityKeys) (Conn, error) {
	if n.onSignIn != nil {
		if err := n.onSignIn(ctx); err != nil {
			return nil, err
		}
	}
	if n.signInErr != nil {
		return nil, n.signInErr
	}
	sess := n.w.srv.DeviceSession(acct, authority)
	if n.asOf > 0 {
		sess = sess.AsOf(n.asOf)
	}
	return &memConn{Session: sess, n: n}, nil
}

func (n *memNet) CreateAccount(_ context.Context, _, _, h string, genesis *logs.Entry,
	_ *crypto.AuthorityKeys) (Conn, error) {
	if n.createErr != nil {
		return nil, n.createErr
	}
	acct := genesis.Log.ID
	n.handles[h] = acct
	n.w.srv.SetHandle(acct, h)
	return &memConn{Session: n.w.srv.DeviceSession(acct, logs.ID{}), n: n}, nil
}

func (n *memNet) RelyingParty(context.Context, string) (string, error) {
	if n.rpErr != nil {
		return "", n.rpErr
	}
	if n.rpID == "" {
		return rpid.Default, nil
	}
	return n.rpID, nil
}

func (n *memNet) Resolve(_ context.Context, _, h string) (logs.ID, error) {
	if n.resolveErr != nil {
		return logs.ID{}, n.resolveErr
	}
	id, ok := n.handles[h]
	if !ok {
		return logs.ID{}, sync.ErrNotFound
	}
	return id, nil
}

// memConn counts transport calls so that a test can fail the n-th one.
type memConn struct {
	*memserver.Session
	n *memNet
}

func (c *memConn) hit() error {
	if c.n.down != nil {
		return c.n.down
	}
	c.n.calls++
	if c.n.failAt > 0 && c.n.calls == c.n.failAt {
		return errInjected
	}
	return nil
}

// ahead counts the syncs that asked ahead and have not ended, and all of them; err refuses them.
type ahead struct {
	open, all int
	err       error
}

func (c *memConn) Ahead(context.Context, func(context.Context)) (func(), error) {
	a := &c.n.ahead
	if a.err != nil {
		return nil, a.err
	}
	a.open, a.all = a.open+1, a.all+1
	return func() { a.open-- }, nil
}

func (c *memConn) ListMachines(context.Context) ([]client.RegisteredMachine, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	var out []client.RegisteredMachine
	for id, b := range c.Machines() {
		out = append(out, client.RegisteredMachine{Machine: id, Bundle: b})
	}
	return out, nil
}

func (c *memConn) OpenMachineWindow(context.Context) error {
	err := c.hit()
	c.n.window = c.n.window || err == nil
	return err
}

func (c *memConn) ListMachineRequests(context.Context) ([]client.MachineRequest, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return c.n.asking, nil
}

func (c *memConn) RegisterMachine(_ context.Context, m logs.ID, b *crypto.Bundle) error {
	if err := c.hit(); err != nil {
		return err
	}
	c.n.w.srv.RegisterAgent(m, c.Account(), b)
	return nil
}

func (c *memConn) GrantMachine(_ context.Context, vault, m logs.ID) error {
	if err := c.hit(); err != nil {
		return err
	}
	c.n.w.srv.SetRole(vault, m, memserver.RoleRead)
	return nil
}

func (c *memConn) CompleteMachineRequest(_ context.Context, m logs.ID, _ []byte) error {
	if err := c.hit(); err != nil {
		return err
	}
	c.n.asking = slices.DeleteFunc(c.n.asking, func(r client.MachineRequest) bool { return r.Machine == m })
	return nil
}

func (c *memConn) ExportServerData(context.Context) ([]byte, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return []byte(`{"format":"symbolon-server-export"}`), nil
}

func (c *memConn) VaultAudit(ctx context.Context, v logs.ID, limit int) ([]client.AuditRecord, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if c.n.reads != nil {
		return c.n.reads, nil
	}
	recs, _, err := c.Session.VaultAudit(ctx, v, 0, limit)
	out := make([]client.AuditRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, client.AuditRecord{Cursor: r.Cursor, At: time.Unix(int64(r.At), 0), Account: r.Account,
			Machine: r.Machine, Kind: r.Kind, Object: r.Object, Number: &r.Number})
	}
	return out, err
}

func (c *memConn) RevokeMachine(ctx context.Context, id logs.ID) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.RevokeMachine(ctx, id)
}

func (c *memConn) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if slices.Contains(c.n.noLogs, id.ID) {
		return nil, errInjected
	}
	if id.ID == c.n.hideLog {
		return nil, sync.ErrNotFound
	}
	raw, err := c.Session.GetLog(ctx, id, from)
	if c.n.logTamper != nil {
		raw = c.n.logTamper(raw)
	}
	return raw, err
}

func (c *memConn) CreateConfirmation(ctx context.Context, cid logs.ID, req []byte) ([]byte, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return c.Session.CreateConfirmation(ctx, cid, req)
}

func (c *memConn) TakeConfirmationResponse(ctx context.Context, cid logs.ID, poll []byte) (bool, []byte, error) {
	if c.n.notReady {
		return false, nil, nil
	}
	return c.Session.TakeConfirmationResponse(ctx, cid, poll)
}

func (c *memConn) PushConfig(ctx context.Context) (sync.PushConfig, error) {
	if err := c.hit(); err != nil {
		return sync.PushConfig{}, err
	}
	return c.Session.PushConfig(ctx)
}

func (c *memConn) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	if err := c.hit(); err != nil {
		return sync.HeadPage{}, err
	}
	p, err := c.Session.GetHeads(ctx, v, from)
	if c.n.fewHeads > 0 && v == c.n.fewVault {
		p.Records = p.Records[:max(len(p.Records)-c.n.fewHeads, 0)]
	}
	return p, err
}

func (c *memConn) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if slices.Contains(c.n.hide, v) {
		return nil, nil // the server withholds the blobs of this vault
	}
	return c.Session.GetBlobs(ctx, v, refs)
}

func (c *memConn) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	if err := c.hit(); err != nil {
		return err
	}
	if v == c.n.noHeads {
		return errInjected
	}
	if c.n.onPutHead != nil {
		c.n.onPutHead()
	}
	if err := c.Session.PutHead(ctx, v, h); err != nil {
		return err
	}
	return c.n.headLost
}

func (c *memConn) PutBlobs(ctx context.Context, v logs.ID, b ...sync.BlobData) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.PutBlobs(ctx, v, b...)
}

func (c *memConn) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if err := c.hit(); err != nil {
		return err
	}
	if f := c.n.onAppend; f != nil {
		c.n.onAppend = nil
		f()
	}
	c.n.appends++
	if c.n.appends == c.n.appendFailAt {
		return errInjected
	}
	if c.n.dropAppends {
		return nil
	}
	err := c.Session.AppendLog(ctx, id, e)
	if errors.Is(err, sync.ErrConflict) { // as core/client: an identical entry at the position is no conflict
		if stored, gerr := c.Session.GetLog(ctx, id, e.Seq); gerr == nil && len(stored) > 0 && bytes.Equal(stored[0], e.Bytes) {
			return nil
		}
	}
	return err
}

func (c *memConn) GetEnvelopes(ctx context.Context, r []byte, after uint64) ([]sync.Envelope, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetEnvelopes(ctx, r, after)
}

func (c *memConn) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetVaultEnvelopes(ctx, v, after)
}

func (c *memConn) GetGossip(ctx context.Context) ([][]byte, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if c.n.onGossip != nil {
		if err := c.n.onGossip(); err != nil {
			return nil, err
		}
	}
	return c.Session.GetGossip(ctx)
}

func (c *memConn) PutGossip(ctx context.Context, r []byte) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.PutGossip(ctx, r)
}

func (c *memConn) PutChunk(ctx context.Context, v, item, att logs.ID, i uint64, chunk []byte) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.PutChunk(ctx, v, item, att, i, chunk)
}

func (c *memConn) CommitAttachment(ctx context.Context, v, att logs.ID, n uint64) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.CommitAttachment(ctx, v, att, n)
}

func (c *memConn) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if c.n.listErr != nil {
		return nil, c.n.listErr
	}
	return c.Session.ListVaults(ctx)
}

func (c *memConn) PurgeItem(ctx context.Context, v, item logs.ID, rev uint64) error {
	if err := c.hit(); err != nil {
		return err
	}
	if c.n.purgeErr != nil {
		return c.n.purgeErr
	}
	return c.Session.PurgeItem(ctx, v, item, rev)
}

func (c *memConn) GetChunk(ctx context.Context, v, att logs.ID, index uint64) ([]byte, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetChunk(ctx, v, att, index)
}

// fakeClock is a manual clock: timers fire when the test advances it; Sleep advances it and runs onSleep (the
// other device acting while the app waits).
type fakeClock struct {
	mu      stdsync.Mutex
	now     time.Time
	timers  []*fakeTimer
	onSleep func()
	sleeps  int
}

type fakeTimer struct {
	c       *fakeClock
	at      time.Time
	f       func()
	stopped bool
	fired   bool
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	pending := !t.stopped && !t.fired
	t.stopped = true
	return pending
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps++
	hook := c.onSleep
	c.mu.Unlock()
	c.advance(d)
	if hook != nil {
		hook()
	}
	return ctx.Err()
}

// advance moves the clock and fires the due timers in order, outside the clock's lock.
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		t.f()
	}
}

// fakeClipboard is the system clipboard.
type fakeClipboard struct {
	mu      stdsync.Mutex
	text    string
	setErr  error
	getErr  error
	history []string
}

func (c *fakeClipboard) SetText(s string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.setErr != nil {
		return c.setErr
	}
	c.text = s
	c.history = append(c.history, s)
	return nil
}

func (c *fakeClipboard) GetText() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text, c.getErr
}

func (c *fakeClipboard) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text
}

// fakeDesktop records opened URLs and answers file dialogs.
type fakeDesktop struct {
	opened   []string
	openErr  error
	openPath string
	savePath string
	dlgErr   error
	onSave   func() // runs while the dialog for a file to save is open
}

func (d *fakeDesktop) OpenURL(u string) error {
	d.opened = append(d.opened, u)
	return d.openErr
}

func (d *fakeDesktop) OpenFile(string) (string, error) { return d.openPath, d.dlgErr }
func (d *fakeDesktop) SaveFile(string, string) (string, error) {
	if d.onSave != nil {
		d.onSave()
	}
	return d.savePath, d.dlgErr
}

// memStore is a key store in memory that records prompts (Load) and can refuse them.
type memStore struct {
	secrets              map[string]crypto.Secret
	loads, deletes       int // Load and Delete calls
	cancel               bool
	createErr, deleteErr error
}

func newMemStore() *memStore { return &memStore{secrets: map[string]crypto.Secret{}} }

func (m *memStore) Kind() string { return keystore.KindSecretService }

func (m *memStore) Create(_ context.Context, id string) (crypto.Secret, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	s := crypto.Secret(bytes.Repeat([]byte{byte(len(m.secrets) + 1)}, 32))
	m.secrets[id] = append(crypto.Secret(nil), s...)
	return s, nil
}

func (m *memStore) Load(_ context.Context, id string) (crypto.Secret, error) {
	m.loads++
	if m.cancel {
		return nil, keystore.ErrCancelled
	}
	s, ok := m.secrets[id]
	if !ok {
		return nil, keystore.ErrNotFound
	}
	return append(crypto.Secret(nil), s...), nil
}

func (m *memStore) Delete(_ context.Context, id string) error {
	m.deletes++
	if m.deleteErr != nil {
		return m.deleteErr
	}
	delete(m.secrets, id)
	return nil
}

// desk is the desktop app under test with its fakes.
type desk struct {
	w     *world
	dir   string
	app   *App
	b     *Bindings
	store *memStore
	clip  *fakeClipboard
	dt    *fakeDesktop
	locks []string
	mu    stdsync.Mutex
	sock  string    // the SSH agent's socket
	ssh   chan bool // one value per OnSSH call: its attention flag
}

func (w *world) desk() *desk {
	sockDir, err := os.MkdirTemp("", "va")
	must(w.t, err)
	w.t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	x := &desk{w: w, dir: filepath.Join(w.t.TempDir(), "symbolon-desktop"), store: newMemStore(),
		clip: &fakeClipboard{}, dt: &fakeDesktop{}, sock: filepath.Join(sockDir, "s", "agent.sock"),
		ssh: make(chan bool, 64)}
	x.app = New(Config{Dir: x.dir, Store: x.store, Net: w.net, Clock: w.clock, Clipboard: x.clip, Desktop: x.dt,
		Dialogs: x.dt, Platform: "linux", OnLock: func(s string) {
			x.mu.Lock()
			defer x.mu.Unlock()
			x.locks = append(x.locks, s)
		}, AgentSocket: x.sock, OnSSH: func(on bool) { x.ssh <- on }, ImportWorker: testWorker})
	x.b = NewBindings(x.app)
	w.t.Cleanup(x.app.Shutdown)
	return x
}

func (x *desk) lockEvents() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.Clone(x.locks)
}

// pair pairs the app with the phone: start, the phone approves while the app waits, await.
func (x *desk) pair() {
	x.w.t.Helper()
	code, err := x.b.StartPairing(PairingRequest{Server: origin, Handle: handle, DeviceName: "laptop"})
	must(x.w.t, err)
	x.w.clock.onSleep = func() {
		x.w.clock.onSleep = nil
		must(x.w.t, x.w.phone.approve(code.Code))
	}
	must(x.w.t, x.b.AwaitPairing())
}

// paired returns a world with an item in the personal vault and a paired, unlocked app.
func paired(t *testing.T) (*world, *desk) {
	w := newWorld(t)
	w.phone.put(w.phone.personal(), logs.NewID(), &items.Plain{Type: items.TypeLogin, Title: "Mail",
		URLs: []string{"https://mail.example.org/login"}, Fields: []items.Field{
			{Kind: items.KindUsername, Value: "alice@example.org"},
			{Kind: items.KindPassword, Value: "correct horse battery staple 42!"}}})
	x := w.desk()
	x.pair()
	return w, x
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantCode(t testing.TB, err error, c Code) {
	t.Helper()
	if !errors.Is(err, c) {
		t.Fatalf("want %s, got %v", c, err)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (c *memConn) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if c.n.relayErr != nil {
		return nil, c.n.relayErr
	}
	list, err := c.Session.ListOrgProposals(ctx, org)
	if c.n.relayTamper != nil {
		list = c.n.relayTamper(list)
	}
	return list, err
}

func (c *memConn) ListOrgInvites(ctx context.Context, org logs.ID) ([]sync.OrgInvite, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if c.n.inviteErr != nil {
		return nil, c.n.inviteErr
	}
	return c.Session.ListOrgInvites(ctx, org)
}

func (c *memConn) CreateOrgInvite(ctx context.Context, org, invite logs.ID, hash logs.Hash) error {
	if c.n.inviteErr != nil {
		return c.n.inviteErr
	}
	return c.Session.CreateOrgInvite(ctx, org, invite, hash)
}

func (c *memConn) SetOrgMember(ctx context.Context, org, account logs.ID, role string) error {
	if c.n.orgRoleErr != nil {
		return c.n.orgRoleErr
	}
	return c.Session.SetOrgMember(ctx, org, account, role)
}

func (c *memConn) SetVaultMember(ctx context.Context, vault, account logs.ID, role string, seq uint64) error {
	if c.n.vaultRoleErr != nil && c.n.appends > c.n.roleErrFrom {
		return c.n.vaultRoleErr
	}
	return c.Session.SetVaultMember(ctx, vault, account, role, seq)
}

func (c *memConn) LinkVaultOrg(ctx context.Context, vault, org logs.ID) error {
	c.n.idpCalls = append(c.n.idpCalls, "link "+vault.String())
	return c.Session.LinkVaultOrg(ctx, vault, org)
}

func (c *memConn) SetOrgIdP(ctx context.Context, org logs.ID, v logs.IdPPolicy, seq uint64) error {
	c.n.idpCalls = append(c.n.idpCalls, "set")
	return c.Session.SetOrgIdP(ctx, org, v, seq)
}

func (c *memConn) ClearOrgIdP(ctx context.Context, org logs.ID) error {
	c.n.idpCalls = append(c.n.idpCalls, "clear")
	return c.Session.ClearOrgIdP(ctx, org)
}

func (c *memConn) ResetIdPSubject(ctx context.Context, org, account logs.ID) error {
	if c.n.resetErr != nil {
		return c.n.resetErr
	}
	return c.Session.ResetIdPSubject(ctx, org, account)
}

// Share and request links (spec/08, spec/18) in the types of core/client, as the CLI's harness adapts them.

// linkError maps the refusal of a link with email as core/client does (spec/18 MC-16).
func linkError(err error) error {
	if errors.Is(err, memserver.ErrNoMail) {
		return sync.ErrSequence
	}
	return err
}

func (c *memConn) CreateShareLink(ctx context.Context, id logs.ID, meta, blob, verifier, mail []byte) error {
	if err := c.hit(); err != nil {
		return err
	}
	return linkError(c.Session.CreateShareLink(ctx, id, meta, blob, verifier, mail))
}

func (c *memConn) ListShareLinks(ctx context.Context) ([]client.ShareLinkInfo, error) {
	if err := c.hit(); err != nil {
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
			Expires: time.Unix(int64(l.Expires), 0), MaxViews: uint32(l.MaxViews), Views: views,
			Failed: uint32(l.Failed), State: l.State, Email: l.Email, CodesSent: uint32(l.CodesSent),
			CodeFailures: uint32(l.CodeFailures)})
	}
	return out, err
}

func (c *memConn) RevokeShareLink(ctx context.Context, id logs.ID) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.RevokeShareLink(ctx, id)
}

func (c *memConn) CreateRequestLink(ctx context.Context, id logs.ID, terms, blob, verifier, state, mail []byte) error {
	if err := c.hit(); err != nil {
		return err
	}
	return linkError(c.Session.CreateRequestLink(ctx, id, terms, blob, verifier, state, mail))
}

func (c *memConn) ListRequestLinks(ctx context.Context) ([]client.RequestLinkInfo, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	list, err := c.Session.ListRequestLinks(ctx)
	var out []client.RequestLinkInfo
	for _, l := range list {
		out = append(out, client.RequestLinkInfo{ID: l.ID, Created: time.Unix(int64(l.Created), 0),
			Expires: time.Unix(int64(l.Expires), 0), MaxSubmissions: uint32(l.MaxSubmissions),
			Submissions: uint32(l.Submissions), Pending: uint32(l.Pending), Failed: uint32(l.Failed), State: l.State,
			Email: l.Email, CodesSent: uint32(l.CodesSent), CodeFailures: uint32(l.CodeFailures)})
	}
	return out, err
}

func (c *memConn) RequestInbox(ctx context.Context, id logs.ID) ([]byte, []client.RequestSubmission, error) {
	if err := c.hit(); err != nil {
		return nil, nil, err
	}
	state, subs, err := c.Session.RequestInbox(ctx, id)
	if c.n.stateTamper != nil {
		state = c.n.stateTamper(state)
	}
	var out []client.RequestSubmission
	for _, s := range subs {
		out = append(out, client.RequestSubmission{Seq: uint32(s.Seq), Received: time.Unix(int64(s.Received), 0),
			Enc: s.Enc, Ct: s.Ct})
	}
	if c.n.subsTamper != nil {
		out = c.n.subsTamper(out)
	}
	return state, out, err
}

func (c *memConn) DeleteRequestSubmission(ctx context.Context, id logs.ID, seq uint32) error {
	if err := c.hit(); err != nil {
		return err
	}
	if c.n.deleteErr != nil {
		return c.n.deleteErr
	}
	return c.Session.DeleteRequestSubmission(ctx, id, int(seq))
}

func (c *memConn) RevokeRequestLink(ctx context.Context, id logs.ID) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.RevokeRequestLink(ctx, id)
}

func (c *memConn) RevokeAuthority(_ context.Context, id logs.ID) error {
	if err := c.hit(); err != nil {
		return err
	}
	if c.n.revokeErr != nil {
		return c.n.revokeErr
	}
	c.n.revoked = append(c.n.revoked, id)
	c.n.wa.drop(id)
	if c.n.onRevoke != nil {
		c.n.onRevoke()
	}
	return nil
}

// ListAuthorities lists every authority the account log ever added and nobody revoked at the server, registered a day
// ago, as server/ would; n.registrations rewrites the list.
func (c *memConn) ListAuthorities(ctx context.Context) (sync.Registrations, error) {
	if err := c.hit(); err != nil {
		return sync.Registrations{}, err
	}
	raw, err := c.Session.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: c.Account()}, 0)
	if err != nil {
		return sync.Registrations{}, err
	}
	entries, err := logs.DecodeEntries(raw)
	if err != nil {
		return sync.Registrations{}, err
	}
	l, _ := logs.ReplayAccount(c.Account(), entries) // the valid prefix
	var r sync.Registrations
	at := c.n.w.clock.Now().Add(-24 * time.Hour)
	for _, a := range l.Authorities() {
		if slices.Contains(c.n.revoked, a.ID) {
			continue
		}
		r.Authorities = append(r.Authorities, sync.RegisteredAuthority{ID: a.ID, Kind: a.Kind, Kid: a.Bundle.B.Kid(),
			Registered: at})
		if len(a.CredentialID) > 0 {
			r.Credentials = append(r.Credentials, sync.RegisteredCredential{ID: a.CredentialID, Authority: a.ID,
				Registered: at})
		}
	}
	if c.n.registrations != nil {
		return c.n.registrations(r)
	}
	return r, nil
}

func (c *memConn) RevokeCredential(_ context.Context, id []byte) error {
	if err := c.hit(); err != nil {
		return err
	}
	if c.n.revokeErr != nil {
		return c.n.revokeErr
	}
	c.n.revokedCreds = append(c.n.revokedCreds, id)
	return nil
}

func (c *memConn) ListEmergencyRequests(ctx context.Context) (sync.EmergencyRequestList, error) {
	if err := c.hit(); err != nil {
		return sync.EmergencyRequestList{}, err
	}
	if c.n.emergencyErr != nil {
		return sync.EmergencyRequestList{}, c.n.emergencyErr
	}
	l, err := c.Session.ListEmergencyRequests(ctx)
	if c.n.emergencies != nil {
		l = c.n.emergencies(l)
	}
	return l, err
}

func (c *memConn) CreateEmergencySetup(ctx context.Context, s sync.EmergencySetup) error {
	if err := errors.Join(c.hit(), c.n.setupErr); err != nil {
		return err
	}
	return c.Session.CreateEmergencySetup(ctx, s)
}

func (c *memConn) ListEmergencyShares(ctx context.Context, owner logs.ID) (sync.EmergencyShareList, error) {
	if err := c.hit(); err != nil {
		return sync.EmergencyShareList{}, err
	}
	l, err := c.Session.ListEmergencyShares(ctx, owner)
	l.Truncated = l.Truncated || c.n.sharesCut
	return l, err
}

func (c *memConn) ListEmergencyReleases(ctx context.Context, id logs.ID) ([]sync.EmergencyRelease, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return c.Session.ListEmergencyReleases(ctx, id)
}

func (c *memConn) VetoEmergencyRequest(ctx context.Context, id logs.ID) error {
	if err := c.hit(); err != nil {
		return err
	}
	if c.n.vetoErr != nil {
		return c.n.vetoErr
	}
	return c.Session.VetoEmergencyRequest(ctx, id)
}

// DeleteAccount adapts the memserver's account deletion to the client's types (05 §15.1).
func (c *memConn) DeleteAccount(ctx context.Context, handle string) ([]client.DeletionBlocker, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	if c.n.deletionErr != nil {
		return nil, c.n.deletionErr
	}
	bs, err := c.Session.DeleteAccount(ctx, handle)
	var out []client.DeletionBlocker
	for _, b := range bs {
		out = append(out, client.DeletionBlocker{Org: b.Org, ID: b.ID, Members: uint32(b.Members)})
	}
	if errors.Is(err, memserver.ErrBlocked) {
		return out, client.ErrBlocked
	}
	return out, err
}

func (c *memConn) PutAccessRequest(ctx context.Context, vault, id logs.ID, request []byte, expires uint64) error {
	if err := c.hit(); err != nil {
		return err
	}
	return c.Session.PutAccessRequest(ctx, vault, id, request, expires)
}

func (c *memConn) ListOwnAccessRequests(ctx context.Context) ([]sync.AccessRecord, error) {
	if err := c.hit(); err != nil {
		return nil, err
	}
	return c.Session.ListOwnAccessRequests(ctx)
}

func (c *memConn) ListAccessRequests(ctx context.Context, v logs.ID) ([]sync.AccessRecord, error) {
	if c.n.accessErr != nil {
		return nil, c.n.accessErr
	}
	return c.Session.ListAccessRequests(ctx, v)
}

func (c *memConn) GetTreeHead(ctx context.Context, origin string) (tlog.Served, error) {
	if err := c.hit(); err != nil {
		return tlog.Served{}, err
	}
	h, err := c.Session.GetTreeHead(ctx, origin)
	if c.n.treeTamper != nil {
		h = c.n.treeTamper(h)
	}
	return h, err
}
