package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/ctap/attestation"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/keystore"
	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/tpm2/swtpm"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const origin = "https://vault.example.org"

// world is one in-process memserver, a clock and the hooks the commands call while they wait.
type world struct {
	t       *testing.T
	clock   int64
	srv     *memserver.Server
	handles map[string]logs.ID
	down    bool  // machine sessions are unreachable
	dialErr error // machine sessions fail with this error
	anonErr error // anonymous sessions fail with this error
	// noWindow: no device of the account runs 'pair --accept' or 'machine approve'. Otherwise the account's pairing
	// or machine window is opened right before the new device's or the machine's request (05 PR-11, MA-7), as
	// 'pair --accept' or 'machine approve' on the other device does.
	noWindow bool
	mwindows map[logs.ID]bool // accounts whose machine window is open (MA-7)
	rpErr    error            // GetRelyingParty fails with this error
	sleepErr error            // waiting fails with this error (an interrupted wait)
	// recoveryTamper rewrites the recovery material the server hands out (a lying server)
	recoveryTamper func(*sync.RecoveryMaterial)
	asOf           int         // > 0: account sessions read the store as it was after this write (rollback)
	onSleep        func() bool // called by sleep; returns false to stop calling it
	revoked        []logs.ID
	revokedCreds   [][]byte
	// emergencyTamper rewrites the emergency requests the server lists; emergencyCut marks the list of shares incomplete
	emergencyTamper func(sync.EmergencyRequestList) sync.EmergencyRequestList
	emergencyCut    bool
	// setupErr refuses the shares of an emergency setup
	setupErr      error
	attested      *attestation.List                                    // instead of the manufacturers' list of the program
	deleteErr     error                                                // DeleteAccount fails with this error
	registrations func(sync.Registrations) (sync.Registrations, error) // rewrites what the server lists as registered
	revokeErr     error                                                // RevokeAuthority fails with this error (after counting the call)
	execs         []execCall
	calls         int // transport calls of account sessions so far
	failAt        int // > 0: the failAt-th call fails with errInjected
	// storage operations of the data directories so far, and the one to fail (> 0); see storeSweep
	saves, saveFailAt, loads, loadFailAt int
	// machines: requests, registered bundles and TK envelopes (05 §10), as the server keeps them
	mreqs        map[logs.ID]*memRequest
	mbundles     map[logs.ID]*crypto.Bundle
	menvs        map[[2]logs.ID][]sync.Envelope
	mgrants      map[logs.ID][]logs.ID
	mreqTamper   func([]byte) []byte                                 // rewrites machine requests the admin lists (a lying server)
	logTamper    func(id logs.LogID, out [][]byte) [][]byte          // rewrites logs account sessions read (a lying server)
	headTamper   func(v logs.ID, out [][]byte) [][]byte              // rewrites head chains account sessions read
	relayTamper  func([]sync.RelayedProposal) []sync.RelayedProposal // rewrites the relay listing (a lying server, 13 QR-8)
	blobTamper   func(out []sync.BlobData) []sync.BlobData           // rewrites item revisions account sessions read (a lying server)
	aheadErr     error                                               // the first request of a sync fails (04 SY-11)
	envFail      bool                                                // TK envelope uploads to member accounts fail
	appendFail   logs.Kind                                           // appends to logs of this kind fail ("" none)
	appendPass   int                                                 // so many appends of that kind still succeed
	appendDrop   bool                                                // log appends are acknowledged and not kept (04 SY-9)
	listExtra    []sync.Membership                                   // vaults the server lists in addition (a lying server)
	accessTamper func([]sync.AccessRecord) []sync.AccessRecord       // rewrites the own requests the server lists
	// rewrites the requests of a vault the server lists to its admins
	vaultAccessTamper func([]sync.AccessRecord) []sync.AccessRecord
	mrevoked          []logs.ID // machines the server lists as revoked
	hidden            []logs.ID // logs the server does not serve to account sessions
	// reads of vault items (env.entries) so far, the one to fail (> 0) or to return outside the schema (> 0)
	reads, readFailAt, readAlienAt int
	hookReads                      bool                                   // reads of vault items go through w.entries
	onDelete                       func()                                 // called when the server deletes an account (account delete)
	onPutHead                      func()                                 // called before a head is stored (a concurrent writer)
	pwned                          *fakePwned                             // the range service of the breach check (spec/10 §5)
	secrets                        *fakeSecrets                           // the Secret Service of the session bus (--key-store, OI-38)
	swtpm                          *swtpm.TPM                             // the TPM of --key-store tpm2 (nil: none, keystore.ErrNoTPM)
	clis                           []*cli                                 // the installations of this world (fork copies them)
	treeHead                       func(tlog.Served) (tlog.Served, error) // rewrites the tree heads of account sessions
	copies                         map[*cli]*cli                          // fork: the copy of each cli of the original world
	oidc                           *idpflow.Config                        // the IdP login of every cli (idp_test.go)
	scim                           *http.Client                           // the client of directory suggestions (idp_test.go)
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
		mwindows: map[logs.ID]bool{}, mbundles: map[logs.ID]*crypto.Bundle{}, menvs: map[[2]logs.ID][]sync.Envelope{}, mgrants: map[logs.ID][]logs.ID{},
		pwned: newFakePwned(), secrets: newFakeSecrets()}
	w.srv = memserver.New(func() uint64 { return uint64(w.clock) })
	return w
}

// memConnector is the Connector over the memserver.
type memConnector struct{ w *world }

type memConn struct {
	*memserver.Session
	w *world
}

func (c memConn) Ahead(context.Context, func(context.Context)) (func(), error) {
	return func() {}, c.w.aheadErr
}

// GetTreeHead passes the head through w.treeHead when it is set (an unavailable or lying transparency log).
func (c memConn) GetTreeHead(ctx context.Context, origin string) (tlog.Served, error) {
	h, err := c.Session.GetTreeHead(ctx, origin)
	if err != nil || c.w.treeHead == nil {
		return h, err
	}
	return c.w.treeHead(h)
}

func (c memConn) RevokeAuthority(_ context.Context, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	if c.w.revokeErr != nil {
		return c.w.revokeErr
	}
	c.w.revoked = append(c.w.revoked, id)
	return nil
}

func (c memConn) GrantMachine(_ context.Context, vault, m logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	c.w.srv.SetRole(vault, m, memserver.RoleRead)
	if !slices.Contains(c.w.mgrants[m], vault) { // granting again succeeds, as in server/ (one row per vault)
		c.w.mgrants[m] = append(c.w.mgrants[m], vault)
	}
	return nil
}

// OpenMachineWindow opens the account's machine window (05 MA-7) until a request of the account is answered.
func (c memConn) OpenMachineWindow(context.Context) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	c.w.mwindows[c.Account()] = true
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
	delete(c.w.mwindows, r.account) // an answered request closes the window
	return nil
}

func (c memConn) RegisterMachine(_ context.Context, m logs.ID, b *crypto.Bundle) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	c.w.mbundles[m] = b
	c.w.srv.RegisterAgent(m, c.Account(), b) // agent requests of the machine (spec/23 AG-2)
	return nil
}

// The account side of AgentService counts as transport calls (fault sweeps).
func (c memConn) ListAgentRequests(ctx context.Context) ([]sync.AgentListing, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.ListAgentRequests(ctx)
}

func (c memConn) PutAgentDecision(ctx context.Context, id logs.ID, env []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutAgentDecision(ctx, id, env)
}

func (c memConn) AgentBundle(ctx context.Context, m logs.ID) (*crypto.Bundle, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.AgentBundle(ctx, m)
}

func (c memConn) RevokeMachine(_ context.Context, m logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	c.w.mrevoked = append(c.w.mrevoked, m)
	c.w.srv.RevokeAgent(m)
	return nil
}

func (c memConn) ListMachines(context.Context) ([]client.RegisteredMachine, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	var out []client.RegisteredMachine
	for id, b := range c.w.mbundles {
		out = append(out, client.RegisteredMachine{Machine: id, Bundle: b, Revoked: slices.Contains(c.w.mrevoked, id)})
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

func (c memConn) CreateShareLink(ctx context.Context, id logs.ID, meta, blob, verifier, mail []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return noMail(c.Session.CreateShareLink(ctx, id, meta, blob, verifier, mail))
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
			State: l.State, Email: l.Email, CodesSent: uint32(l.CodesSent), CodeFailures: uint32(l.CodeFailures)})
	}
	return out, err
}

func (c memConn) RevokeShareLink(ctx context.Context, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.RevokeShareLink(ctx, id)
}

func (c memConn) CreateRequestLink(ctx context.Context, id logs.ID, terms, blob, verifier, state, mail []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return noMail(c.Session.CreateRequestLink(ctx, id, terms, blob, verifier, state, mail))
}

func (c memConn) ListRequestLinks(ctx context.Context) ([]client.RequestLinkInfo, error) {
	if err := c.w.hit(); err != nil {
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

func (c memConn) RequestInbox(ctx context.Context, id logs.ID) ([]byte, []client.RequestSubmission, error) {
	if err := c.w.hit(); err != nil {
		return nil, nil, err
	}
	state, subs, err := c.Session.RequestInbox(ctx, id)
	var out []client.RequestSubmission
	for _, s := range subs {
		out = append(out, client.RequestSubmission{Seq: uint32(s.Seq), Received: time.Unix(int64(s.Received), 0),
			Enc: s.Enc, Ct: s.Ct})
	}
	return state, out, err
}

func (c memConn) DeleteRequestSubmission(ctx context.Context, id logs.ID, seq uint32) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.DeleteRequestSubmission(ctx, id, int(seq))
}

func (c memConn) RevokeRequestLink(ctx context.Context, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.RevokeRequestLink(ctx, id)
}

// memAnon is the anonymous transport with the machine rendezvous.
type memAnon struct {
	*memserver.Session
	w *world
}

// RelyingParty reports the RP ID the test server's WebAuthn is configured with (fakeWA, passkey_test.go).
func (a memAnon) RelyingParty(context.Context) (string, error) {
	if a.w.rpErr != nil {
		return "", a.w.rpErr
	}
	return wa(a.w).rpID, nil
}

func (a memAnon) CreateMachineRequest(_ context.Context, account, m logs.ID, request []byte) ([]byte, error) {
	if err := a.w.hit(); err != nil {
		return nil, err
	}
	if !a.w.noWindow {
		a.w.mwindows[account] = true
	}
	if !a.w.mwindows[account] {
		return nil, sync.ErrForbidden
	}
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
	if !a.w.noWindow {
		if err := a.w.srv.Session(account).OpenPairingWindow(ctx); err != nil {
			return nil, err
		}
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

func (m memMachine) Grants(context.Context) ([]logs.ID, error) {
	if err := m.w.hit(); err != nil {
		return nil, err
	}
	return m.w.mgrants[m.id], nil
}

// The agent side of AgentService counts as transport calls (fault sweeps).
func (m memMachine) CreateAgentRequest(ctx context.Context, id logs.ID, env, hint []byte) error {
	if err := m.w.hit(); err != nil {
		return err
	}
	return m.Session.CreateAgentRequest(ctx, id, env, hint)
}

func (m memMachine) GetAgentDecision(ctx context.Context, id logs.ID) (bool, []byte, error) {
	if err := m.w.hit(); err != nil {
		return false, nil, err
	}
	return m.Session.GetAgentDecision(ctx, id)
}

func (m memMachine) MachineEnvelopes(ctx context.Context, vault logs.ID) ([]sync.Envelope, error) {
	return m.GetVaultEnvelopes(ctx, vault, 0)
}

func (m memMachine) GetVaultEnvelopes(_ context.Context, vault logs.ID, _ uint64) ([]sync.Envelope, error) {
	if err := m.w.hit(); err != nil {
		return nil, err
	}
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
	if m.w.srv.Deleted(account) {
		return nil, client.ErrUnauthenticated // the server refuses every sign-in of a deleted account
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
	// initPIN are the lines tryInitNamed types after the invite token (the TPM PIN prompts of --key-store tpm2).
	initPIN []string
}

// openTPM is env.tpm: the world's swtpm, or no TPM at all.
func (w *world) openTPM() (tpm2.Transport, func() error, error) {
	if w.swtpm == nil {
		return nil, nil, keystore.ErrNoTPM
	}
	return w.swtpm, func() error { return nil }, nil
}

func (w *world) cli() *cli {
	c := &cli{w: w, home: w.t.TempDir()}
	w.clis = append(w.clis, c)
	return c
}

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
			// The hook is not reentrant: a command it runs that waits itself (machine approve waiting for a
			// request, 05 MA-7) sleeps without calling it again, else the nested waits would recurse without end.
			if f := c.w.onSleep; f != nil {
				c.w.onSleep = nil
				if f() && c.w.onSleep == nil {
					c.w.onSleep = f
				}
			}
			return nil
		},
		net:  memConnector{c.w},
		fido: keysOf(c.w),
		attested: func() *attestation.List {
			if c.w.attested != nil {
				return c.w.attested
			}
			return attestation.Embedded()
		},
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
		entries: c.w.readHook(),
		pwned:   c.w.pwned,
		secrets: c.w.secrets.connect, tpm: c.w.openTPM,
		oidc: c.w.oidc,
		scim: c.w.scim,
	}
}

// readHook returns the env.entries hook of the world: nil (items are read directly) unless a sweep breaks reads.
func (w *world) readHook() func(read func() ([]entry, error)) ([]entry, error) {
	if !w.hookReads {
		return nil
	}
	return w.entries
}

var errRead = errors.New("injected read failure")

// entries is the env.entries hook: it counts the reads of vault items, fails the readFailAt-th one and returns the
// readAlienAt-th one with every plaintext outside the schema (nil, as for an item a newer client wrote, IT-13).
func (w *world) entries(read func() ([]entry, error)) ([]entry, error) {
	w.reads++
	if w.reads == w.readFailAt {
		return nil, errRead
	}
	es, err := read()
	if err == nil && w.reads == w.readAlienAt {
		for i := range es {
			es[i].plain = nil
		}
	}
	return es, err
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

// fault selects what a sweep breaks.
type fault int

const (
	faultCall  fault = iota // a transport call of an account, anonymous or machine session
	faultSave               // a save of the data directory
	faultLoad               // a load of the data directory
	faultRead               // a read of a vault's items (env.entries)
	faultAlien              // a read of a vault's items that returns every plaintext outside the schema
)

// counter returns the operation counter and the index of the operation to break for a fault.
func (w *world) counter(f fault) (count, at *int) {
	switch f {
	case faultSave:
		return &w.saves, &w.saveFailAt
	case faultLoad:
		return &w.loads, &w.loadFailAt
	case faultRead:
		return &w.reads, &w.readFailAt
	case faultAlien:
		return &w.reads, &w.readAlienAt
	}
	return &w.calls, &w.failAt
}

// storeSweep is the storage counterpart of sweep: it runs fn once to count the saves (loads with load set) of the
// data directories, then once per operation with that one failing. Every run must end with success or an error
// message, never a panic.
func (w *world) storeSweep(load bool, fn func() result) {
	w.t.Helper()
	f := faultSave
	if load {
		f = faultLoad
	}
	w.faultSweep(f, fn)
}

// faultSweep runs fn once to count its operations of a fault's kind, then once per operation with that one broken.
// Every run must end with success or an error message, never a panic.
func (w *world) faultSweep(f fault, fn func() result) {
	w.t.Helper()
	count, at := w.counter(f)
	*count, *at = 0, 0
	if r := fn(); r.code != 0 {
		w.t.Fatalf("sweep: the reference run failed: %s", r.err)
	}
	total := *count
	for n := 1; n <= total; n++ {
		*count, *at = 0, n
		r := fn()
		if r.code != 0 && r.err == "" {
			w.t.Fatalf("sweep, operation %d: failed without a message", n)
		}
	}
	*count, *at = 0, 0
}

// freshSweep is the drift-free sweep. The reference run and every faulty run start in their own copy of the world
// base (fork), so that the n-th operation is always the same operation of the command under test: in a shared
// world a failed run can leave state behind (an orphaned vault, a used code) that changes the operations of the
// next run, so that the late operations of the command are never broken. The faulty runs are parallel subtests. run
// gets the copy (w.of maps the clis of base to their copies); after a failed command it may check, inside w.quiet,
// what the failure left behind.
func freshSweep(t *testing.T, f fault, base *world, run func(w *world) result) {
	t.Helper()
	freshSweepFrom(t, f, base, 0, run)
}

// freshSweepFrom is freshSweep for the operations after the first skip ones (the opening of the device, which
// openCost counts and the sweeps of 'status' cover).
func freshSweepFrom(t *testing.T, f fault, base *world, skip int, run func(w *world) result) {
	t.Helper()
	ref := base.fork(t)
	ref.hookReads = f == faultRead || f == faultAlien
	count, _ := ref.counter(f)
	if r := run(ref); r.code != 0 {
		t.Fatalf("fresh sweep: the reference run failed: %s", r.err)
	}
	total := *count
	t.Run("faults", func(t *testing.T) {
		for n := skip + 1; n <= total; n++ {
			w := base.fork(t)
			w.hookReads = ref.hookReads
			t.Run(fmt.Sprint(n), func(t *testing.T) {
				t.Parallel()
				w.t = t
				count, at := w.counter(f)
				*at = n
				r := run(w)
				*at = 0
				if r.code != 0 && r.err == "" {
					t.Fatalf("operation %d: failed without a message", n)
				}
				if f == faultCall && r.code != 0 && *count < n {
					t.Errorf("call %d: the run failed after %d calls, before the injected failure: %s", n, *count, r.err)
				}
			})
		}
	})
}

// openCost returns the operations of a fault's kind that opening the device of c takes in a copy of base: those of
// 'devices', which only opens the device and prints the authorities of the account log.
func openCost(t *testing.T, f fault, base *world, c *cli) int {
	t.Helper()
	w := base.fork(t)
	w.hookReads = f == faultRead || f == faultAlien
	count, _ := w.counter(f)
	w.of(c).must("", "devices")
	return *count
}

// fork returns an independent copy of the world: the server (on the copy's own clock), the machine requests,
// registrations, envelopes and grants the world keeps, and the data directory of every cli, copied into a new
// temporary directory (w.of maps a cli of the original to its copy). Counters start at zero; hooks that call back
// into a world (onSleep) are not copied.
func (w *world) fork(t *testing.T) *world {
	t.Helper()
	c := &world{t: t, clock: w.clock, handles: maps.Clone(w.handles), mreqs: map[logs.ID]*memRequest{},
		mwindows: maps.Clone(w.mwindows), mbundles: maps.Clone(w.mbundles), menvs: map[[2]logs.ID][]sync.Envelope{},
		mgrants: map[logs.ID][]logs.ID{}, down: w.down, dialErr: w.dialErr, anonErr: w.anonErr, sleepErr: w.sleepErr, recoveryTamper: w.recoveryTamper,
		asOf: w.asOf, revoked: slices.Clone(w.revoked), mreqTamper: w.mreqTamper, logTamper: w.logTamper, headTamper: w.headTamper, blobTamper: w.blobTamper,
		envFail: w.envFail, appendFail: w.appendFail, listExtra: slices.Clone(w.listExtra),
		mrevoked: slices.Clone(w.mrevoked), hidden: slices.Clone(w.hidden),
		copies: map[*cli]*cli{}, pwned: w.pwned.clone()}
	c.srv = w.srv.CloneWithClock(func() uint64 { return uint64(c.clock) })
	for id, r := range w.mreqs {
		cp := *r
		c.mreqs[id] = &cp
	}
	for k, v := range w.menvs {
		c.menvs[k] = slices.Clone(v)
	}
	for k, v := range w.mgrants {
		c.mgrants[k] = slices.Clone(v)
	}
	for _, cl := range w.clis {
		n := &cli{w: c, home: t.TempDir()}
		copyTree(t, cl.home, n.home)
		c.clis = append(c.clis, n)
		c.copies[cl] = n
	}
	for orig, cp := range w.copies { // a copy of a copy: the clis of the first original map to the new copies too
		c.copies[orig] = c.copies[cp]
	}
	return c
}

// stateAfter returns a copy of base in the state that run leaves when it fails at the first transport call after
// the first skip ones for which state reports true. state runs in a separate copy (checking may change the state).
func stateAfter(t *testing.T, base *world, skip int, run func(w *world) result, state func(w *world) bool) *world {
	t.Helper()
	for n := skip + 1; ; n++ {
		probe := base.fork(t)
		probe.failAt = n
		r := run(probe)
		if probe.calls < n {
			t.Fatal("stateAfter: no failure leaves the state")
		}
		probe.failAt = 0
		if r.code != 0 && state(probe) {
			w := base.fork(t)
			w.failAt = n
			run(w)
			w.failAt, w.calls = 0, 0
			return w
		}
	}
}

// of returns the copy of a cli of the world this world was forked from (the cli itself if it is not a copy).
func (w *world) of(c *cli) *cli {
	if n, ok := w.copies[c]; ok {
		return n
	}
	return c
}

// copyTree copies the files and directories below src into dst (an existing directory), keeping their modes.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, info.Mode().Perm())
	})
	noErr(t, err)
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

func (c *cli) tryInit(handle string) result { return c.tryInitNamed(handle, "laptop") }

// tryInitNamed runs `symbolon init` with a device name and extra arguments.
func (c *cli) tryInitNamed(handle, name string, extra ...string) result {
	// Recovery codes are random; type back a malformed one first, then read the real one from the output
	// through a stdin reader that is filled lazily.
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	c.out = out
	in := &lazyStdin{lines: append(append([]string{"invite-123"}, c.initPIN...), "not-a-code"), out: out}
	vars := map[string]string{"SYMBOLON_HOME": c.home}
	e := &env{stdin: in, stdout: out, stderr: errb, getenv: func(k string) string { return vars[k] },
		now: func() time.Time { return time.Unix(c.w.clock, 0) }, net: memConnector{c.w},
		hidden: func(e *env, prompt string) (string, error) { return readLine(e.reader()) }, store: c.w.store,
		entries: c.w.readHook(), secrets: c.w.secrets.connect, tpm: c.w.openTPM}
	code := run(context.Background(), append([]string{"init", "--server", origin, "--handle", handle, "--name", name},
		extra...), e)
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
	if slices.Contains(c.w.hidden, id.ID) {
		return nil, sync.ErrNotFound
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
		if c.w.appendPass == 0 {
			return errInjected
		}
		c.w.appendPass--
	}
	if c.w.appendDrop {
		return nil
	}
	return c.Session.AppendLog(ctx, id, e)
}

func (c memConn) CreateVault(ctx context.Context, v logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CreateVault(ctx, v)
}

func (c memConn) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	if err := c.w.hit(); err != nil {
		return sync.HeadPage{}, err
	}
	out, err := c.Session.GetHeads(ctx, v, from)
	if err != nil || c.w.headTamper == nil {
		return out, err
	}
	out.Records = c.w.headTamper(v, out.Records)
	return out, nil
}

func (c memConn) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	if f := c.w.onPutHead; f != nil {
		c.w.onPutHead = nil // once: f writes itself
		f()
	}
	return c.Session.PutHead(ctx, v, h)
}

func (c memConn) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	out, err := c.Session.GetBlobs(ctx, v, refs)
	if err == nil && c.w.blobTamper != nil {
		out = c.w.blobTamper(out)
	}
	return out, err
}

func (c memConn) PutBlobs(ctx context.Context, v logs.ID, b ...sync.BlobData) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutBlobs(ctx, v, b...)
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

func (c memConn) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	out, err := c.Session.ListVaults(ctx)
	return append(out, c.w.listExtra...), err
}

func (c memConn) ListOrgs(ctx context.Context) ([]sync.Membership, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.ListOrgs(ctx)
}

func (c memConn) SetVaultMember(ctx context.Context, v, account logs.ID, role string, logSeq uint64) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.SetVaultMember(ctx, v, account, role, logSeq)
}

func (c memConn) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.GetVaultEnvelopes(ctx, v, after)
}

func (c memConn) CreateOrg(ctx context.Context, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CreateOrg(ctx, id)
}

func (c memConn) SetOrgMember(ctx context.Context, id, account logs.ID, role string) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.SetOrgMember(ctx, id, account, role)
}

func (c memConn) CreateOrgInvite(ctx context.Context, id, inv logs.ID, tokenHash logs.Hash) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.CreateOrgInvite(ctx, id, inv, tokenHash)
}

func (c memConn) RedeemOrgInvite(ctx context.Context, id logs.ID, secret []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.RedeemOrgInvite(ctx, id, secret)
}

func (c memConn) PutAccessRequest(ctx context.Context, v, id logs.ID, r []byte, exp uint64) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.PutAccessRequest(ctx, v, id, r, exp)
}

func (c memConn) ListAccessRequests(ctx context.Context, v logs.ID) ([]sync.AccessRecord, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	list, err := c.Session.ListAccessRequests(ctx, v)
	if c.w.vaultAccessTamper != nil {
		list = c.w.vaultAccessTamper(list)
	}
	return list, err
}

func (c memConn) ListOwnAccessRequests(ctx context.Context) ([]sync.AccessRecord, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	list, err := c.Session.ListOwnAccessRequests(ctx)
	if c.w.accessTamper != nil {
		list = c.w.accessTamper(list)
	}
	return list, err
}

func (c memConn) DeleteAccessRequest(ctx context.Context, v, id logs.ID) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	return c.Session.DeleteAccessRequest(ctx, v, id)
}

func (c memConn) ListOrgInvites(ctx context.Context, id logs.ID) ([]sync.OrgInvite, error) {
	if err := c.w.hit(); err != nil {
		return nil, err
	}
	return c.Session.ListOrgInvites(ctx, id)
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
	reads, readFailAt, readAlienAt := w.reads, w.readFailAt, w.readAlienAt
	w.failAt, w.saveFailAt, w.loadFailAt, w.readFailAt, w.readAlienAt = 0, 0, 0, 0, 0
	fn()
	w.calls, w.failAt, w.saves, w.saveFailAt, w.loads, w.loadFailAt = calls, failAt, saves, saveFailAt, loads, loadFailAt
	w.reads, w.readFailAt, w.readAlienAt = reads, readFailAt, readAlienAt
}

// noMail maps memserver's refusal of a link with email to what the client reports for the server's
// FailedPrecondition (spec/18 MC-16).
func noMail(err error) error {
	if errors.Is(err, memserver.ErrNoMail) {
		return sync.ErrSequence
	}
	return err
}

func (c memConn) ListOrgProposals(ctx context.Context, org logs.ID) ([]sync.RelayedProposal, error) {
	list, err := c.Session.ListOrgProposals(ctx, org)
	if c.w.relayTamper != nil {
		list = c.w.relayTamper(list)
	}
	return list, err
}
