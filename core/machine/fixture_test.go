package machine_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const origin = "https://vault.example.org"

var (
	devKEK   = bytes.Repeat([]byte{0x42}, 32)
	platform = crypto.Secret(bytes.Repeat([]byte{0x24}, 32))
)

// world is one honest server, a clock, an admin account with a secrets vault, and its engine.
type world struct {
	t     testing.TB
	ctx   context.Context
	clock uint64
	srv   *memserver.Server
	admin *account.Device
	e     *sync.Engine
	vault logs.ID
	tk    crypto.Secret
	// undelivered, if set, is the error of every PutMachineEnvelope of an account's device.
	undelivered error
}

// deviceTransport is the transport of the accounts' devices.
type deviceTransport struct {
	sync.Transport
	w *world
}

func (d deviceTransport) PutMachineEnvelope(ctx context.Context, v, m logs.ID, seq uint64, env []byte) (uint64, error) {
	if d.w.undelivered != nil {
		return 0, d.w.undelivered
	}
	return d.Transport.PutMachineEnvelope(ctx, v, m, seq, env)
}

func newWorld(t testing.TB) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), clock: 1_000_000}
	w.srv = memserver.New(func() uint64 { return w.clock })
	w.admin, w.e = w.account("admin")
	w.vault, w.tk = w.secretsVault(w.admin, w.e)
	return w
}

func (w *world) now() uint64 { return w.clock }

// account creates an account and its engine.
func (w *world) account(name string) (*account.Device, *sync.Engine) {
	w.t.Helper()
	d, out, err := account.Create(account.Options{Platform: devKEK, Storage: logs.StorageSoftware, Name: name})
	ok(w.t, err)
	e, err := sync.Open(sync.Config{Transport: deviceTransport{w.srv.Session(d.Log().Account()), w}, Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: d, Holder: d.Authority(), Server: origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.now})
	ok(w.t, err)
	ok(w.t, e.Publish(w.ctx, out))
	_, err = e.LoadKeyring(w.ctx, d)
	ok(w.t, err)
	return d, e
}

// secretsVault creates a vault of kind secrets owned by d.
func (w *world) secretsVault(d *account.Device, e *sync.Engine) (logs.ID, crypto.Secret) {
	w.t.Helper()
	v, tk := logs.NewID(), crypto.Secret(bytes.Repeat([]byte{0x33}, 32))
	l := d.Log()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: v}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}},
		Body: logs.VaultGenesisBody{Vault: v, Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(),
			Genesis: l.GenesisKid()}}, Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(v, 0, tk)}})
	ok(w.t, err)
	ok(w.t, e.AppendVault(w.ctx, v, []*logs.Entry{g.Sign(d.Identity())}))
	ok(w.t, e.AddTK(v, 0, tk))
	return v, tk
}

// write writes one item revision into the secrets vault.
func (w *world) write(item logs.ID, p *items.Plain) {
	w.t.Helper()
	w.writeIn(w.admin, w.e, w.vault, item, p)
}

func (w *world) writeIn(d *account.Device, e *sync.Engine, vault, item logs.ID, p *items.Plain) {
	w.t.Helper()
	_, err := e.SyncVault(w.ctx, vault)
	ok(w.t, err)
	pos, epoch := e.Position(vault)
	tk, err := e.Keys().TK(items.ID(vault), epoch)
	ok(w.t, err)
	s, err := items.Seal(e.VaultState(vault).NextRevisionKey(items.ID(item)), tk, d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: e.Author()}, p)
	ok(w.t, err)
	st, err := e.NextHead(vault, d.Identity(), []*items.Sealed{s})
	ok(w.t, err)
	_, err = e.WriteHead(w.ctx, vault, st, []*items.Sealed{s})
	ok(w.t, err)
}

func apiKey(name, value string) *items.Plain {
	return &items.Plain{Type: items.TypeAPIKey, Title: name, Fields: []items.Field{{Kind: items.KindAPIKey, Value: value}}}
}

// initMachine creates a machine trusting the admin account, in store.
func (w *world) initMachine(store sync.Store) *machine.Machine {
	w.t.Helper()
	m, err := machine.Init(w.ctx, w.params(store))
	ok(w.t, err)
	return m
}

func (w *world) params(store sync.Store) machine.InitParams {
	l := w.admin.Log()
	return machine.InitParams{Store: store, Platform: platform, Server: origin, Account: l.Account(),
		Trust: crypto.Fingerprint(l.GenesisKid()), Now: w.now,
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			w.srv.RegisterMachine(id.ID(), l.Account())
			return w.srv.Session(id.ID()), nil
		}}
}

// approve grants the machine read access to the vault (admin side) and hands the grant to the machine.
func (w *world) approve(m *machine.Machine, name string) *machine.Grant {
	w.t.Helper()
	g := w.grant(m, name, w.admin, w.e, w.vault)
	ok(w.t, m.Accept(g))
	return g
}

func (w *world) grant(m *machine.Machine, name string, d *account.Device, e *sync.Engine, vault logs.ID) *machine.Grant {
	w.t.Helper()
	req, err := m.Request("web-01")
	ok(w.t, err)
	ok(w.t, e.SyncVaultLog(w.ctx, vault))
	vl := e.VaultLog(vault)
	var tks []crypto.Secret
	for ep := uint64(0); ep <= vl.Epoch(); ep++ {
		tk, err := e.Keys().TK(items.ID(vault), ep)
		ok(w.t, err)
		tks = append(tks, tk)
	}
	l := d.Log()
	entry, g, err := machine.Approve(machine.ApproveParams{Vault: vl, Name: name, Identity: d.Identity(),
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: m.Identity().Fingerprint(),
		TKs: tks, Now: w.clock})
	ok(w.t, err)
	ok(w.t, e.AppendVault(w.ctx, vault, []*logs.Entry{entry}))
	w.srv.SetRole(vault, m.Identity().ID(), memserver.RoleRead)
	return g
}

// session returns the machine's transport.
func (w *world) session(m *machine.Machine) sync.Transport { return w.srv.Session(m.Identity().ID()) }

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t testing.TB, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

// errDial is the error of a dial that did not reach the server; down is the transport after it.
var (
	errDial = fmt.Errorf("%w: connection refused", machine.ErrUnreachable)
	down, _ = machine.Dialed(nil, errDial)
)

// hook is a transport that overrides single calls of an inner transport.
type hook struct {
	sync.Transport
	getLog   func(logs.LogID, uint64) ([][]byte, error)
	getBlobs func() ([]sync.BlobData, error)
	getEnvs  func() ([]sync.Envelope, error)
}

func (h hook) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	if h.getEnvs != nil {
		return h.getEnvs()
	}
	return h.Transport.GetVaultEnvelopes(ctx, v, after)
}

func (h hook) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if h.getLog != nil {
		return h.getLog(id, from)
	}
	return h.Transport.GetLog(ctx, id, from)
}

func (h hook) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	if h.getBlobs != nil {
		return h.getBlobs()
	}
	return h.Transport.GetBlobs(ctx, v, refs)
}

// store is a MemStore with injectable failures per file name and the ability to forget files.
type store struct {
	*sync.MemStore
	failLoad map[string]error
	failSave map[string]error
	forgot   map[string]bool
}

func newStore() *store {
	return &store{MemStore: sync.NewMemStore(), failLoad: map[string]error{}, failSave: map[string]error{},
		forgot: map[string]bool{}}
}

func (s *store) Load(name string) ([]byte, error) {
	if err := s.failLoad[name]; err != nil {
		return nil, err
	}
	if s.forgot[name] {
		return nil, sync.ErrNotFound
	}
	return s.MemStore.Load(name)
}

func (s *store) Save(name string, b []byte) error {
	if err := s.failSave[name]; err != nil {
		return err
	}
	delete(s.forgot, name)
	return s.MemStore.Save(name, b)
}

var errDisk = errors.New("disk failure")
