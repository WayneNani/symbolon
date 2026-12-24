// Package machineworld is a test fixture for the machine services (spec/21, spec/22): one honest memserver, an admin
// account with a secrets vault, and a machine that reads the vault under a local name. Tests of internal/machinehost,
// internal/eso and internal/broker drive both sides through it.
package machineworld

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// Origin is the server origin of the fixture.
const Origin = "https://vault.example.org"

// Platform is the platform secret of the machine.
var Platform = crypto.Secret(bytes.Repeat([]byte{0x24}, 32))

// World is one server, a clock (unix seconds), the admin's device with its engine and vault, and the machine.
type World struct {
	T       testing.TB
	Ctx     context.Context
	Clock   atomic.Int64
	Srv     *memserver.Server
	Admin   *account.Device
	Engine  *sync.Engine
	Vault   logs.ID
	Machine *machine.Machine
	IDs     map[string]logs.ID // the items of Put by title
	// Route replaces the outcome of Dial; nil means the honest session.
	Route func() (sync.Transport, error)
}

// New builds the world at the time start; the machine knows the vault as name. home is the CLI data directory of the
// machine (platform-secret and machine/), or "" for a machine in memory.
func New(t testing.TB, start int64, name, home string) *World {
	t.Helper()
	w := &World{T: t, Ctx: context.Background(), IDs: map[string]logs.ID{}}
	w.Clock.Store(start)
	w.Srv = memserver.New(w.Unix)
	d, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{0x42}, 32),
		Storage: logs.StorageSoftware, Name: "admin"})
	w.ok(err)
	w.Admin = d
	l := d.Log()
	w.Engine, err = sync.Open(sync.Config{Transport: w.Srv.Session(l.Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: d, Holder: d.Authority(), Server: Origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.Unix})
	w.ok(err)
	w.ok(w.Engine.Publish(w.Ctx, out))
	_, err = w.Engine.LoadKeyring(w.Ctx, d)
	w.ok(err)
	w.secretsVault()
	store := sync.Store(sync.NewMemStore())
	if home != "" {
		dir := filepath.Join(home, "machine")
		w.ok(os.MkdirAll(dir, 0o700))
		w.ok(os.WriteFile(filepath.Join(home, "platform-secret"), Platform, 0o600))
		store = sync.FileStore{Dir: dir}
	}
	w.Machine, err = machine.Init(w.Ctx, machine.InitParams{Store: store, Platform: Platform, Server: Origin,
		Account: l.Account(), Trust: crypto.Fingerprint(l.GenesisKid()), Now: w.Unix,
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			w.Srv.RegisterMachine(id.ID(), l.Account())
			return w.Srv.Session(id.ID()), nil
		}})
	w.ok(err)
	w.approve(name)
	return w
}

func (w *World) ok(err error) {
	w.T.Helper()
	if err != nil {
		w.T.Fatal(err)
	}
}

// Unix returns the world clock in unix seconds.
func (w *World) Unix() uint64 { return uint64(w.Clock.Load()) } //nolint:gosec // G115: a clock of the tests

// Now returns the world clock as a time.
func (w *World) Now() time.Time { return time.Unix(w.Clock.Load(), 0) }

// Session is the machine's honest transport.
func (w *World) Session() sync.Transport { return w.Srv.Session(w.Machine.Identity().ID()) }

// Dial returns the outcome of Route, or the honest session.
func (w *World) Dial(context.Context) (sync.Transport, error) {
	if w.Route != nil {
		return w.Route()
	}
	return w.Session(), nil
}

func (w *World) secretsVault() {
	w.T.Helper()
	v, tk := logs.NewID(), crypto.Secret(bytes.Repeat([]byte{0x33}, 32))
	l := w.Admin.Log()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: v}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}},
		Body: logs.VaultGenesisBody{Vault: v, Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(),
			Genesis: l.GenesisKid()}}, Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(v, 0, tk)}})
	w.ok(err)
	w.ok(w.Engine.AppendVault(w.Ctx, v, []*logs.Entry{g.Sign(w.Admin.Identity())}))
	w.ok(w.Engine.AddTK(v, 0, tk))
	w.Vault = v
}

// approve grants the machine read access to the vault and hands the grant to it under name.
func (w *World) approve(name string) {
	w.T.Helper()
	req, err := w.Machine.Request("machine-01")
	w.ok(err)
	w.ok(w.Engine.SyncVaultLog(w.Ctx, w.Vault))
	tk, err := w.Engine.Keys().TK(items.ID(w.Vault), 0)
	w.ok(err)
	l := w.Admin.Log()
	entry, g, err := machine.Approve(machine.ApproveParams{Vault: w.Engine.VaultLog(w.Vault), Name: name,
		Identity: w.Admin.Identity(), Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req,
		Typed: w.Machine.Identity().Fingerprint(), TKs: []crypto.Secret{tk}, Now: w.Unix()})
	w.ok(err)
	w.ok(w.Engine.AppendVault(w.Ctx, w.Vault, []*logs.Entry{entry}))
	w.Srv.SetRole(w.Vault, w.Machine.Identity().ID(), memserver.RoleRead)
	w.ok(w.Machine.Accept(g))
}

// Put writes a revision of the item with p's title.
func (w *World) Put(p *items.Plain) {
	w.T.Helper()
	w.PutAs(p.Title, p)
}

// PutAs writes a revision of the item that title names in IDs, creating it the first time.
func (w *World) PutAs(title string, p *items.Plain) {
	w.T.Helper()
	id, known := w.IDs[title]
	if !known {
		id = logs.NewID()
		w.IDs[title] = id
	}
	_, err := w.Engine.SyncVault(w.Ctx, w.Vault)
	w.ok(err)
	pos, epoch := w.Engine.Position(w.Vault)
	tk, err := w.Engine.Keys().TK(items.ID(w.Vault), epoch)
	w.ok(err)
	s, err := items.Seal(w.Engine.VaultState(w.Vault).NextRevisionKey(items.ID(id)), tk, w.Admin.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: w.Engine.Author()}, p)
	w.ok(err)
	st, err := w.Engine.NextHead(w.Vault, w.Admin.Identity(), []*items.Sealed{s})
	w.ok(err)
	_, err = w.Engine.WriteHead(w.Ctx, w.Vault, st, []*items.Sealed{s})
	w.ok(err)
}

// APIKey returns an API-key item.
func APIKey(name, value string) *items.Plain {
	return &items.Plain{Type: items.TypeAPIKey, Title: name, Fields: []items.Field{{Kind: items.KindAPIKey, Value: value}}}
}
