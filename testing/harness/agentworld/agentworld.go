// Package agentworld is a test fixture for AI-agent approvals (spec/23): one honest memserver, an owner account with
// one device and its personal vault, and agent identities (machines) of that account. Tests of core/sync,
// internal/agentclient, internal/agentproxy and testing/harness drive both sides through it.
package agentworld

import (
	"bytes"
	"context"
	"testing"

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

// World is one server and the owner's device.
type World struct {
	T      testing.TB
	Ctx    context.Context
	Clock  uint64
	Srv    *memserver.Server
	Device *account.Device
	Eng    *sync.Engine
	Vault  logs.ID // the personal vault
}

// New creates the owner account on its first device, publishes it and loads the keyring.
func New(t testing.TB) *World {
	t.Helper()
	w := &World{T: t, Ctx: context.Background(), Clock: 1_700_000_000}
	w.Srv = memserver.New(func() uint64 { return w.Clock })
	d, out, err := account.Create(account.Options{Platform: bytes.Repeat([]byte{0x42}, 32),
		Storage: logs.StorageHardware, Name: "laptop"})
	w.ok(err)
	w.Device = d
	w.Vault, _ = d.Log().PersonalVault()
	e, err := sync.Open(sync.Config{Transport: w.Srv.Session(d.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: d, Holder: d.Authority(), Server: Origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: func() uint64 { return w.Clock }})
	w.ok(err)
	w.Eng = e
	w.ok(e.Publish(w.Ctx, out))
	_, err = e.LoadKeyring(w.Ctx, d)
	w.ok(err)
	return w
}

func (w *World) ok(err error) {
	w.T.Helper()
	if err != nil {
		w.T.Fatal(err)
	}
}

// Account returns the owner account id.
func (w *World) Account() logs.ID { return w.Device.Log().Account() }

// Session returns the owner device's transport (the account side of AgentService).
func (w *World) Session() *memserver.Session { return w.Srv.Session(w.Account()) }

// Write writes an item revision into the personal vault.
func (w *World) Write(item logs.ID, p *items.Plain) {
	w.T.Helper()
	vs := w.Eng.VaultState(w.Vault)
	pos, epoch := w.Eng.Position(w.Vault)
	tk, err := w.Eng.Keys().TK(items.ID(w.Vault), epoch)
	w.ok(err)
	s, err := items.Seal(vs.NextRevisionKey(items.ID(item)), tk, w.Device.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: w.Eng.Author()}, p)
	w.ok(err)
	st, err := w.Eng.NextHead(w.Vault, w.Device.Identity(), []*items.Sealed{s})
	w.ok(err)
	_, err = w.Eng.WriteHead(w.Ctx, w.Vault, st, []*items.Sealed{s})
	w.ok(err)
}

// Secret writes an API-key item with a value and returns its id.
func (w *World) Secret(title, value string) logs.ID {
	w.T.Helper()
	id := logs.NewID()
	w.Write(id, &items.Plain{Type: items.TypeAPIKey, Title: title,
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: value}}})
	return id
}

// Agent is an agent identity: a machine of the owner account.
type Agent struct {
	W       *World
	Machine *machine.Machine
	Record  logs.ID // the record item, once registered
}

// Platform is the platform secret of NewAgent's machines.
var Platform = bytes.Repeat([]byte{0x24}, 32)

// NewAgent creates a machine identity trusting the owner account in memory and registers it at the server.
func (w *World) NewAgent() *Agent { return w.NewAgentIn(sync.NewMemStore(), Platform) }

// NewAgentIn creates a machine identity trusting the owner account in a store and registers it at the server.
func (w *World) NewAgentIn(st sync.Store, platform []byte) *Agent {
	w.T.Helper()
	l := w.Device.Log()
	m, err := machine.Init(w.Ctx, machine.InitParams{Store: st, Platform: platform, Server: Origin,
		Account: l.Account(), Trust: crypto.Fingerprint(l.GenesisKid()), Now: func() uint64 { return w.Clock },
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			w.Srv.RegisterAgent(id.ID(), l.Account(), id.Keys().Bundle())
			return w.Srv.Session(id.ID()), nil
		}})
	w.ok(err)
	return &Agent{W: w, Machine: m}
}

// ID returns the agent's machine id.
func (a *Agent) ID() logs.ID { return a.Machine.Identity().ID() }

// Session returns the agent's machine session.
func (a *Agent) Session() *memserver.Session { return a.W.Srv.Session(a.ID()) }

// Register writes (or replaces) the agent record with the secrets (AG-1, AG-2).
func (a *Agent) Register(name string, secrets ...items.AgentSecret) {
	a.W.T.Helper()
	if a.Record == (logs.ID{}) {
		a.Record = logs.NewID()
	}
	kid := a.Machine.Identity().Keys().Kid()
	a.W.Write(a.Record, &items.Plain{Type: items.TypeAgent, Title: name, Agent: &items.AgentRecord{
		ID: items.ID(a.ID()), Kid: kid[:], Secrets: secrets}})
}

// Views lists and checks the open requests on the owner's device.
func (w *World) Views() []sync.AgentRequestView {
	w.T.Helper()
	vs, err := w.Eng.AgentRequests(w.Ctx, w.Session(), w.Device, []logs.ID{w.Vault})
	w.ok(err)
	return vs
}

// DecideAll decides every listed request that passes the checks and returns how many.
func (w *World) DecideAll(approve bool) int {
	w.T.Helper()
	n := 0
	for _, v := range w.Views() {
		if v.Err != nil {
			continue
		}
		_, err := w.Eng.DecideAgent(w.Ctx, w.Session(), w.Device, []logs.ID{w.Vault}, v.Server.ID, v.Request.Hash(), approve)
		w.ok(err)
		n++
	}
	return n
}
