package harness_test

// Machine secrets cache (spec/07-client-state.md §6, MS-3, MS-4; attack matrix row "Machine cache TTL").

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// unreachable is the transport of a server that cannot be reached: every call fails with machine.ErrUnreachable.
type unreachable struct{ sync.Transport }

func (unreachable) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) {
	return nil, machine.ErrUnreachable
}

// secretsVault creates a vault of kind secrets owned by x, keeps its TK in x's engine and returns its id.
func secretsVault(t *testing.T, x *device) logs.ID {
	t.Helper()
	v, tk := logs.NewID(), crypto.Secret(bytes.Repeat([]byte{0x44}, 32))
	l := x.d.Log()
	g := vaultEntryBy(t, v, nil, x, logs.TypeGenesis, logs.VaultGenesisBody{Vault: v,
		Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(), Genesis: l.GenesisKid()}},
		Kind:  logs.VaultSecrets, TKCommit: logs.TKCommit(v, 0, tk)})
	noErr(t, x.e.AppendVault(x.n.ctx, v, []*logs.Entry{g}))
	noErr(t, x.e.AddTK(v, 0, tk))
	return v
}

// writeSecret writes one api-key item into vault.
func writeSecret(t *testing.T, x *device, vault, item logs.ID, name, value string) {
	t.Helper()
	_, err := x.e.SyncVault(x.n.ctx, vault)
	noErr(t, err)
	pos, epoch := x.e.Position(vault)
	tk, err := x.e.Keys().TK(items.ID(vault), epoch)
	noErr(t, err)
	s, err := items.Seal(x.e.VaultState(vault).NextRevisionKey(items.ID(item)), tk, x.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()},
		&items.Plain{Type: items.TypeAPIKey, Title: name, Fields: []items.Field{{Kind: items.KindAPIKey, Value: value}}})
	noErr(t, err)
	st, err := x.e.NextHead(vault, x.d.Identity(), []*items.Sealed{s})
	noErr(t, err)
	_, err = x.e.WriteHead(x.n.ctx, vault, st, []*items.Sealed{s})
	noErr(t, err)
}

// enrolMachine runs 05 §10 steps 1–2: machine init with the owner's fingerprint as trust anchor, the owner's
// approval with the compared fingerprint, and the hand-over of the grant.
func enrolMachine(t *testing.T, n *net, owner *device, vault logs.ID) *machine.Machine {
	t.Helper()
	l := owner.d.Log()
	m, err := machine.Init(n.ctx, machine.InitParams{Store: sync.NewMemStore(),
		Platform: bytes.Repeat([]byte{0x24}, 32), Server: origin, Account: l.Account(),
		Trust: crypto.Fingerprint(l.GenesisKid()), Now: func() uint64 { return n.clock },
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			n.back.RegisterMachine(id.ID(), l.Account())
			return n.srv.Client("machine", id.ID()), nil
		}})
	noErr(t, err)
	req, err := m.Request("web-01")
	noErr(t, err)
	noErr(t, owner.e.SyncVaultLog(n.ctx, vault))
	vl := owner.e.VaultLog(vault)
	tk, err := owner.e.Keys().TK(items.ID(vault), 0)
	noErr(t, err)
	entry, g, err := machine.Approve(machine.ApproveParams{Vault: vl, Name: "prod", Identity: owner.d.Identity(),
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: m.Identity().Fingerprint(),
		TKs: []crypto.Secret{tk}, Now: n.clock})
	noErr(t, err)
	noErr(t, owner.e.AppendVault(n.ctx, vault, []*logs.Entry{entry}))
	n.back.SetRole(vault, m.Identity().ID(), memserver.RoleRead)
	noErr(t, m.Accept(g))
	return m
}

// TestRule_MS_CacheTTL: MS-3 and MS-4. The machine always asks the server first; it uses its encrypted cache only
// while the server is unreachable and the entry is younger than its TTL, and fails closed (error, no secrets) after
// expiry. A server that serves a state older than the cache is a rollback and never falls back to the cache. The
// machine never writes to the server (MK-3, read-only in v1).
func TestRule_MS_CacheTTL(t *testing.T) {
	n := newNet(t)
	owner := n.create("owner")
	vault := secretsVault(t, owner)
	item := logs.NewID()
	writeSecret(t, owner, vault, item, "PAYMENT_API_KEY", "v1")
	m := enrolMachine(t, n, owner, vault)
	calls := len(n.srv.Calls())
	tr := n.srv.Client("machine", m.Identity().ID())

	value := func(r *machine.Result) string {
		s, _ := r.Entry.Lookup("PAYMENT_API_KEY")
		v, _ := s.Value()
		return v
	}
	r, err := m.Secrets(n.ctx, tr, "prod")
	noErr(t, err)
	if r.Offline || value(r) != "v1" {
		t.Fatal("live fetch failed")
	}

	// Outage within the TTL: the cache serves the last accepted state.
	n.srv.Add(harness.Mutation{Name: "outage", Sel: harness.Sel{Clients: []string{"machine"}},
		Route: func(harness.Call, logs.ID) sync.Transport { return unreachable{} }})
	n.clock += machine.DefaultTTL - 1
	r, err = m.Secrets(n.ctx, tr, "prod")
	noErr(t, err)
	if !r.Offline || value(r) != "v1" {
		t.Fatal("cache not used during an outage within the TTL")
	}
	// After the TTL the machine fails closed.
	n.clock++
	r, err = m.Secrets(n.ctx, tr, "prod")
	if !errors.Is(err, machine.ErrExpired) || r != nil {
		t.Fatalf("expired cache: %v", err)
	}
	n.srv.Reset()

	// The server comes back and the owner rotates the secret; the machine sees it live.
	writeSecret(t, owner, vault, item, "PAYMENT_API_KEY", "v2")
	r, err = m.Secrets(n.ctx, tr, "prod")
	noErr(t, err)
	if r.Offline || value(r) != "v2" {
		t.Fatal("rotated secret not fetched")
	}

	// MS-4: the server serves the vault as it was before the rotation. Rejected; no fallback to the cache.
	n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"machine"}}, n.back, 3))
	r, err = m.Secrets(n.ctx, tr, "prod")
	if !errors.Is(err, sync.ErrRollback) || r != nil {
		t.Fatalf("rollback: %v", err)
	}
	n.srv.Reset()

	if w := n.writesBy("machine", calls); len(w) != 0 {
		t.Fatalf("machine wrote to the server: %v", w)
	}
}

// TestSync_MachineGrantDelivery (05 §10 MA-2, VL-6): the server delivers a machine's TK envelopes (OI-34) and can
// lie about them. An envelope of another vault, an envelope moved to another log position, a forged envelope or
// none at all is not accepted (AcceptFrom); the real one, wherever the server claims it belongs among decoys, is.
// A vault of another owner granted to the machine is refused by the trust anchor (MS-1).
func TestSync_MachineGrantDelivery(t *testing.T) {
	n := newNet(t)
	owner := n.create("laptop")
	prod, staging := secretsVault(t, owner), secretsVault(t, owner)
	writeSecret(t, owner, prod, logs.NewID(), "KEY", "prod-value")
	l := owner.d.Log()
	m, err := machine.Init(n.ctx, machine.InitParams{Store: sync.NewMemStore(),
		Platform: bytes.Repeat([]byte{0x25}, 32), Server: origin, Account: l.Account(),
		Trust: crypto.Fingerprint(l.GenesisKid()), Now: func() uint64 { return n.clock },
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			n.back.RegisterMachine(id.ID(), l.Account())
			return n.srv.Client("machine", id.ID()), nil
		}})
	noErr(t, err)
	grant := func(vault logs.ID) (uint64, []byte) {
		req, err := m.Request("web-01")
		noErr(t, err)
		noErr(t, owner.e.SyncVaultLog(n.ctx, vault))
		tk, err := owner.e.Keys().TK(items.ID(vault), 0)
		noErr(t, err)
		entry, g, err := machine.Approve(machine.ApproveParams{Vault: owner.e.VaultLog(vault), Name: "x",
			Identity: owner.d.Identity(), Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req,
			Typed: m.Identity().Fingerprint(), TKs: []crypto.Secret{tk}, Now: n.clock})
		noErr(t, err)
		noErr(t, owner.e.AppendVault(n.ctx, vault, []*logs.Entry{entry}))
		n.back.SetRole(vault, m.Identity().ID(), memserver.RoleRead)
		return entry.Seq, g.Envelope
	}
	pSeq, pEnv := grant(prod)
	sSeq, sEnv := grant(staging)
	tr := n.srv.Client("machine", m.Identity().ID())
	forged := bytes.Clone(pEnv)
	forged[len(forged)/2] ^= 1
	zero := uint64(0)
	for name, envs := range map[string][]sync.Envelope{
		"none":          nil,
		"other vault":   {{Payload: sEnv, LogSeq: &sSeq}},
		"moved":         {{Payload: pEnv, LogSeq: &zero}},
		"forged":        {{Payload: forged, LogSeq: &pSeq}},
		"other's entry": {{Payload: sEnv, LogSeq: &pSeq}},
	} {
		if _, err := m.AcceptFrom(n.ctx, tr, "prod", prod, envs); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if len(m.State().Grants) != 0 {
			t.Fatalf("%s: grant stored", name)
		}
	}
	r, err := m.AcceptFrom(n.ctx, tr, "prod", prod, []sync.Envelope{{Payload: sEnv, LogSeq: &pSeq},
		{Payload: forged, LogSeq: &pSeq}, {Payload: pEnv, LogSeq: &pSeq}})
	noErr(t, err)
	if v, _ := r.Entry.Secrets[0].Value(); v != "prod-value" {
		t.Fatalf("machine reads %q", v)
	}

	// Another account's vault, granted to the machine: the owner is not the trust anchor.
	other := n.create("stranger")
	foreign := secretsVault(t, other)
	n.back.SetRole(foreign, m.Identity().ID(), memserver.RoleRead)
	seq := uint64(1)
	if _, err := m.AcceptFrom(n.ctx, tr, "foreign", foreign, []sync.Envelope{{Payload: pEnv, LogSeq: &seq}}); !errors.Is(err, machine.ErrTrust) {
		t.Fatalf("foreign vault: %v", err)
	}
}

// TestRule_MS7_WithheldRotationKey (07 MS-7, 03 VL-6): after a rotation of the vault the server withholds the machine's
// envelope with the new key, or delivers one of another machine, an older one or a forged one instead. The machine asks
// once per read, returns no values (machine.ErrNoEnvelope, no fallback to the cache) and keeps nothing; with the real
// envelope it reads the entries of both epochs.
func TestRule_MS7_WithheldRotationKey(t *testing.T) {
	n := newNet(t)
	owner := n.create("owner")
	vault := secretsVault(t, owner)
	writeSecret(t, owner, vault, logs.NewID(), "OLD", "old-value")
	m, other := enrolMachine(t, n, owner, vault), enrolMachine(t, n, owner, vault)
	tr := n.srv.Client("machine", m.Identity().ID())
	_, err := m.Secrets(n.ctx, tr, "prod")
	noErr(t, err)
	noErr(t, owner.e.RotateVault(n.ctx, owner.d, vault))
	noErr(t, owner.e.RotateVault(n.ctx, owner.d, vault))
	writeSecret(t, owner, vault, logs.NewID(), "NEW", "new-value")

	foreign := n.back.MachineEnvelopes(vault, other.Identity().ID())
	fetches := func() int {
		k := 0
		for _, c := range n.srv.Calls() {
			if c.Client == "machine" && c.Op == harness.OpGetVaultEnvelopes {
				k++
			}
		}
		return k
	}
	for name, edit := range map[string]func(p *harness.Payload){
		"withheld":        func(p *harness.Payload) { p.Envelopes = nil },
		"another machine": func(p *harness.Payload) { p.Envelopes = foreign },
		"older":           func(p *harness.Payload) { p.Envelopes = p.Envelopes[:1] },
		"older, claimed to be the new one": func(p *harness.Payload) {
			p.Envelopes[1].Payload = p.Envelopes[0].Payload
		},
		"forged": func(p *harness.Payload) {
			b := bytes.Clone(p.Envelopes[1].Payload)
			b[len(b)/2] ^= 1
			p.Envelopes[1].Payload = b
		},
	} {
		before := fetches()
		n.srv.Add(harness.Mutation{Name: name, Sel: harness.Sel{Clients: []string{"machine"},
			Op: harness.OpGetVaultEnvelopes}, Edit: func(_ harness.Call, p *harness.Payload) { edit(p) }})
		r, err := m.Secrets(n.ctx, tr, "prod")
		if !errors.Is(err, machine.ErrNoEnvelope) || r != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := fetches() - before; got != 1 {
			t.Fatalf("%s: %d fetches", name, got)
		}
		n.srv.Reset()
	}
	r, err := m.Secrets(n.ctx, tr, "prod")
	noErr(t, err)
	for name, want := range map[string]string{"OLD": "old-value", "NEW": "new-value"} {
		s, _ := r.Entry.Lookup(name)
		if v, _ := s.Value(); v != want {
			t.Fatalf("%s: %q", name, v)
		}
	}
}
