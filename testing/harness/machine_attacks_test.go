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
	rev := uint64(0)
	if tr, found := x.e.VaultState(vault).Lookup(items.ID(item)); found {
		rev = tr.Rev + 1
	}
	pos, epoch := x.e.Position(vault)
	tk, err := x.e.Keys().TK(items.ID(vault), epoch)
	noErr(t, err)
	s, err := items.Seal(items.NewRevisionKey(items.ID(vault), items.ID(item), rev), tk, x.d.Identity(),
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
		Dial: func(id *machine.Identity) (sync.Transport, error) { return n.srv.Client("machine", id.ID()), nil }})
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
