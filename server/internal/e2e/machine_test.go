package e2e_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// TestMachineOverNetwork (spec/05 §10, OI-34): a machine asks the owner account for access, the owner's device
// compares the fingerprint, registers and pins the machine, grants it a secrets vault (vault-log grant, server
// grant, TK envelope) and answers; the machine signs in with its own bundle (SV-9), pins the owner's account, accepts
// the vault and reads the secret over TLS and Postgres. Its session reads nothing else and writes nothing. During an
// outage the cache serves the secret within the TTL and fails closed after it (MS-3).
func TestMachineOverNetwork(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	dA, out, err := account.Create(opts("laptop"))
	ok(t, err)
	sA, err := w.cl.CreateAccount(ctx, w.invite(), "alice", out.Account[0], keys(t, dA))
	ok(t, err)
	a := w.device(dA, sA, sync.JoinedGenesis, sync.StatusConfirmed)
	ok(t, a.e.Publish(ctx, out))
	_, err = a.e.LoadKeyring(ctx, dA)
	ok(t, err)
	a.write(logs.NewID(), "personal item") // the machine must not see it

	// A secrets vault with one secret.
	l := dA.Log()
	vault, tk := logs.NewID(), bytes.Repeat([]byte{0x33}, 32)
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}},
		Body: logs.VaultGenesisBody{Vault: vault, Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(),
			Genesis: l.GenesisKid()}}, Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(vault, 0, tk)}})
	ok(t, err)
	ok(t, a.e.AppendVault(ctx, vault, []*logs.Entry{g.Sign(dA.Identity())}))
	ok(t, a.e.AddTK(vault, 0, tk))
	a.writeIn(vault, logs.NewID(), &items.Plain{Type: items.TypeAPIKey, Title: "PAYMENT_API_KEY",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "s3cr3t"}}})

	// 1: the machine prepares its identity and sends its request (anonymous).
	platform := bytes.Repeat([]byte{0x24}, 32)
	prep, err := machine.Prepare(platform)
	ok(t, err)
	req, err := prep.Request("web-01")
	ok(t, err)
	anon := w.cl.Anonymous()
	// The server takes it only while a device of the owner holds the machine window open (MA-7).
	if _, err := anon.CreateMachineRequest(ctx, l.Account(), req.Machine, []byte(req.Encode())); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("machine request without a window: %v", err)
	}
	ok(t, sA.OpenMachineWindow(ctx))
	poll, err := anon.CreateMachineRequest(ctx, l.Account(), req.Machine, []byte(req.Encode()))
	ok(t, err)
	if _, err := w.cl.SignInMachine(ctx, l.Account(), req.Machine, prep.Identity().Keys()); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("sign-in before registration: %v", err)
	}

	// 2: the owner's device: list, compare the fingerprint, register, pin, grant, envelope, answer.
	reqs, err := sA.ListMachineRequests(ctx)
	ok(t, err)
	if len(reqs) != 1 {
		t.Fatalf("%d machine requests", len(reqs))
	}
	got, err := machine.DecodeRequest(string(reqs[0].Request))
	ok(t, err)
	ok(t, (&devicelayer.Session{Eng: a.e, D: dA, Conn: sA}).GrantVault(ctx, sA, devicelayer.VaultGrant{Request: got,
		Typed: prep.Identity().Fingerprint(), Vault: vault, Name: "prod", Waits: true, Now: 1}))

	// 3: the machine takes the answer, signs in, pins the owner's account (Init) and accepts the vault (step 4).
	ready, _, err := anon.TakeMachineResponse(ctx, req.Machine, poll)
	ok(t, err)
	if !ready {
		t.Fatal("no answer")
	}
	clock := uint64(1_900_000_000)
	now := func() uint64 { return clock }
	var ms *client.MachineSession
	st := sync.NewMemStore()
	m, err := machine.Init(ctx, machine.InitParams{Store: st, Prepared: prep, Server: w.url, Account: l.Account(),
		Trust: crypto.Fingerprint(l.GenesisKid()), TTL: 3600, Now: now,
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			s, err := w.cl.SignInMachine(ctx, l.Account(), id.ID(), id.Keys())
			ms = s
			return s, err
		}})
	ok(t, err)
	grants, err := ms.Grants(ctx)
	ok(t, err)
	if len(grants) != 1 || grants[0] != vault {
		t.Fatalf("grants %v", grants)
	}
	envs, err := ms.MachineEnvelopes(ctx, vault)
	ok(t, err)
	r, err := m.AcceptFrom(ctx, ms, "prod", vault, envs)
	ok(t, err)
	if len(r.Entry.Secrets) != 1 || r.Entry.Secrets[0].Name != "PAYMENT_API_KEY" {
		t.Fatalf("secrets %+v", r.Entry.Secrets)
	}
	if v, _ := r.Entry.Secrets[0].Value(); v != "s3cr3t" || r.Offline {
		t.Fatalf("live value %q offline %v", v, r.Offline)
	}

	// The machine session reads only what it was granted and writes nothing (MA-4).
	pv, _ := l.PersonalVault()
	if _, err := ms.GetLog(ctx, logs.LogID{Kind: logs.KindVault, ID: pv}, 0); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("personal vault log: %v", err)
	}
	if _, err := ms.GetHeads(ctx, pv, 0); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("personal vault heads: %v", err)
	}
	if _, err := ms.MachineEnvelopes(ctx, pv); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("envelopes of an ungranted vault: %v", err)
	}

	// A second live read, then an outage: the cache within the TTL, fail closed after it.
	r, err = m.Secrets(ctx, ms, "prod")
	ok(t, err)
	if r.Offline {
		t.Fatal("offline while the server is up")
	}

	// The owner rotates the vault: the machine fetches its envelope with the new key (07 MS-7).
	ok(t, a.e.RotateVault(ctx, dA, vault))
	a.writeIn(vault, logs.NewID(), &items.Plain{Type: items.TypeAPIKey, Title: "NEW_KEY",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "after"}}})
	r, err = m.Secrets(ctx, ms, "prod")
	ok(t, err)
	fresh, _ := r.Entry.Lookup("NEW_KEY")
	if v, _ := fresh.Value(); v != "after" || len(r.Entry.Secrets) != 2 {
		t.Fatalf("after the rotation: %q, %d secrets", v, len(r.Entry.Secrets))
	}
	w.srv.Close()
	clock += 1800
	r, err = m.Secrets(ctx, ms, "prod")
	ok(t, err)
	old, _ := r.Entry.Lookup("PAYMENT_API_KEY")
	if v, _ := old.Value(); !r.Offline || v != "s3cr3t" {
		t.Fatalf("outage within the TTL: offline %v value %q", r.Offline, v)
	}
	clock += 3600
	if _, err := m.Secrets(ctx, ms, "prod"); !errors.Is(err, machine.ErrExpired) {
		t.Fatalf("outage after the TTL: %v", err)
	}
}

// cutEnvelope is a connection that breaks off before the machine's envelope.
type cutEnvelope struct{ devicelayer.Conn }

func (cutEnvelope) PutMachineEnvelope(context.Context, logs.ID, logs.ID, uint64, []byte) (uint64, error) {
	return 0, client.ErrUnavailable
}

// TestMachineBrokenOffAndRemoved (05 MA-5): a grant that broke off after its entry is completed by a second run, and a removal
// ends the machine's access and leaves the owner a vault with a new key.
func TestMachineBrokenOffAndRemoved(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	a := w.newAccount("alice")
	l := a.d.Log()
	vault, err := a.e.CreateVault(ctx, a.d, logs.VaultSecrets, nil)
	ok(t, err)
	_, err = a.e.SyncVault(ctx, vault)
	ok(t, err)
	a.writeIn(vault, logs.NewID(), &items.Plain{Type: items.TypeAPIKey, Title: "ssh-ca",
		Fields: []items.Field{{Kind: items.KindAPIKey, Value: "s3cr3t"}}})
	prep, err := machine.Prepare(bytes.Repeat([]byte{0x25}, 32))
	ok(t, err)
	req, err := prep.Request("broker")
	ok(t, err)
	ok(t, a.s.OpenMachineWindow(ctx))
	_, err = w.cl.Anonymous().CreateMachineRequest(ctx, l.Account(), req.Machine, []byte(req.Encode()))
	ok(t, err)
	grant := devicelayer.VaultGrant{Request: req, Typed: req.Fingerprint(), Vault: vault, Name: "broker", Waits: true, Now: 1}
	layer := &devicelayer.Session{Eng: a.e, D: a.d, Conn: cutEnvelope{a.s}}
	if err := layer.GrantVault(ctx, a.s, grant); !errors.Is(err, client.ErrUnavailable) {
		t.Fatalf("broken off: %v", err)
	}
	layer.Conn = a.s
	ok(t, layer.GrantVault(ctx, a.s, grant))

	m, err := machine.Init(ctx, machine.InitParams{Store: sync.NewMemStore(), Prepared: prep, Server: w.url, Account: l.Account(),
		Trust: crypto.Fingerprint(l.GenesisKid()), TTL: 3600, Now: func() uint64 { return 1_900_000_000 },
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			return w.cl.SignInMachine(ctx, l.Account(), id.ID(), id.Keys())
		}})
	ok(t, err)
	ms, err := w.cl.SignInMachine(ctx, l.Account(), req.Machine, prep.Identity().Keys())
	ok(t, err)
	envs, err := ms.MachineEnvelopes(ctx, vault)
	ok(t, err)
	r, err := m.AcceptFrom(ctx, ms, "broker", vault, envs)
	ok(t, err)
	if len(r.Entry.Secrets) != 1 || r.Entry.Secrets[0].Name != "ssh-ca" {
		t.Fatalf("secrets %+v", r.Entry.Secrets)
	}

	epoch := a.e.VaultLog(vault).Epoch()
	ok(t, layer.RemoveMachine(ctx, a.s, req.Machine, []logs.ID{vault}))
	if _, err := ms.GetHeads(ctx, vault, 0); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("a removed machine: %v", err)
	}
	if got := a.e.VaultLog(vault); got.Epoch() != epoch+1 || len(devicelayer.Readers(got)) != 0 {
		t.Fatalf("epoch %d after %d, readers %d", got.Epoch(), epoch, len(devicelayer.Readers(got)))
	}
	a.writeIn(vault, logs.NewID(), note("after"))
}

// TestMachineRevoked: a revoked machine cannot sign in and its session ends; a machine of another account is
// refused.
func TestMachineRevoked(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	dA, out, err := account.Create(opts("laptop"))
	ok(t, err)
	sA, err := w.cl.CreateAccount(ctx, w.invite(), "alice", out.Account[0], keys(t, dA))
	ok(t, err)
	acct := dA.Log().Account()
	mid, mk := logs.NewID(), crypto.GenerateAuthorityKeys()
	ok(t, sA.RegisterMachine(ctx, mid, mk.Bundle()))
	ms, err := w.cl.SignInMachine(ctx, acct, mid, mk)
	ok(t, err)
	if _, err := w.cl.SignInMachine(ctx, logs.NewID(), mid, mk); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("sign-in for another account: %v", err)
	}
	ok(t, sA.RevokeMachine(ctx, mid))
	if _, err := ms.Grants(ctx); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("session of a revoked machine: %v", err)
	}
	// symbolon-proxy drops an open approval on this answer (23 PX-21): it is not "unreachable".
	if _, err := ms.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0); !errors.Is(err, client.ErrUnauthenticated) ||
		errors.Is(err, machine.ErrUnreachable) {
		t.Fatalf("account log for a revoked machine: %v", err)
	}
	if _, err := w.cl.SignInMachine(ctx, acct, mid, mk); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("sign-in of a revoked machine: %v", err)
	}
	list, err := sA.ListMachines(ctx)
	ok(t, err)
	if len(list) != 1 || !list[0].Revoked {
		t.Fatalf("machines %+v", list)
	}
}
