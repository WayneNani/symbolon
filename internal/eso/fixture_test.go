package eso

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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

const origin = "https://vault.example.org"

var (
	devKEK   = bytes.Repeat([]byte{0x42}, 32)
	platform = crypto.Secret(bytes.Repeat([]byte{0x24}, 32))
)

// world is one honest server, a clock, an admin account with a secrets vault, its engine and a machine that reads
// the vault under the local name "prod".
type world struct {
	t     testing.TB
	ctx   context.Context
	clock uint64
	srv   *memserver.Server
	admin *account.Device
	e     *sync.Engine
	vault logs.ID
	m     *machine.Machine
	store sync.Store
}

// newWorld builds the world; dir is the machine's directory (a FileStore) or "" for a memory store.
func newWorld(t testing.TB, dir string) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), clock: 1_000_000}
	w.srv = memserver.New(func() uint64 { return w.clock })
	d, out, err := account.Create(account.Options{Platform: devKEK, Storage: logs.StorageSoftware, Name: "admin"})
	ok(t, err)
	w.admin = d
	w.e, err = sync.Open(sync.Config{Transport: w.srv.Session(d.Log().Account()), Store: sync.NewMemStore(),
		StateKey: bytes.Repeat([]byte{0x17}, 32), Account: d, Holder: d.Authority(), Server: origin,
		Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: w.now})
	ok(t, err)
	ok(t, w.e.Publish(w.ctx, out))
	_, err = w.e.LoadKeyring(w.ctx, d)
	ok(t, err)
	w.vault = w.secretsVault()
	w.store = sync.Store(sync.NewMemStore())
	if dir != "" {
		ok(t, os.MkdirAll(dir, 0o700))
		w.store = sync.FileStore{Dir: dir}
	}
	l := d.Log()
	w.m, err = machine.Init(w.ctx, machine.InitParams{Store: w.store, Platform: platform, Server: origin,
		Account: l.Account(), Trust: crypto.Fingerprint(l.GenesisKid()), Now: w.now,
		Dial: func(id *machine.Identity) (sync.Transport, error) {
			w.srv.RegisterMachine(id.ID(), l.Account())
			return w.srv.Session(id.ID()), nil
		}})
	ok(t, err)
	w.approve("prod")
	return w
}

func (w *world) now() uint64 { return w.clock }

// time returns the world clock as a time.
func (w *world) time() time.Time { return time.Unix(int64(w.clock), 0) }

func (w *world) secretsVault() logs.ID {
	w.t.Helper()
	v, tk := logs.NewID(), crypto.Secret(bytes.Repeat([]byte{0x33}, 32))
	l := w.admin.Log()
	g, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: v}, Type: logs.TypeGenesis,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}},
		Body: logs.VaultGenesisBody{Vault: v, Owner: logs.Owner{Account: &logs.AccountRef{Account: l.Account(),
			Genesis: l.GenesisKid()}}, Kind: logs.VaultSecrets, TKCommit: logs.TKCommit(v, 0, tk)}})
	ok(w.t, err)
	ok(w.t, w.e.AppendVault(w.ctx, v, []*logs.Entry{g.Sign(w.admin.Identity())}))
	ok(w.t, w.e.AddTK(v, 0, tk))
	return v
}

// approve grants the machine read access to the vault and hands the grant to it under name.
func (w *world) approve(name string) {
	w.t.Helper()
	req, err := w.m.Request("k8s-prod")
	ok(w.t, err)
	ok(w.t, w.e.SyncVaultLog(w.ctx, w.vault))
	vl := w.e.VaultLog(w.vault)
	tk, err := w.e.Keys().TK(items.ID(w.vault), 0)
	ok(w.t, err)
	l := w.admin.Log()
	entry, g, err := machine.Approve(machine.ApproveParams{Vault: vl, Name: name, Identity: w.admin.Identity(),
		Signer: logs.Signer{Account: l.Account(), Ref: l.Head()}, Request: req, Typed: w.m.Identity().Fingerprint(),
		TKs: []crypto.Secret{tk}, Now: w.clock})
	ok(w.t, err)
	ok(w.t, w.e.AppendVault(w.ctx, w.vault, []*logs.Entry{entry}))
	w.srv.SetRole(w.vault, w.m.Identity().ID(), memserver.RoleRead)
	ok(w.t, w.m.Accept(g))
}

// write writes one item revision.
func (w *world) write(item logs.ID, p *items.Plain) {
	w.t.Helper()
	_, err := w.e.SyncVault(w.ctx, w.vault)
	ok(w.t, err)
	pos, epoch := w.e.Position(w.vault)
	tk, err := w.e.Keys().TK(items.ID(w.vault), epoch)
	ok(w.t, err)
	s, err := items.Seal(w.e.VaultState(w.vault).NextRevisionKey(items.ID(item)), tk, w.admin.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: w.e.Author()}, p)
	ok(w.t, err)
	st, err := w.e.NextHead(w.vault, w.admin.Identity(), []*items.Sealed{s})
	ok(w.t, err)
	_, err = w.e.WriteHead(w.ctx, w.vault, st, []*items.Sealed{s})
	ok(w.t, err)
}

func apiKey(name, value string) *items.Plain {
	return &items.Plain{Type: items.TypeAPIKey, Title: name, Fields: []items.Field{{Kind: items.KindAPIKey, Value: value}}}
}

// session is the machine's honest transport.
func (w *world) session() sync.Transport { return w.srv.Session(w.m.Identity().ID()) }

// dialer returns a Dialer over tr (nil: the honest session).
func (w *world) dialer(tr func() (sync.Transport, error)) Dialer {
	return func(context.Context) (sync.Transport, error) {
		if tr != nil {
			return tr()
		}
		return w.session(), nil
	}
}

// writeSeed writes the seed files of the machine directory dir (a FileStore of newWorld) into seed.
func writeSeed(t testing.TB, dir, seed string) {
	t.Helper()
	ok(t, os.MkdirAll(seed, 0o700))
	ok(t, os.WriteFile(filepath.Join(seed, SeedPlatform), platform, 0o600))
	for _, f := range []string{SeedIdentity, SeedState} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		ok(t, err)
		ok(t, os.WriteFile(filepath.Join(seed, f), b, 0o600))
	}
}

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

// hook is a transport that overrides single calls of an inner transport.
type hook struct {
	sync.Transport
	getBlobs func(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error)
}

func (h hook) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	return h.getBlobs(ctx, v, refs)
}
