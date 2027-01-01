package sync_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const (
	origin     = "https://vault.example.org"
	treeOrigin = "vault.example.org/symbolon-tlog/1"
)

var kek = bytes.Repeat([]byte{0x42}, 32)

func opts(name string) account.Options {
	return account.Options{Platform: kek, Storage: logs.StorageHardware, Name: name, Generation: testGeneration}
}

// world is one honest server and a clock.
type world struct {
	t         testing.TB
	ctx       context.Context
	clock     uint64
	srv       *memserver.Server
	witnesses []tlog.Cosigner // allowed by the server (transparency_test.go)
}

func newWorld(t testing.TB) *world {
	w := &world{t: t, ctx: context.Background(), clock: 1_000_000}
	w.srv = memserver.New(func() uint64 { return w.clock })
	w.srv.SetTransparency(treeOrigin)
	return w
}

// dev is one device: its account device, transport, store, state key and engine.
type dev struct {
	w      *world
	d      *account.Device
	tr     sync.Transport
	ahead  sync.AheadTransport // sync.Config.Ahead from the next start on; nil: that of a session of memserver
	alone  bool                // no sync.Config.Ahead: every request goes alone, as with a test's own transport
	store  *sync.MemStore
	key    crypto.Secret
	e      *sync.Engine
	vault  logs.ID // personal vault
	holder logs.ID
	rpid   string // sync.Config.RPID for a new state

	confirm func(*sync.BrokenHeadsError) bool // sync.Config.ConfirmBroken, from the next start on
}

// create creates an account on its first device and publishes it.
func (w *world) create(name string) *dev {
	w.t.Helper()
	d, out, err := account.Create(opts(name))
	ok(w.t, err)
	x := w.device(d, w.srv.Session(d.Log().Account()), sync.JoinedGenesis)
	ok(w.t, x.e.Publish(w.ctx, out))
	n, err := x.e.LoadKeyring(w.ctx, d)
	ok(w.t, err)
	if n != 1 {
		w.t.Fatalf("keyring: %d keys", n)
	}
	return x
}

// device opens an engine for an existing account device.
func (w *world) device(d *account.Device, tr sync.Transport, joined string) *dev {
	w.t.Helper()
	pv, _ := d.Log().PersonalVault()
	x := &dev{w: w, d: d, tr: tr, store: sync.NewMemStore(), key: bytes.Repeat([]byte{0x17}, 32), vault: pv,
		holder: d.Authority()}
	x.reopen()
	_ = joined
	return x
}

func (x *dev) config() sync.Config {
	c := sync.Config{Transport: x.tr, Ahead: x.ahead, Store: x.store, StateKey: x.key, Account: x.d, Holder: x.holder,
		Server: origin, Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed, Now: func() uint64 { return x.w.clock },
		RPID: x.rpid, ConfirmBroken: x.confirm}
	if s, ok := x.tr.(*memserver.Session); ok && x.ahead == nil && !x.alone {
		a := s.Ahead()
		c.Transport, c.Ahead = a, a
	}
	return c
}

// reopen opens the engine again from the store (a restart).
func (x *dev) reopen() {
	x.w.t.Helper()
	e, err := sync.Open(x.config())
	ok(x.w.t, err)
	x.e = e
}

// accepts makes the owner of a vault a contact of x, as the user does before the first use of the vault (05 SH-11).
func (x *dev) accepts(owner *dev) {
	x.w.t.Helper()
	_, err := x.e.AcceptOwner(x.w.ctx, owner.d.Log().Ref())
	ok(x.w.t, err)
}

// write seals a revision of item in the personal vault and writes a head.
func (x *dev) write(item logs.ID, plain *items.Plain) []*items.Revision {
	x.w.t.Helper()
	return x.writeIn(x.vault, item, plain)
}

func (x *dev) writeIn(vault, item logs.ID, plain *items.Plain) []*items.Revision {
	x.w.t.Helper()
	revs, err := x.tryWrite(vault, item, plain)
	ok(x.w.t, err)
	return revs
}

func (x *dev) tryWrite(vault, item logs.ID, plain *items.Plain) ([]*items.Revision, error) {
	s := x.seal(vault, item, plain)
	st, err := x.e.NextHead(vault, x.d.Identity(), []*items.Sealed{s})
	if err != nil {
		return nil, err
	}
	return x.e.WriteHead(x.w.ctx, vault, st, []*items.Sealed{s})
}

func (x *dev) seal(vault, item logs.ID, plain *items.Plain) *items.Sealed {
	x.w.t.Helper()
	vs := x.e.VaultState(vault)
	pos, epoch := x.e.Position(vault)
	tk, err := x.e.Keys().TK(items.ID(vault), epoch)
	ok(x.w.t, err)
	s, err := items.Seal(vs.NextRevisionKey(items.ID(item)), tk, x.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()}, plain)
	ok(x.w.t, err)
	return s
}

func login(title string) *items.Plain {
	return &items.Plain{Type: items.TypeLogin, Title: title, URLs: []string{"https://example.org"}}
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t testing.TB, err error, targets ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want %v", targets)
	}
	for _, target := range targets {
		if !errors.Is(err, target) {
			t.Fatalf("got %v, want %v", err, target)
		}
	}
}

// faulty is a Transport whose calls fail when hook returns an error for the operation and id.
type faulty struct {
	sync.Transport
	hook func(op string, id logs.ID) error
}

func (f *faulty) err(op string, id logs.ID) error {
	if f.hook == nil {
		return nil
	}
	return f.hook(op, id)
}

func (f *faulty) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if err := f.err("GetLog", id.ID); err != nil {
		return nil, err
	}
	return f.Transport.GetLog(ctx, id, from)
}

func (f *faulty) CreatePairing(ctx context.Context, pid, account logs.ID, request []byte) ([]byte, error) {
	if err := f.err("CreatePairing", pid); err != nil {
		return nil, err
	}
	return f.Transport.CreatePairing(ctx, pid, account, request)
}

func (f *faulty) OpenPairingWindow(ctx context.Context) error {
	if err := f.err("OpenPairingWindow", logs.ID{}); err != nil {
		return err
	}
	return f.Transport.OpenPairingWindow(ctx)
}

func (f *faulty) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if err := f.err("AppendLog", id.ID); err != nil {
		return err
	}
	return f.Transport.AppendLog(ctx, id, e)
}

func (f *faulty) CreateVault(ctx context.Context, v logs.ID) error {
	if err := f.err("CreateVault", v); err != nil {
		return err
	}
	return f.Transport.CreateVault(ctx, v)
}

func (f *faulty) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	if err := f.err("GetHeads", v); err != nil {
		return sync.HeadPage{}, err
	}
	return f.Transport.GetHeads(ctx, v, from)
}

func (f *faulty) PutHead(ctx context.Context, v logs.ID, h sync.HeadAppend) error {
	if err := f.err("PutHead", v); err != nil {
		return err
	}
	return f.Transport.PutHead(ctx, v, h)
}

func (f *faulty) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	if err := f.err("GetBlobs", v); err != nil {
		return nil, err
	}
	return f.Transport.GetBlobs(ctx, v, refs)
}

func (f *faulty) PutBlobs(ctx context.Context, v logs.ID, b ...sync.BlobData) error {
	if err := f.err("PutBlobs", v); err != nil {
		return err
	}
	return f.Transport.PutBlobs(ctx, v, b...)
}

func (f *faulty) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	if err := f.err("PutEnvelope", logs.ID{}); err != nil {
		return 0, err
	}
	return f.Transport.PutEnvelope(ctx, e)
}

func (f *faulty) GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	if err := f.err("GetEnvelopes", logs.ID{}); err != nil {
		return nil, err
	}
	return f.Transport.GetEnvelopes(ctx, recipient, after)
}

func (f *faulty) CompletePairing(ctx context.Context, pid logs.ID, response []byte) error {
	if err := f.err("CompletePairing", pid); err != nil {
		return err
	}
	return f.Transport.CompletePairing(ctx, pid, response)
}

func (f *faulty) CompleteConfirmation(ctx context.Context, cid logs.ID, response []byte) error {
	if err := f.err("CompleteConfirmation", cid); err != nil {
		return err
	}
	return f.Transport.CompleteConfirmation(ctx, cid, response)
}

func (f *faulty) PutGossip(ctx context.Context, rec []byte) error {
	if err := f.err("PutGossip", logs.ID{}); err != nil {
		return err
	}
	return f.Transport.PutGossip(ctx, rec)
}

func (f *faulty) GetGossip(ctx context.Context) ([][]byte, error) {
	if err := f.err("GetGossip", logs.ID{}); err != nil {
		return nil, err
	}
	return f.Transport.GetGossip(ctx)
}

func (f *faulty) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	if err := f.err("ListVaults", logs.ID{}); err != nil {
		return nil, err
	}
	return f.Transport.ListVaults(ctx)
}

func (f *faulty) ListVaultMembers(ctx context.Context, v logs.ID) ([]sync.Membership, error) {
	if err := f.err("ListVaultMembers", v); err != nil {
		return nil, err
	}
	return f.Transport.ListVaultMembers(ctx, v)
}

func (f *faulty) SetVaultMember(ctx context.Context, v, account logs.ID, role string, logSeq uint64) error {
	if err := f.err("SetVaultMember", v); err != nil {
		return err
	}
	return f.Transport.SetVaultMember(ctx, v, account, role, logSeq)
}

func (f *faulty) PutVaultEnvelope(ctx context.Context, v, account logs.ID, seq uint64, payload []byte) (uint64, error) {
	if err := f.err("PutVaultEnvelope", v); err != nil {
		return 0, err
	}
	return f.Transport.PutVaultEnvelope(ctx, v, account, seq, payload)
}

func (f *faulty) GetVaultEnvelopes(ctx context.Context, v logs.ID, after uint64) ([]sync.Envelope, error) {
	if err := f.err("GetVaultEnvelopes", v); err != nil {
		return nil, err
	}
	return f.Transport.GetVaultEnvelopes(ctx, v, after)
}

func (f *faulty) PutMachineEnvelope(ctx context.Context, v, m logs.ID, seq uint64, payload []byte) (uint64, error) {
	if err := f.err("PutMachineEnvelope", v); err != nil {
		return 0, err
	}
	return f.Transport.PutMachineEnvelope(ctx, v, m, seq, payload)
}

func (f *faulty) CreateOrg(ctx context.Context, org logs.ID) error {
	if err := f.err("CreateOrg", org); err != nil {
		return err
	}
	return f.Transport.CreateOrg(ctx, org)
}

func (f *faulty) SetOrgMember(ctx context.Context, org, account logs.ID, role string) error {
	if err := f.err("SetOrgMember", org); err != nil {
		return err
	}
	return f.Transport.SetOrgMember(ctx, org, account, role)
}

func (f *faulty) CreateOrgInvite(ctx context.Context, org, inv logs.ID, h logs.Hash) error {
	if err := f.err("CreateOrgInvite", org); err != nil {
		return err
	}
	return f.Transport.CreateOrgInvite(ctx, org, inv, h)
}

func (f *faulty) RedeemOrgInvite(ctx context.Context, org logs.ID, secret []byte) error {
	if err := f.err("RedeemOrgInvite", org); err != nil {
		return err
	}
	return f.Transport.RedeemOrgInvite(ctx, org, secret)
}

func (f *faulty) ListOrgInvites(ctx context.Context, org logs.ID) ([]sync.OrgInvite, error) {
	if err := f.err("ListOrgInvites", org); err != nil {
		return nil, err
	}
	return f.Transport.ListOrgInvites(ctx, org)
}

var errBoom = errors.New("boom")

// failOn returns a hook that fails the named operation (for any id, or only for id if given).
func failOn(op string, id ...logs.ID) func(string, logs.ID) error {
	return func(o string, got logs.ID) error {
		if o != op {
			return nil
		}
		if len(id) > 0 && id[0] != got {
			return nil
		}
		return errBoom
	}
}

// failingStore is a Store whose Load or Save fails.
type failingStore struct {
	sync.Store
	load, save error
}

func (s failingStore) Load(name string) ([]byte, error) {
	if s.load != nil {
		return nil, s.load
	}
	return s.Store.Load(name)
}

func (s failingStore) Save(name string, b []byte) error {
	if s.save != nil {
		return s.save
	}
	return s.Store.Save(name, b)
}

// withFaults reopens the device's engine over a faulty transport (and store) and returns the transport.
func (x *dev) withFaults(hook func(string, logs.ID) error) *faulty {
	f := &faulty{Transport: x.tr, hook: hook}
	cfg := x.config()
	cfg.Transport, cfg.Ahead = f, nil
	e, err := sync.Open(cfg)
	ok(x.w.t, err)
	x.e = e
	return f
}

// open opens an engine with a modified config.
func (x *dev) open(mod func(*sync.Config)) (*sync.Engine, error) {
	cfg := x.config()
	tr := cfg.Transport
	mod(&cfg)
	if cfg.Transport != tr {
		cfg.Ahead = nil
	}
	return sync.Open(cfg)
}

// pair pairs a new device through x with the sync pairing helpers and returns it with the handover merged.
func (x *dev) pair(name string) *dev {
	x.w.t.Helper()
	w := x.w
	acct := x.d.Log().Account()
	n, err := account.StartPairing(acct, opts(name))
	ok(w.t, err)
	ok(w.t, x.e.OpenPairingWindow(w.ctx)) // x starts "add device" first (05 PR-11)
	tr := w.srv.Session(acct)
	poll, err := sync.StartPairing(w.ctx, tr, n, acct)
	ok(w.t, err)
	ok(w.t, x.e.ApprovePairing(w.ctx, x.d, n.Code(), func(*account.PairingRequest) bool { return true }))
	d, handover, err := sync.FinishPairing(w.ctx, tr, n, acct, poll)
	ok(w.t, err)
	y := w.device(d, tr, sync.JoinedPairing)
	_, err = y.e.LoadKeyring(w.ctx, d)
	ok(w.t, err)
	ok(w.t, y.e.LoadIdentity(w.ctx, d))
	_, err = y.e.MergeHandover(w.ctx, handover)
	ok(w.t, err)
	return y
}

// stealKeys returns a device's authority keys from its local key material (an attacker on the device).
func stealKeys(t testing.TB, d *account.Device) *crypto.AuthorityKeys {
	t.Helper()
	ad, err := cbor.Marshal(struct {
		Authority logs.ID `cbor:"authority"`
	}{d.Authority()})
	ok(t, err)
	dk, err := account.DeviceKEK(kek, d.Authority())
	ok(t, err)
	k, err := crypto.UnwrapAuthority(dk, "authority", ad, d.LocalKeys().AuthorityWrap)
	ok(t, err)
	return k
}

// accountEntry builds the next account-log entry after the given entries, signed by keys.
func accountEntry(t testing.TB, acct logs.ID, prev *logs.Entry, typ string, body any, keys ...*crypto.AuthorityKeys) *logs.Entry {
	t.Helper()
	h := prev.Hash()
	e, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindAccount, ID: acct}, Seq: prev.Seq + 1, Prev: &h,
		Type: typ, Body: body})
	ok(t, err)
	return e.Sign(keys...)
}

// vaultEntry builds a vault-log entry after prev (nil for the genesis), signed by the signer's current identity at
// its account-log head.
func vaultEntry(t testing.TB, vault logs.ID, prev *logs.Entry, signer *dev, typ string, body any) *logs.Entry {
	t.Helper()
	l := signer.d.Log()
	d := logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}}}
	if prev != nil {
		h := prev.Hash()
		d.Seq, d.Prev, d.OrgRef = prev.Seq+1, &h, prev.OrgRef
	}
	e, err := logs.NewEntry(d)
	ok(t, err)
	return e.Sign(signer.d.Identity())
}

// sharedVault is a vault owned by a, with b granted role write.
type sharedVault struct {
	id      logs.ID
	tk      crypto.Secret
	entries []*logs.Entry
}

func (v *sharedVault) last() *logs.Entry { return v.entries[len(v.entries)-1] }

// share creates a shared vault of a with a grant to b (write), who accepts a as its owner, and gives both the TK.
func share(t testing.TB, a, b *dev) *sharedVault {
	t.Helper()
	w := a.w
	v := &sharedVault{id: logs.NewID(), tk: bytes.Repeat([]byte{0x33}, 32)}
	al := a.d.Log()
	g := vaultEntry(t, v.id, nil, a, logs.TypeGenesis, logs.VaultGenesisBody{Vault: v.id,
		Owner: logs.Owner{Account: &logs.AccountRef{Account: al.Account(), Genesis: al.GenesisKid()}},
		Kind:  logs.VaultShared, TKCommit: logs.TKCommit(v.id, 0, v.tk)})
	bl := b.d.Log()
	payload, err := cbor.Marshal(logs.TKPayload{First: 0, TKs: [][]byte{v.tk}})
	ok(t, err)
	env, err := crypto.SCSeal(a.d.Identity(), b.d.Identity().Bundle(), logs.TKContextBytes(v.id, 0, bl.Account()), payload)
	ok(t, err)
	gr := vaultEntry(t, v.id, g, a, logs.TypeGrant, logs.GrantBody{
		Principal: logs.Principal{Account: &logs.AccountRef{Account: bl.Account(), Genesis: bl.GenesisKid()}},
		Bundle:    logs.KeyOf(b.d.Identity().Bundle()), Role: logs.RoleWrite, Epoch: 0, Envelope: logs.HashOf(env)})
	v.entries = []*logs.Entry{g, gr}
	ok(t, a.e.AppendVault(w.ctx, v.id, v.entries[:1]))
	w.srv.SetRole(v.id, bl.Account(), "write") // the server's access mirror lets a read b's account log (05 §8)
	ok(t, a.e.AppendVault(w.ctx, v.id, v.entries[1:]))
	ok(t, a.e.AddTK(v.id, 0, v.tk))
	b.accepts(a)
	_, err = b.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	ok(t, b.e.Keys().AddEnvelope(b.e.VaultLog(v.id), b.d.Identity(), bl.Account(), gr.Hash(), env))
	return v
}

// appendTo appends one vault entry by signer and syncs the signer's engine.
func (v *sharedVault) appendTo(t testing.TB, signer *dev, typ string, body any) *logs.Entry {
	t.Helper()
	e := vaultEntry(t, v.id, v.last(), signer, typ, body)
	ok(t, signer.e.AppendVault(signer.w.ctx, v.id, []*logs.Entry{e}))
	v.entries = append(v.entries, e)
	return e
}

// testGen returns the generation of the tests' accounts: testGeneration, or generation 1 for 0.
func testGen() uint64 {
	if testGeneration == 0 {
		return crypto.Generation
	}
	return testGeneration
}
