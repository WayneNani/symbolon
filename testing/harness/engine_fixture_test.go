package harness_test

// Fixture for end-to-end scenarios: simulated devices with their own client state (core/sync Engine) that talk to
// one harness.Server over an honest memserver. Each device is a named client, so mutations can target it.

import (
	"bytes"
	"context"
	"errors"
	stdsync "sync"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const origin = "https://vault.example.org"

// net is one harness server with an honest backend and an injected clock.
type net struct {
	t     testing.TB
	ctx   context.Context
	clock uint64
	back  *memserver.Server
	srv   *harness.Server

	allowed []tlog.Cosigner // by the server (transparency_attacks_test.go)
}

func newNet(t testing.TB) *net {
	n := &net{t: t, ctx: context.Background(), clock: 1_000_000}
	n.back = memserver.New(func() uint64 { return n.clock })
	n.srv = harness.New(n.back)
	return n
}

// device is one simulated device: its account device, engine and client name.
type device struct {
	n     *net
	name  string
	d     *account.Device
	e     *sync.Engine
	store *sync.MemStore
	vault logs.ID
	rpid  string // sync.Config.RPID for a new state

	confirm func(*sync.BrokenHeadsError) bool // sync.Config.ConfirmBroken, from the next start on
}

// servedEnd is what an entry of a vault names as the end of the head chain (04 HD-12): the last head that the server
// serves.
func servedEnd(t testing.TB, tr sync.Transport, vault logs.ID) logs.HeadBinding {
	t.Helper()
	page, err := tr.GetHeads(bgCtx, vault, 0)
	noErr(t, err)
	return harness.EndOf(page.Records, logs.NoHead())
}

func (n *net) acct(d *account.Device) logs.ID { return d.Log().Account() }

// create creates an account on its first device and publishes it.
func (n *net) create(name string) *device {
	n.t.Helper()
	d, out, err := account.Create(logsOpts(name))
	noErr(n.t, err)
	x := n.attach(name, d)
	noErr(n.t, x.e.Publish(n.ctx, out))
	_, err = x.e.LoadKeyring(n.ctx, d)
	noErr(n.t, err)
	return x
}

// attach opens an engine for an account device as the named client.
func (n *net) attach(name string, d *account.Device) *device {
	n.t.Helper()
	pv, _ := d.Log().PersonalVault()
	x := &device{n: n, name: name, d: d, store: sync.NewMemStore(), vault: pv}
	x.reopen()
	return x
}

func (x *device) transport() sync.Transport { return x.n.srv.Client(x.name, x.n.acct(x.d)) }

func (x *device) reopen() {
	x.n.t.Helper()
	e, err := sync.Open(sync.Config{Transport: x.transport(), Store: x.store, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: x.d, Holder: x.d.Authority(), Server: origin, Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed,
		Now: func() uint64 { return x.n.clock }, RPID: x.rpid, ConfirmBroken: x.confirm})
	noErr(x.n.t, err)
	x.e = e
}

// pair pairs a new device through x with the transport-level pairing of core/sync.
func (x *device) pair(name string) *device {
	x.n.t.Helper()
	n := x.n
	acct := n.acct(x.d)
	nd, err := account.StartPairing(acct, logsOpts(name))
	noErr(n.t, err)
	tr := n.srv.Client(name, acct)
	noErr(n.t, x.e.OpenPairingWindow(n.ctx)) // "add device" on x first (05 PR-11)
	poll, err := sync.StartPairing(n.ctx, tr, nd, acct)
	noErr(n.t, err)
	noErr(n.t, x.e.ApprovePairing(n.ctx, x.d, nd.Code(), func(*account.PairingRequest) bool { return true }))
	d, handover, err := sync.FinishPairing(n.ctx, tr, nd, acct, poll)
	noErr(n.t, err)
	y := n.attach(name, d)
	_, err = y.e.LoadKeyring(n.ctx, d)
	noErr(n.t, err)
	noErr(n.t, y.e.LoadIdentity(n.ctx, d))
	_, err = y.e.MergeHandover(n.ctx, handover)
	noErr(n.t, err)
	return y
}

// accepts makes the owner of a vault a contact of x, as the user does before the first use of the vault (05 SH-11).
func (x *device) accepts(owner *device) {
	x.n.t.Helper()
	_, err := x.e.AcceptOwner(x.n.ctx, owner.d.Log().Ref())
	noErr(x.n.t, err)
}

// write seals a revision of item in the personal vault and writes a head.
func (x *device) write(item logs.ID, plain *items.Plain) {
	x.n.t.Helper()
	noErr(x.n.t, x.tryWrite(item, plain))
}

func (x *device) tryWrite(item logs.ID, plain *items.Plain) error {
	s := x.seal(item, plain)
	st, err := x.e.NextHead(x.vault, x.d.Identity(), []*items.Sealed{s})
	if err != nil {
		return err
	}
	_, err = x.e.WriteHead(x.n.ctx, x.vault, st, []*items.Sealed{s})
	return err
}

func (x *device) seal(item logs.ID, plain *items.Plain) *items.Sealed {
	x.n.t.Helper()
	pos, epoch := x.e.Position(x.vault)
	tk, err := x.e.Keys().TK(items.ID(x.vault), epoch)
	noErr(x.n.t, err)
	s, err := items.Seal(x.e.VaultState(x.vault).NextRevisionKey(items.ID(item)), tk, x.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: x.e.Author()}, plain)
	noErr(x.n.t, err)
	return s
}

func loginItem(title string) *items.Plain {
	return &items.Plain{Type: items.TypeLogin, Title: title, URLs: []string{"https://example.org"}}
}

// sync syncs the device's account log and personal vault.
func (x *device) sync() error {
	_, err := x.e.Sync(x.n.ctx)
	return err
}

// writesBy returns the write calls a client made since the given call index.
func (n *net) writesBy(client string, since int) []harness.Op {
	var out []harness.Op
	for _, c := range n.srv.Calls()[since:] {
		if c.Client != client {
			continue
		}
		switch c.Op {
		case harness.OpAppendLog, harness.OpPutHead, harness.OpPutBlobs, harness.OpPutEnvelope, harness.OpCreateVault,
			harness.OpCompletePairing, harness.OpCompleteConfirmation, harness.OpPutGossip:
			out = append(out, c.Op)
		}
	}
	return out
}

// unchanged fails if a rejected operation moved the device's persisted state.
func unchanged(t testing.TB, name string, before, after *sync.ClientState) {
	t.Helper()
	if !bytes.Equal(before.Encode(), after.Encode()) {
		t.Fatalf("%s: a rejected response changed the client state", name)
	}
}

// wantAny fails unless err matches one of the targets.
func wantAny(t testing.TB, name string, err error, targets ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted, want one of %v", name, targets)
	}
	for _, target := range targets {
		if errors.Is(err, target) {
			return
		}
	}
	t.Fatalf("%s: got %v, want one of %v", name, err, targets)
}

// rewriteBlobs serves every blob of the vault rewritten by fn and rewrites the change lists of the head records to
// the new blob hashes, so that a reader fetches and opens the rewritten bytes (the head itself stays as signed). The
// honest backend stores blobs by content (04 SY-6) and finds nothing under a rewritten hash, so the blob mutation
// also serves every rewritten blob of a change list (a malicious server answers what it likes).
func rewriteBlobs(n *net, vault logs.ID, rewrite func(item logs.ID, rev uint64, b []byte) []byte) []harness.Mutation {
	var mu stdsync.Mutex
	memo := map[string][]byte{}
	// the rewritten blobs, served for the rewritten change lists
	var served []sync.BlobData
	fn := func(item logs.ID, rev uint64, b []byte) []byte { // re-signing is randomised: rewrite each blob once
		mu.Lock()
		defer mu.Unlock()
		k := string(b)
		if out, ok := memo[k]; ok {
			return out
		}
		out := rewrite(item, rev, b)
		memo[k] = out
		served = append(served, sync.BlobData{Item: item, Rev: rev, Bytes: out})
		return out
	}
	return []harness.Mutation{
		{Name: "rewrite-changes", Sel: harness.Sel{Op: harness.OpGetHeads, ID: vault}, Edit: func(_ harness.Call, p *harness.Payload) {
			for i, raw := range p.Bytes {
				rec, err := sync.DecodeHeadRecord(raw)
				if err != nil {
					continue
				}
				for j, c := range rec.Changes {
					b, ok := n.back.Blob(vault, sync.BlobRef{Item: logs.ID(c.Item), Rev: c.Rev, Hash: logs.Hash(c.Blob)})
					if !ok {
						continue
					}
					rec.Changes[j].Blob = items.Hash(crypto.Hash(fn(logs.ID(c.Item), c.Rev, b)))
				}
				p.Bytes[i] = rec.Encode()
			}
		}},
		{Name: "rewrite-blobs", Sel: harness.Sel{Op: harness.OpGetBlobs, ID: vault}, Edit: func(_ harness.Call, p *harness.Payload) {
			for i := range p.Blobs {
				p.Blobs[i].Bytes = fn(p.Blobs[i].Item, p.Blobs[i].Rev, p.Blobs[i].Bytes)
			}
			mu.Lock()
			defer mu.Unlock()
			p.Blobs = append(p.Blobs, served...)
		}},
	}
}

// encode encodes v canonically.
func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	noErr(t, err)
	return b
}

func noErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// vaultEntryBy builds a vault-log entry after prev (nil for the genesis) signed by the signer's current identity at
// its account-log head.
func vaultEntryBy(t testing.TB, vault logs.ID, prev *logs.Entry, signer *device, typ string, body any) *logs.Entry {
	t.Helper()
	l := signer.d.Log()
	d := logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: l.Account(), Ref: l.Head()}}}
	if prev != nil {
		h := prev.Hash()
		d.Seq, d.Prev = prev.Seq+1, &h
	}
	e, err := logs.NewEntry(d)
	noErr(t, err)
	return e.Sign(signer.d.Identity())
}

// shared is a vault owned by one account with a second account granted write.
type shared struct {
	id      logs.ID
	tk      crypto.Secret
	grant   *logs.Entry
	entries []*logs.Entry
}

// shareVault creates a shared vault of a with b granted write; both receive the TK (b through the grant envelope).
func shareVault(t testing.TB, n *net, a, b *device) *shared {
	t.Helper()
	v := &shared{id: logs.NewID(), tk: bytes.Repeat([]byte{0x33}, 32)}
	al, bl := a.d.Log(), b.d.Log()
	g := vaultEntryBy(t, v.id, nil, a, logs.TypeGenesis, logs.VaultGenesisBody{Vault: v.id,
		Owner: logs.Owner{Account: &logs.AccountRef{Account: al.Account(), Genesis: al.GenesisKid()}},
		Kind:  logs.VaultShared, TKCommit: logs.TKCommit(v.id, 0, v.tk)})
	env, err := crypto.SCSeal(a.d.Identity(), b.d.Identity().Bundle(), logs.TKContextBytes(v.id, 0, bl.Account()),
		encode(t, logs.TKPayload{First: 0, TKs: [][]byte{v.tk}}))
	noErr(t, err)
	v.grant = vaultEntryBy(t, v.id, g, a, logs.TypeGrant, logs.GrantBody{
		Principal: logs.Principal{Account: &logs.AccountRef{Account: bl.Account(), Genesis: bl.GenesisKid()}},
		Bundle:    logs.KeyOf(b.d.Identity().Bundle()), Role: logs.RoleWrite, Envelope: logs.HashOf(env)})
	v.entries = []*logs.Entry{g, v.grant}
	noErr(t, a.e.AppendVault(n.ctx, v.id, v.entries[:1]))
	n.back.SetRole(v.id, bl.Account(), memserver.RoleWrite) // the access mirror links a and b (05 §8)
	noErr(t, a.e.AppendVault(n.ctx, v.id, v.entries[1:]))
	noErr(t, a.e.AddTK(v.id, 0, v.tk))
	b.accepts(a)
	noErr(t, b.e.SyncVaultLog(n.ctx, v.id))
	noErr(t, b.e.Keys().AddEnvelope(b.e.VaultLog(v.id), b.d.Identity(), bl.Account(), v.grant.Hash(), env))
	return v
}
