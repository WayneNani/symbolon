package sync_test

import (
	"bytes"
	"context"
	"encoding/base32"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Tests that kill surviving mutants of the engine's guards (mutation testing, docs/mutation-equivalents.md). Many
// guards only avoid a fetch the operation does not need; a spy transport makes that observable: it fails or records
// the calls a correct engine must not make.

// spy is a Transport whose calls can be observed and failed; its hooks and the transport behind it can be changed
// while an engine uses it.
type spy struct {
	sync.Transport
	getLog    func(id logs.LogID, from uint64) error
	getHeads  func(v logs.ID, from uint64) error
	getBlobs  func(v logs.ID, refs []sync.BlobRef) error
	getEnvs   func(recipient []byte) error
	appendLog func(id logs.LogID) error
	setMember func(v, account logs.ID, role string) error
}

func (s *spy) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if s.getLog != nil {
		if err := s.getLog(id, from); err != nil {
			return nil, err
		}
	}
	return s.Transport.GetLog(ctx, id, from)
}

func (s *spy) GetHeads(ctx context.Context, v logs.ID, from uint64) (sync.HeadPage, error) {
	if s.getHeads != nil {
		if err := s.getHeads(v, from); err != nil {
			return sync.HeadPage{}, err
		}
	}
	return s.Transport.GetHeads(ctx, v, from)
}

func (s *spy) GetBlobs(ctx context.Context, v logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	if s.getBlobs != nil {
		if err := s.getBlobs(v, refs); err != nil {
			return nil, err
		}
	}
	return s.Transport.GetBlobs(ctx, v, refs)
}

func (s *spy) GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	if s.getEnvs != nil {
		if err := s.getEnvs(recipient); err != nil {
			return nil, err
		}
	}
	return s.Transport.GetEnvelopes(ctx, recipient, after)
}

func (s *spy) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if s.appendLog != nil {
		if err := s.appendLog(id); err != nil {
			return err
		}
	}
	return s.Transport.AppendLog(ctx, id, e)
}

func (s *spy) SetVaultMember(ctx context.Context, v, account logs.ID, role string, logSeq uint64) error {
	if s.setMember != nil {
		if err := s.setMember(v, account, role); err != nil {
			return err
		}
	}
	return s.Transport.SetVaultMember(ctx, v, account, role, logSeq)
}

// withSpy reopens the device's engine over a spy transport and returns it.
func (x *dev) withSpy() *spy {
	s := &spy{Transport: x.tr}
	cfg := x.config()
	cfg.Transport, cfg.Ahead = s, nil
	e, err := sync.Open(cfg)
	ok(x.w.t, err)
	x.e = e
	return s
}

// failRecipient fails GetEnvelopes for one recipient.
func failRecipient(r []byte) func([]byte) error {
	return func(got []byte) error {
		if bytes.Equal(got, r) {
			return errBoom
		}
		return nil
	}
}

// failLogAfterAppend fails GetLog of a log once an entry of it was appended (the sync at the end of an operation).
func failLogAfterAppend(s *spy, id logs.ID) {
	appended := false
	s.appendLog = func(l logs.LogID) error {
		if l.ID == id {
			appended = true
		}
		return nil
	}
	s.getLog = func(l logs.LogID, _ uint64) error {
		if appended && l.ID == id {
			return errBoom
		}
		return nil
	}
}

// resealState rewrites the device's stored client state and reopens its engine.
func (x *dev) resealState(mod func(*sync.ClientState)) {
	x.w.t.Helper()
	st := x.e.State()
	mod(st)
	b, err := sync.SealState(x.key, st)
	ok(x.w.t, err)
	ok(x.w.t, x.store.Save(sync.StateFile, b))
	x.reopen()
}

func emptyHandover(minVersion uint64) []byte {
	h := sync.Handover{Logs: sync.Logs{Orgs: []sync.LogHWM{}, Vaults: []sync.LogHWM{}}, Heads: []sync.HeadRef{},
		Peers: []sync.Pin{}, Orgs: []sync.OrgPin{}, Machines: []sync.MachinePin{}, MinVersion: minVersion}
	return h.Encode()
}

// TestOpenStateChecks: the server origin must be equal (not only ordered), and a stored state below the client's
// format version is accepted (CS-1 refuses only newer ones), also by a handover, and raised by the next sync.
func TestOpenStateChecks(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	_, err := x.open(func(c *sync.Config) { c.Server = "https://zzz.example.org" })
	want(t, err, sync.ErrState)
	x.resealState(func(st *sync.ClientState) { st.MinVersion = 0 })
	if x.e.State().MinVersion != 0 {
		t.Fatal("stored min_version")
	}
	_, err = x.e.MergeHandover(w.ctx, emptyHandover(0))
	ok(t, err)
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
	if x.e.State().MinVersion != logs.BaseVersion { // the account's min_version (CS-1)
		t.Fatalf("min_version after sync: %d", x.e.State().MinVersion)
	}
	if sync.ErrRollback.Error() != "sync: rollback" {
		t.Fatal("error text")
	}
}

// TestCallScope: outside an operation the engine resolves peers from the copies of the last operation; it never
// fetches with the context of a finished operation.
func TestCallScope(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	item := logs.NewID()
	b.writeIn(v.id, item, login("by bob"))
	s := a.withSpy()
	ok(t, a.e.SyncVaultLog(w.ctx, v.id))
	ok(t, a.e.AddTK(v.id, 0, v.tk))
	_, err := a.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	_, err = a.e.SyncAccount(w.ctx) // an operation that fetches no peer
	ok(t, err)
	s.getLog = func(logs.LogID, uint64) error { return errBoom }
	if _, err := a.e.Open(v.id, item); err != nil {
		t.Fatal(err)
	}
}

// TestSyncAll: Sync returns the account notices, fails on an account fetch failure and syncs every vault with a
// high-water mark; it reloads the keyring only after adopting a rotation.
func TestSyncAll(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	out, err := x.d.AddCredential([]byte("c"), "c")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	notices, err := y.e.Sync(w.ctx)
	ok(t, err)
	if len(notices) != 1 || notices[0].Type != logs.TypeAddCredential {
		t.Fatalf("notices %+v", notices)
	}

	a, b := w.create("alice"), w.create("bob")
	s := b.withSpy()
	_, err = b.e.LoadKeyring(w.ctx, b.d)
	ok(t, err)
	v := share(t, a, b)
	a.writeIn(v.id, logs.NewID(), login("new"))
	s.getEnvs = failRecipient(sync.WrapRecipient(account.BlobKeyring)) // no rotation: no keyring reload
	_, err = b.e.Sync(w.ctx)
	ok(t, err)
	if n := len(b.e.VaultState(v.id).Triples()); n != 1 {
		t.Fatalf("shared vault not synced: %d items", n)
	}
	s.getLog = func(id logs.LogID, _ uint64) error {
		if id.Kind == logs.KindAccount {
			return errBoom
		}
		return nil
	}
	_, err = b.e.Sync(w.ctx)
	want(t, err, errBoom)
}

// TestAccountMarks: the account high-water mark is checked even when the served log validates, the account ref of a
// fresh replica is recorded, notices skip non-notifying types, signers are those active before the entry, and the
// log is fetched from the copy's last entry.
func TestAccountMarks(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	z := x.pair("z")
	out, err := z.d.AddCredential([]byte("z"), "z")
	ok(t, err)
	ok(t, z.e.Publish(w.ctx, out))
	_, err = x.e.SyncAccount(w.ctx)
	ok(t, err)
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), z.holder)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))

	// A verifier with an empty replica: the genesis gives no notice, the add-credential names z (removed after it).
	acct := x.d.Log().Account()
	r := sync.NewLogReplica(acct)
	s := &spy{Transport: w.srv.Session(acct)}
	var froms []uint64
	s.getLog = func(_ logs.LogID, from uint64) error { froms = append(froms, from); return nil }
	e, err := sync.Open(sync.Config{Transport: s, Store: sync.NewMemStore(), StateKey: bytes.Repeat([]byte{5}, 32),
		Account: r, Holder: logs.NewID(), Server: origin, Joined: sync.JoinedPairing, Status: sync.StatusConfirmed,
		Now: func() uint64 { return w.clock }})
	ok(t, err)
	if e.State().Account.Genesis != (crypto.Kid{}) {
		t.Fatal("genesis before the first sync")
	}
	notices, err := e.SyncAccount(w.ctx)
	ok(t, err)
	if e.State().Account != r.Log().Ref() {
		t.Fatal("account ref not recorded")
	}
	var cred *sync.Notice
	for i, n := range notices {
		if n.Seq == 0 {
			t.Fatal("notice for the genesis")
		}
		if n.Type == logs.TypeAddCredential {
			cred = &notices[i]
		}
	}
	if cred == nil || len(cred.Signers) != 1 || cred.Signers[0] != z.holder {
		t.Fatalf("add-credential notice %+v", cred)
	}
	_, err = e.SyncAccount(w.ctx)
	ok(t, err)
	if len(froms) != 2 || froms[0] != 0 || froms[1] != r.Log().Len()-1 {
		t.Fatalf("fetched from %v", froms)
	}

	// A mark inside the copy with another hash: the served log validates, the mark does not.
	x.resealState(func(st *sync.ClientState) { st.Logs.Account.Hash = logs.Hash{1} })
	_, err = x.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork)
}

// TestPeerFetchedOnce: within one operation another account's log is fetched once.
func TestPeerFetchedOnce(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	v.appendTo(t, a, logs.TypeAnchor, logs.AnchorBody{})
	v.appendTo(t, a, logs.TypeAnchor, logs.AnchorBody{})
	s := b.withSpy()
	n := 0
	s.getLog = func(id logs.LogID, _ uint64) error {
		if id.ID == a.d.Log().Account() {
			n++
		}
		return nil
	}
	_, err := b.e.SyncVault(w.ctx, v.id)
	ok(t, err)
	if n != 1 {
		t.Fatalf("peer log fetched %d times", n)
	}
}

// TestGossipFilters: records under a lower epoch or with a lower counter are ignored, an upload failure reports no
// upload, every vault mark is compared before the heads, and an account position one beyond the copy is fetched.
func TestGossipFilters(t *testing.T) {
	type env struct {
		w    *world
		x, y *dev
		ak   crypto.Secret
		ep   uint64
		base gossipPayload
	}
	setup := func(t *testing.T) *env {
		w := newWorld(t)
		x := w.create("laptop")
		x.write(logs.NewID(), login("a"))
		x.write(logs.NewID(), login("b"))
		y := x.pair("phone")
		_, err := y.e.Sync(w.ctx)
		ok(t, err)
		st := y.e.State()
		return &env{w: w, x: x, y: y, ak: x.d.AK(), ep: x.d.Log().Epoch().Epoch,
			base: gossipPayload{Logs: st.Logs, Heads: []sync.HeadRef{{Vault: x.vault, Seq: st.Heads[0].Seq, Hash: st.Heads[0].Hash}}}}
	}
	t.Run("lower-epoch", func(t *testing.T) {
		e := setup(t)
		craft(t, e.y, e.x.holder, e.ep, 1, e.ak, rollbackAccount(e.base))
		ok(t, e.y.e.CheckGossip(e.w.ctx, e.ak, e.ep+1))
	})
	t.Run("lower-counter", func(t *testing.T) {
		e := setup(t)
		craft(t, e.y, e.x.holder, e.ep, 5, e.ak, e.base)
		ok(t, e.y.e.CheckGossip(e.w.ctx, e.ak, e.ep))
		craft(t, e.y, e.x.holder, e.ep, 4, e.ak, rollbackAccount(e.base))
		ok(t, e.y.e.CheckGossip(e.w.ctx, e.ak, e.ep))
	})
	t.Run("vault-then-head", func(t *testing.T) {
		e := setup(t)
		p := e.base
		p.Logs.Vaults = []sync.LogHWM{{ID: e.x.vault, HWM: e.y.e.State().Logs.Vaults[0].HWM}}
		p.Heads = []sync.HeadRef{{Vault: e.x.vault, Seq: 9, Hash: logs.Hash{9}}}
		craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		want(t, e.y.e.CheckGossip(e.w.ctx, e.ak, e.ep), sync.ErrRollback)
	})
	t.Run("account-next", func(t *testing.T) {
		e := setup(t)
		out, err := e.x.d.AddCredential([]byte("c"), "c")
		ok(t, err)
		ok(t, e.x.e.Publish(e.w.ctx, out))
		p := e.base
		p.Logs.Account = e.x.d.Log().Head()
		if p.Logs.Account.Seq != e.y.d.Log().Len() {
			t.Fatal("setup")
		}
		craft(t, e.y, e.x.holder, e.ep, 1, e.ak, p)
		ok(t, e.y.e.CheckGossip(e.w.ctx, e.ak, e.ep))
	})
	t.Run("upload-failure", func(t *testing.T) {
		e := setup(t)
		e.x.withFaults(failOn("PutGossip"))
		if did, err := e.x.e.PublishGossip(e.w.ctx, e.ak, e.ep); did || err == nil {
			t.Fatal("failed upload reported")
		}
	})
}

// TestGossipNoFetch: positions the copy already holds (account, vault log, head) are not fetched again.
func TestGossipNoFetch(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	x.write(logs.NewID(), login("b"))
	out, err := x.d.AddCredential([]byte("c"), "c")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y := x.pair("phone")
	s := y.withSpy()
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = y.e.Sync(w.ctx)
	ok(t, err)
	ak, ep := x.d.AK(), x.d.Log().Epoch().Epoch
	st := y.e.State()
	g, _ := y.d.Log().Entry(0)
	ve, _ := y.e.VaultLog(x.vault).Entry(0)
	heads := []sync.HeadRef{{Vault: x.vault, Seq: st.Heads[0].Seq, Hash: st.Heads[0].Hash}}
	s.getLog = func(logs.LogID, uint64) error { return errBoom }
	s.getHeads = func(logs.ID, uint64) error { return errBoom }
	p := gossipPayload{Logs: sync.Logs{Account: g.Ref(), Orgs: []sync.LogHWM{},
		Vaults: []sync.LogHWM{{ID: x.vault, HWM: ve.Ref()}}}, Heads: heads}
	craft(t, y, x.holder, ep, 1, ak, p)
	ok(t, y.e.CheckGossip(w.ctx, ak, ep))
	// A head older than the accepted one is not fetched either.
	x.write(logs.NewID(), login("c"))
	s.getHeads, s.getLog = nil, nil
	_, err = y.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	s.getHeads = func(logs.ID, uint64) error { return errBoom }
	s.getLog = func(logs.LogID, uint64) error { return errBoom }
	craft(t, y, x.holder, ep, 2, ak, p) // heads[0] is now older than y's head
	ok(t, y.e.CheckGossip(w.ctx, ak, ep))
}

// TestUnseenBounds: a device never seen is reported even right after the epoch start of the clock, and one seen
// longer ago than UnseenAfter is reported.
func TestUnseenBounds(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	w.clock = 10
	if u := x.e.Unseen(); len(u) != 1 || u[0] != y.holder {
		t.Fatalf("unseen %v", u)
	}
	w.clock = 1_000_000
	ak, ep := x.d.AK(), x.d.Log().Epoch().Epoch
	did, err := y.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	if !did {
		t.Fatal("upload")
	}
	ok(t, x.e.CheckGossip(w.ctx, ak, ep))
	w.clock += sync.UnseenAfter + 1
	if u := x.e.Unseen(); len(u) != 1 {
		t.Fatalf("unseen after more than a week %v", u)
	}
}

// TestVaultFetches: held blobs are not fetched again, nothing is fetched without new heads, the vault copy is not
// changed by a rejected response after a restart, and AppendVault/AppendAccount/Publish return the failures and
// results of their final sync.
func TestVaultFetches(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	s := x.withSpy()
	_, err := x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	var asked []sync.BlobRef
	s.getBlobs = func(_ logs.ID, refs []sync.BlobRef) error { asked = append(asked, refs...); return nil }
	x.write(logs.NewID(), login("b"))
	if len(asked) != 1 {
		t.Fatalf("blobs fetched %v", asked)
	}
	s.getBlobs = func(logs.ID, []sync.BlobRef) error { return errBoom }
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	s.getBlobs = nil

	// AppendAccount syncs the account log after the upload.
	out, err := x.d.AddCredential([]byte("c"), "c")
	ok(t, err)
	_, err = x.e.AppendAccount(w.ctx, out.Account)
	ok(t, err)
	if len(x.d.Pending()) != 0 || x.e.State().Logs.Account != x.d.Log().Head() {
		t.Fatal("AppendAccount did not sync the account log")
	}
	// AppendVault and Publish fail when their vault sync or append fails.
	failLogAfterAppend(s, x.vault)
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err = x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	want(t, x.e.Publish(w.ctx, out), errBoom)
}

// TestVaultCopyNotPoisoned: after a restart the vault copy is empty; a server that rolls the vault log back below
// the mark is refused and leaves the copy empty.
func TestVaultCopyNotPoisoned(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	mark := w.srv.Writes()
	v.appendTo(t, a, logs.TypeAnchor, logs.AnchorBody{})
	ok(t, b.e.SyncVaultLog(w.ctx, v.id))
	b.tr = w.srv.Session(b.d.Log().Account()).AsOf(mark)
	b.reopen()
	want(t, b.e.SyncVaultLog(w.ctx, v.id), sync.ErrRollback)
	if n := b.e.VaultLog(v.id).Len(); n != 0 {
		t.Fatalf("the copy holds %d entries of a refused response", n)
	}
}

// TestKeyFetches: at epoch 0 no ak-prev wraps are fetched; LoadIdentity stops at the first wrap that opens and
// reports the cause of the last failure.
func TestKeyFetches(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	s := x.withSpy()
	s.getEnvs = failRecipient(sync.WrapRecipient(account.BlobAKPrev))
	_, err := x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	s.getEnvs = nil
	_, err = x.tr.PutEnvelope(w.ctx, sync.Envelope{ID: logs.NewID(), Recipient: sync.WrapRecipient(account.BlobIdentity),
		Payload: []byte("not a wrap")})
	ok(t, err)
	ok(t, x.e.LoadIdentity(w.ctx, x.d))
	// Only wraps that do not open: the last failure's cause is kept.
	r := &rewriter{wraps: func(out []sync.Envelope) []sync.Envelope { return out[len(out)-1:] }}
	x.withRewriter(r)
	err = x.e.LoadIdentity(w.ctx, x.d)
	want(t, err, account.ErrIdentity, crypto.ErrAuth)
}

// TestPinMachineIdempotent: pinning the same machine key again changes nothing.
func TestPinMachineIdempotent(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	m, kid := logs.NewID(), crypto.Kid{3}
	ok(t, x.e.PinMachine(m, kid))
	before := x.e.State()
	w.clock += 100
	ok(t, x.e.PinMachine(m, kid))
	after := x.e.State()
	if after.Counter != before.Counter || after.Machines[0].Verified != before.Machines[0].Verified {
		t.Fatal("pinning the same key again changed the state")
	}
}

// forkedPair builds the scenario of TestAccountFork on a branch server: y's own entry reached the server (y's
// engine holds it as the account mark) and then the server serves a branch without it, on which x continues.
func forkedPair(t *testing.T) (w *world, x, y *dev, offline *account.Output, codes []string) {
	t.Helper()
	w = newWorld(t)
	x = w.create("laptop")
	codes, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y = x.pair("phone")
	branch := w.srv.Clone()
	offline, err = y.d.AddCredential([]byte("y"), "y")
	ok(t, err)
	ok(t, y.e.Publish(w.ctx, offline))
	if y.e.State().Logs.Account != offline.Account[0].Ref() {
		t.Fatal("setup: y's mark")
	}
	acct := x.d.Log().Account()
	w.srv = branch
	x.tr, y.tr = branch.Session(acct), branch.Session(acct)
	x.reopen()
	y.reopen()
	out, err = x.d.AddCredential([]byte("x"), "x")
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	return w, x, y, offline, codes
}

// resolve lets x resolve the fork of forkedPair with a recovery code.
func resolve(t *testing.T, w *world, x *dev, abandon logs.LogRef, code string) {
	t.Helper()
	acct := x.d.Log().Account()
	served, err := x.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindAccount, ID: acct}, 0)
	ok(t, err)
	var keep []*logs.Entry
	for _, b := range served {
		e, err := logs.Decode(b)
		ok(t, err)
		keep = append(keep, e)
	}
	envs := account.Envelopes{}
	for _, a := range x.d.Log().Authorities() {
		kid := a.Kid()
		got, err := x.tr.GetEnvelopes(w.ctx, kid[:], 0)
		ok(t, err)
		for _, env := range got {
			entry, _ := x.d.Log().Entry(*env.LogSeq)
			envs[account.EnvelopeKey{Entry: entry.Hash(), Recipient: kid}] = env.Payload
		}
	}
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.ResolveFork(account.ResolveParams{Keep: keep, Abandon: abandon, Code: code, Envelopes: envs,
		Personal: x.e.VaultLog(x.vault)})
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
}

// TestAcceptResolutionMark: the account mark on the abandoned entry is replaced by the accepted branch, a failing
// sync after the switch fails the operation, and a branch the device rejects keeps the replay's cause.
func TestAcceptResolutionMark(t *testing.T) {
	yes := func(sync.Fork) bool { return true }
	w, x, y, offline, codes := forkedPair(t)
	resolve(t, w, x, offline.Account[0].Ref(), codes[0])
	ok(t, y.e.AcceptResolution(w.ctx, y.d, yes))
	if y.e.State().Logs.Account != x.d.Log().Head() {
		t.Fatal("mark not moved to the accepted branch")
	}

	w, x, y, offline, codes = forkedPair(t)
	resolve(t, w, x, offline.Account[0].Ref(), codes[0])
	s := y.withSpy()
	kid := y.d.Kid()
	s.getEnvs = failRecipient(kid[:]) // the rotation of the resolution cannot be adopted
	want(t, y.e.AcceptResolution(w.ctx, y.d, yes), errBoom)

	// A served branch with an entry by an unknown key: the device's replay rejects it with that cause.
	w, x, y, _, _ = forkedPair(t)
	acct := x.d.Log().Account()
	head, _ := x.d.Log().Entry(x.d.Log().Len() - 1)
	bad := accountEntry(t, acct, head, logs.TypeAddCredential, logs.AddCredentialBody{CredentialID: []byte("z"),
		Name: bytes.Repeat([]byte{1}, 100)}, crypto.GenerateAuthorityKeys())
	ok(t, x.tr.AppendLog(w.ctx, bad.Log, sync.Append{Seq: bad.Seq, Prev: bad.Prev, Hash: bad.Hash(), Bytes: bad.Encode()}))
	asked := false
	want(t, y.e.AcceptResolution(w.ctx, y.d, func(sync.Fork) bool { asked = true; return true }), logs.ErrUnauthorised)
	if asked {
		t.Fatal("the user was shown a served branch that does not validate (FR-4)")
	}
}

// orgLogLen returns the number of entries the server stores for an org log.
func orgLogLen(w *world, org logs.ID) int {
	return len(w.srv.Log(logs.LogID{Kind: logs.KindOrg, ID: org}))
}

// TestAnchorOrgGuards: AnchorOrg uploads nothing when the served log has stale entries or does not replay, and
// returns an upload failure; AddMember returns the failure of its upload.
func TestAnchorOrgGuards(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	org := f.org.Org
	_ = f.join(t, "bob")
	// A served log that does not replay (only in AnchorOrg's own fetch): nothing is anchored.
	calls := 0
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if id.Kind != logs.KindOrg {
			return out
		}
		calls++
		if calls == 1 {
			return append(out, out[0])
		}
		return out
	}})
	n := orgLogLen(w, org)
	want(t, a.e.AnchorOrg(w.ctx, a.d, org), logs.ErrChain)
	if orgLogLen(w, org) != n {
		t.Fatal("anchored a log that does not replay")
	}
	// Upload failures.
	a.reopen()
	s := a.withSpy()
	s.appendLog = func(id logs.LogID) error {
		if id.Kind == logs.KindOrg {
			return errBoom
		}
		return nil
	}
	want(t, a.e.AnchorOrg(w.ctx, a.d, org), errBoom)
	c := w.create("carol")
	inv, err := a.e.Invite(w.ctx, org)
	ok(t, err)
	ok(t, c.e.JoinOrg(w.ctx, inv))
	want(t, a.e.AddMember(w.ctx, a.d, org, acct(c)), errBoom)
	s.appendLog = nil
	// A stale entry by the superseded identity after the mark: reported, nothing uploaded.
	a.reopen()
	_, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)
	oldID, oldRef := a.d.Identity(), a.d.Log().Head()
	rotate(t, a)
	o, _ := a.e.Org(org)
	olast, _ := o.Entry(o.Len() - 1)
	oh := olast.Hash()
	stale, err := logs.NewEntry(logs.Draft{Log: olast.Log, Seq: olast.Seq + 1, Prev: &oh, Type: logs.TypeAnchor,
		Body: logs.AnchorBody{}, Signers: []logs.Signer{{Account: acct(a), Ref: oldRef}}})
	ok(t, err)
	stale = stale.Sign(oldID)
	ok(t, a.tr.AppendLog(w.ctx, stale.Log, sync.Append{Seq: stale.Seq, Prev: stale.Prev, Hash: stale.Hash(), Bytes: stale.Encode()}))
	n = orgLogLen(w, org)
	want(t, a.e.AnchorOrg(w.ctx, a.d, org), logs.ErrStaleIdentity)
	if orgLogLen(w, org) != n {
		t.Fatal("anchored over a stale entry")
	}
}

// TestInvitationText: an invitation of another length is refused; secrets are random.
func TestInvitationText(t *testing.T) {
	f := newFam(t)
	i1, err := f.a.e.Invite(f.w.ctx, f.org.Org)
	ok(t, err)
	i2, err := f.a.e.Invite(f.w.ctx, f.org.Org)
	ok(t, err)
	if i1.Secret == i2.Secret || i1.Secret == ([16]byte{}) {
		t.Fatal("invitation secrets are not random")
	}
	s := i1.String()
	long := s[:len("symbolon-org:")] + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(
		append(append(append([]byte{}, i1.Org.Org[:]...), i1.Org.Genesis[:]...), append(i1.Secret[:], 0)...)))
	if _, err := sync.ParseInvitation(long); err == nil {
		t.Fatal("invitation with an extra byte accepted")
	}
}

// TestOrgFetchedOnce: within one operation the org log is synced once, however many entries of an org-owned vault
// refer to it.
func TestOrgFetchedOnce(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	org := f.org.Org
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	a.grant(t, v, logs.RoleRead, b)
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	s := b.withSpy()
	n := 0
	s.getLog = func(id logs.LogID, _ uint64) error {
		if id.ID == org {
			n++
		}
		return nil
	}
	ok(t, b.e.SyncVaultLog(w.ctx, v))
	if n != 1 {
		t.Fatalf("org log fetched %d times", n)
	}
}

// TestOrgCopyNotPoisoned: an org copy that does not hold the mark (a handover brought the mark while the server
// refused the log) is not changed by a response that is refused (rollback below the mark).
func TestOrgCopyNotPoisoned(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	org := f.org.Org
	b := f.join(t, "bob")
	s := b.withSpy()
	_, err := b.e.SyncOrg(w.ctx, org)
	ok(t, err)
	o, _ := b.e.Org(org)
	n := o.Len()
	_ = f.join(t, "carol")
	mark := w.srv.Writes()
	_ = f.join(t, "dave")
	h := sync.Handover{Logs: sync.Logs{Orgs: a.e.State().Logs.Orgs, Vaults: []sync.LogHWM{}}, Heads: []sync.HeadRef{},
		Peers: []sync.Pin{}, Orgs: []sync.OrgPin{}, Machines: []sync.MachinePin{}, MinVersion: logs.Version}
	s.getLog = func(logs.LogID, uint64) error { return sync.ErrForbidden }
	_, err = b.e.MergeHandover(w.ctx, h.Encode())
	ok(t, err)
	s.getLog = nil
	s.Transport = w.srv.Session(acct(b)).AsOf(mark)
	_, err = b.e.SyncOrg(w.ctx, org)
	want(t, err, sync.ErrRollback)
	if o, _ := b.e.Org(org); o.Len() != n {
		t.Fatalf("org copy changed by a refused response: %d entries, had %d", o.Len(), n)
	}
}

// TestAcceptKeyChangeCopy: after a key change the served log replaces the copy, so the next operation validates
// against it.
func TestAcceptKeyChangeCopy(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	fake := fakeLog(t, acct(b))
	faked := false
	a.withRewriter(&rewriter{log: func(id logs.LogID, out [][]byte) [][]byte {
		if faked && id.ID == acct(b) {
			return fake
		}
		return out
	}})
	_, err := a.e.Contact(w.ctx, acct(b)) // the engine holds a copy of bob's real log
	ok(t, err)
	faked = true
	served, err := a.e.ServedSafetyNumber(w.ctx, acct(b))
	ok(t, err)
	_, err = a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	ok(t, a.e.AcceptKeyChange(w.ctx, acct(b), served))
	ok(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(b), Role: logs.RoleRead}}))
}

// TestGrantAnchoredPins (OL-4): a device of an org member that holds the org pin but no accepted pin of the org's
// owner cannot grant an org-owned vault to a member the owner added; once it accepts the owner, it can.
func TestGrantAnchoredPins(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	org := f.org.Org
	d := f.join(t, "dave")
	c := f.join(t, "carol")
	v, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &org)
	ok(t, err)
	_, err = a.e.SyncVault(w.ctx, v)
	ok(t, err)
	a.writeIn(v, logs.NewID(), login("family"))
	a.grant(t, v, logs.RoleAdmin, d)
	// dave's second device takes over only the org pin, not dave's pin of alice.
	da := acct(d)
	n, err := account.StartPairing(da, opts("d2"))
	ok(t, err)
	ok(t, d.e.OpenPairingWindow(w.ctx))
	tr := w.srv.Session(da)
	poll, err := sync.StartPairing(w.ctx, tr, n, da)
	ok(t, err)
	ok(t, d.e.ApprovePairing(w.ctx, d.d, n.Code(), func(*account.PairingRequest) bool { return true }))
	dd, _, err := sync.FinishPairing(w.ctx, tr, n, da, poll)
	ok(t, err)
	y := w.device(dd, tr, sync.JoinedPairing)
	_, err = y.e.LoadKeyring(w.ctx, dd)
	ok(t, err)
	ok(t, y.e.LoadIdentity(w.ctx, dd))
	pin, _ := d.e.OrgPin(org)
	h := sync.Handover{Logs: sync.Logs{Orgs: []sync.LogHWM{}, Vaults: []sync.LogHWM{}}, Heads: []sync.HeadRef{},
		Peers: []sync.Pin{}, Orgs: []sync.OrgPin{pin}, Machines: []sync.MachinePin{}, MinVersion: logs.Version}
	_, err = y.e.MergeHandover(w.ctx, h.Encode())
	ok(t, err)
	share := []sync.Share{{Account: acct(c), Role: logs.RoleRead}}
	want(t, y.e.Grant(w.ctx, y.d, v, share), logs.ErrUnauthorised)
	_, err = y.e.Contact(w.ctx, acct(a))
	ok(t, err)
	ok(t, y.e.Grant(w.ctx, y.d, v, share))
	c.mustRead(t, v, 1)
}

// TestGrantDelivery: a grant carries the TKs of every epoch and reaches every grantee of one operation; the sync at
// the end of Grant, GrantGroup and RotateVault is not skipped; new TKs are random.
func TestGrantDelivery(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c, d := f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")
	v := a.sharedVault(t)
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	tk1, err := a.e.Keys().TK(items.ID(v), 1)
	ok(t, err)
	if bytes.Equal(tk1, make([]byte, len(tk1))) {
		t.Fatal("zero TK")
	}
	a.grant(t, v, logs.RoleRead, b, c)
	b.mustRead(t, v, 1)
	c.mustRead(t, v, 1)
	s := a.withSpy()
	failLogAfterAppend(s, v)
	want(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(d), Role: logs.RoleRead}}), errBoom)
	a.reopen()
	s = a.withSpy()
	failLogAfterAppend(s, v)
	want(t, a.e.RotateVault(w.ctx, a.d, v), errBoom)
	// GrantGroup: the first vault-log fetch fails.
	a.reopen()
	group := logs.NewID()
	ok(t, a.e.SetGroup(w.ctx, a.d, f.org.Org, group, []logs.ID{acct(a), acct(b), acct(c)}, nil))
	s = a.withSpy()
	first := true
	s.getLog = func(id logs.LogID, _ uint64) error {
		if id.ID == v && first {
			first = false
			return errBoom
		}
		return nil
	}
	_, err = a.e.GrantGroup(w.ctx, a.d, v, f.org.Org, group, logs.RoleRead, nil)
	want(t, err, errBoom)
}

// TestRotateFetches: a machine principal has no server-side membership to drop; the end of the head chain is fetched
// also without an accepted head; the own accepted heads from before the account rotation are not re-checked; a rotation
// seals to the members' current identities.
func TestRotateFetches(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v0, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, nil)
	ok(t, err)
	s := a.withSpy()
	s.getHeads = func(logs.ID, uint64) error { return errBoom }
	want(t, a.e.RotateVault(w.ctx, a.d, v0), errBoom)
	s.getHeads = nil

	// Own heads at seq 0 and 1 before the account rotation, then a re-anchoring rotation.
	a.reopen()
	v := a.sharedVault(t)
	a.writeIn(v, logs.NewID(), login("second"))
	a.grant(t, v, logs.RoleRead, b)
	rotate(t, b)
	rotate(t, a)
	_, err = a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	// The rotation's envelope to bob opens with bob's current identity.
	vl := a.e.VaultLog(v)
	rot, _ := vl.Entry(vl.Len() - 1)
	envs, err := b.tr.GetVaultEnvelopes(w.ctx, v, 0)
	ok(t, err)
	opened := false
	for _, env := range envs {
		if sync.NewKeyring().AddEnvelope(vl, b.d.Identity(), acct(b), rot.Hash(), env.Payload) == nil {
			opened = true
		}
	}
	if !opened {
		t.Fatal("rotation envelope not sealed to bob's current identity")
	}

	// Revoking a machine principal drops no server-side membership.
	mk, m := crypto.GenerateAuthorityKeys(), logs.NewID()
	tk, err := a.e.Keys().TK(items.ID(v), vl.Epoch())
	ok(t, err)
	last, _ := vl.Entry(vl.Len() - 1)
	env, err := crypto.SCSeal(a.d.Identity(), mk.Bundle(), logs.TKContextBytes(v, vl.Epoch(), m),
		mustCBOR(t, logs.TKPayload{First: vl.Epoch(), TKs: [][]byte{tk}}))
	ok(t, err)
	g := vaultEntry(t, v, last, a, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Machine: &m},
		Bundle: logs.KeyOf(mk.Bundle()), Role: logs.RoleRead, Epoch: vl.Epoch(), Envelope: logs.HashOf(env)})
	ok(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{g}))
	s = a.withSpy()
	s.setMember = func(_, p logs.ID, _ string) error {
		if p == m {
			return errBoom
		}
		return nil
	}
	_, err = a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{m})
	ok(t, err)
}

// TestLoadVaultKeysOnce: a device that holds every key of a vault fetches none; a key that is not the one of the log,
// left of an epoch that a fork resolution replaced, does not count and is fetched again.
func TestLoadVaultKeysOnce(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	v := a.sharedVault(t)
	s := a.withSpy()
	load := func() error {
		_, err := a.e.LoadVaultKeys(w.ctx, a.d, v)
		return err
	}
	ok(t, load())
	s.getEnvs = func([]byte) error { return errBoom }
	ok(t, load())
	tk, err := a.e.Keys().TK(items.ID(v), 0)
	ok(t, err)
	a.e.Keys().Hold(v, 0, bytes.Repeat([]byte{1}, len(tk)))
	want(t, load(), errBoom)
	s.getEnvs = nil
	ok(t, load())
	if got, _ := a.e.Keys().TK(items.ID(v), 0); !bytes.Equal(got, tk) {
		t.Fatal("the wrong key stayed")
	}
}

// TestLoadVaultKeysFetches: the keyring fetch failure is returned; an epoch-0 account fetches no identity wraps;
// older identities are fetched once per operation; a TK that fails tk_commit stops the operation.
func TestLoadVaultKeysFetches(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleRead, b)
	s := b.withSpy()
	s.getEnvs = failRecipient(sync.WrapRecipient(account.BlobKeyring))
	_, err := b.e.LoadVaultKeys(w.ctx, b.d, v)
	want(t, err, errBoom)
	s.getEnvs = failRecipient(sync.WrapRecipient(account.BlobIdentity))
	if n, err := b.e.LoadVaultKeys(w.ctx, b.d, v); err != nil || n != 1 {
		t.Fatalf("epoch 0: %d %v", n, err)
	}
	// After bob rotated, the old envelope needs his superseded identity: the identity wraps are fetched once.
	s.getEnvs = nil
	rotate(t, b)
	calls := 0
	s.getEnvs = func(r []byte) error {
		if bytes.Equal(r, sync.WrapRecipient(account.BlobIdentity)) {
			calls++
			if calls > 1 {
				return errBoom
			}
		}
		return nil
	}
	if n, err := b.e.LoadVaultKeys(w.ctx, b.d, v); err != nil || n != 1 {
		t.Fatalf("old envelope after rotation: %d %v", n, err)
	}
	// An envelope that matches its reference and opens for carol but carries a TK that fails tk_commit (H4).
	cn := f.join(t, "carol")
	vl := a.e.VaultLog(v)
	last, _ := vl.Entry(vl.Len() - 1)
	cref := cn.d.Log().Ref()
	bad, err := crypto.SCSeal(a.d.Identity(), cn.d.Identity().Bundle(), logs.TKContextBytes(v, 0, acct(cn)),
		mustCBOR(t, logs.TKPayload{TKs: [][]byte{bytes.Repeat([]byte{7}, 32)}}))
	ok(t, err)
	g := vaultEntry(t, v, last, a, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &cref},
		Bundle: logs.KeyOf(cn.d.Identity().Bundle()), Role: logs.RoleRead, Envelope: logs.HashOf(bad)})
	ok(t, a.tr.SetVaultMember(w.ctx, v, acct(cn), "read", last.Seq))
	ok(t, a.e.AppendVault(w.ctx, v, []*logs.Entry{g}))
	_, err = a.tr.PutVaultEnvelope(w.ctx, v, acct(cn), g.Seq, bad)
	ok(t, err)
	_, err = cn.e.LoadVaultKeys(w.ctx, cn.d, v)
	want(t, err, logs.ErrTKCommit)
}

// TestHeadStateSeq: a head state whose seq is below its head's is refused.
func TestHeadStateSeq(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	x.write(logs.NewID(), login("b"))
	st := x.e.State()
	if st.Heads[0].Seq == 0 {
		t.Fatal("setup")
	}
	st.Heads[0].Seq--
	if _, err := sync.DecodeState(st.Encode()); err == nil {
		t.Fatal("head state with a lower seq accepted")
	}
}

// TestAlternativeAnchorOwnEntry (AN-1, OI-26): an entry by the author itself that removes its own write does not
// anchor its superseded head; only another principal's entry does.
func TestAlternativeAnchorOwnEntry(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	v.appendTo(t, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: b.d.Log().Account(), Role: logs.RoleAdmin})
	w.srv.SetRole(v.id, b.d.Log().Account(), "admin")
	b.writeIn(v.id, logs.NewID(), login("by bob, epoch 0 identity"))
	ok(t, b.e.SyncVaultLog(w.ctx, b.vault))
	out, err := b.d.Rotate(logs.ReasonScheduled, b.e.VaultLog(b.vault))
	ok(t, err)
	ok(t, b.e.Publish(w.ctx, out))
	_, err = b.e.LoadKeyring(w.ctx, b.d)
	ok(t, err)
	ok(t, b.e.SyncVaultLog(w.ctx, v.id))
	v.appendTo(t, b, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: b.d.Log().Account(), Role: logs.RoleRead,
		Head: served(t, w, v.id)})
	_, err = a.e.SyncVault(w.ctx, v.id)
	want(t, err, logs.ErrAnchorPending)
}

// staleAfterSelfDemotion builds the scenario of review finding S2 (2026-12-21): bob, an admin, writes a head, rotates
// his account and then demotes himself to read (his own entry, which does not anchor). Alice's sync waits for the
// anchor of bob's superseded head.
func staleAfterSelfDemotion(t *testing.T) (*world, *dev, *dev, *sharedVault) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	v.appendTo(t, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: b.d.Log().Account(), Role: logs.RoleAdmin})
	w.srv.SetRole(v.id, b.d.Log().Account(), "admin")
	b.writeIn(v.id, logs.NewID(), login("by bob, epoch 0 identity"))
	ok(t, b.e.SyncVaultLog(w.ctx, b.vault))
	out, err := b.d.Rotate(logs.ReasonScheduled, b.e.VaultLog(b.vault))
	ok(t, err)
	ok(t, b.e.Publish(w.ctx, out))
	_, err = b.e.LoadKeyring(w.ctx, b.d)
	ok(t, err)
	ok(t, b.e.SyncVaultLog(w.ctx, v.id))
	v.appendTo(t, b, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: b.d.Log().Account(), Role: logs.RoleRead,
		Head: served(t, w, v.id)})
	_, err = a.e.SyncVault(w.ctx, v.id)
	want(t, err, logs.ErrAnchorPending)
	return w, a, b, v
}

// TestRule_HD3_AlternativeAnchorNeedsRemoval (OI-26, 04 HD-3): after the author gave up write itself, a later entry by
// another principal anchors the author's superseded head only if it takes write from the author again or releases
// it (AN-4). An unrelated entry (an empty anchor) and a change that leaves the author without write as before (a
// revoke of the reader, a grant of write) do not. Regression of review finding S2 (2026-12-21).
func TestRule_HD3_AlternativeAnchorNeedsRemoval(t *testing.T) {
	t.Run("removal", func(t *testing.T) {
		w, a, b, v := staleAfterSelfDemotion(t)
		bob := b.d.Log().Account()
		v.appendTo(t, a, logs.TypeAnchor, logs.AnchorBody{})
		_, err := a.e.SyncVault(w.ctx, v.id)
		want(t, err, logs.ErrAnchorPending)
		v.appendTo(t, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: bob, Role: logs.RoleWrite})
		_, err = a.e.SyncVault(w.ctx, v.id)
		want(t, err, logs.ErrAnchorPending)
		v.appendTo(t, a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: bob, Role: logs.RoleRead,
			Head: served(t, w, v.id)})
		revs, err := a.e.SyncVault(w.ctx, v.id)
		ok(t, err)
		if len(revs) != 1 {
			t.Fatalf("revisions %d", len(revs))
		}
	})
	t.Run("revoke of a reader", func(t *testing.T) {
		w, a, b, v := staleAfterSelfDemotion(t)
		v.appendTo(t, a, logs.TypeRevoke, logs.RevokeBody{Principal: b.d.Log().Account(), Head: served(t, w, v.id)})
		_, err := a.e.SyncVault(w.ctx, v.id)
		want(t, err, logs.ErrAnchorPending)
	})
	t.Run("release", func(t *testing.T) {
		w, a, b, v := staleAfterSelfDemotion(t)
		v.appendTo(t, a, logs.TypeAnchor, logs.VaultAnchorBody{Release: []logs.ID{b.d.Log().Account()},
			Head: served(t, w, v.id)})
		revs, err := a.e.SyncVault(w.ctx, v.id)
		ok(t, err)
		if len(revs) != 1 {
			t.Fatalf("revisions %d", len(revs))
		}
	})
}

// TestGossipAllHeads: every head of a gossip record is compared, not only the first.
func TestGossipAllHeads(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.write(logs.NewID(), login("a"))
	y := x.pair("phone")
	_, err := y.e.Sync(w.ctx)
	ok(t, err)
	st := y.e.State()
	unknown := logs.ID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	p := gossipPayload{Logs: st.Logs, Heads: []sync.HeadRef{{Vault: x.vault, Seq: st.Heads[0].Seq, Hash: st.Heads[0].Hash},
		{Vault: unknown, Seq: 0, Hash: logs.Hash{1}}}}
	craft(t, y, x.holder, x.d.Log().Epoch().Epoch, 1, x.d.AK(), p)
	want(t, y.e.CheckGossip(w.ctx, x.d.AK(), x.d.Log().Epoch().Epoch), sync.ErrRollback)
}

// TestGroupExpansionSynced: GrantGroup expands the group against the synced vault log, so a member another engine
// granted meanwhile is skipped; a failing ak-prev fetch of LoadVaultKeys is returned.
func TestGroupExpansionSynced(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	group := logs.NewID()
	ok(t, a.e.SetGroup(w.ctx, a.d, f.org.Org, group, []logs.ID{acct(a), acct(b), acct(c)}, nil))
	v := a.sharedVault(t)
	cfg := a.config()
	cfg.Store = sync.NewMemStore()
	other, err := sync.Open(cfg)
	ok(t, err)
	ok(t, other.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}}))
	granted, err := a.e.GrantGroup(w.ctx, a.d, v, f.org.Org, group, logs.RoleRead, nil)
	ok(t, err)
	if len(granted) != 1 || granted[0] != acct(b) {
		t.Fatalf("granted %v", granted)
	}
	// bob rotated: LoadVaultKeys walks his ak-prev chain; a failing fetch of it is returned.
	b.mustRead(t, v, 1)
	rotate(t, b)
	s := b.withSpy()
	s.getEnvs = failRecipient(sync.WrapRecipient(account.BlobAKPrev))
	_, err = b.e.LoadVaultKeys(w.ctx, b.d, v)
	want(t, err, errBoom)
}

// TestPinOrgKept: joining an already pinned org again keeps the pin.
func TestPinOrgKept(t *testing.T) {
	f := newFam(t)
	w := f.w
	b := f.join(t, "bob")
	before, _ := b.e.OrgPin(f.org.Org)
	w.clock += 100
	inv, err := f.a.e.Invite(w.ctx, f.org.Org)
	ok(t, err)
	ok(t, b.e.JoinOrg(w.ctx, inv))
	if after, _ := b.e.OrgPin(f.org.Org); after != before {
		t.Fatalf("pin changed: %+v, had %+v", after, before)
	}
}

// TestRule_UC2_EngineRefusesWrites (07 UC-2, 03 FR-4; review note H1 of 2026-12-21): the engine itself refuses
// writes of an unconfirmed device (logs.ErrUnconfirmed) and of a device whose account log forked (logs.ErrFork), not
// only the frontends: heads, vault-log entries, grants, new orgs. A replica that is not a device writes no head and
// appends no vault-log entry (ErrInvalid).
func TestRule_UC2_EngineRefusesWrites(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	u := unlock(t, a)
	ok(t, u.e.LoadIdentity(w.ctx, u.d))
	_, err := u.e.SyncVault(w.ctx, a.vault)
	ok(t, err)
	step, err := u.e.NextHead(a.vault, u.d.Identity(), nil)
	ok(t, err)
	_, err = u.e.WriteHead(w.ctx, a.vault, step, nil)
	want(t, err, logs.ErrUnconfirmed)
	en := vaultEntry(t, v.id, v.last(), a, logs.TypeAnchor, logs.AnchorBody{})
	want(t, u.e.AppendVault(w.ctx, v.id, []*logs.Entry{en}), logs.ErrUnconfirmed)
	want(t, u.e.Grant(w.ctx, u.d, v.id, []sync.Share{{Account: b.d.Log().Account(), Role: logs.RoleRead}}),
		logs.ErrUnconfirmed)
	_, err = u.e.CreateOrg(w.ctx, u.d)
	want(t, err, logs.ErrUnconfirmed)

	// A forked device (FR-4).
	y := a.pair("phone")
	offline, err := y.d.AddCredential([]byte("y"), "y") // acknowledged, then withheld
	ok(t, err)
	ok(t, y.d.Acknowledge(offline.Account[0].Ref()))
	out, err := a.d.AddCredential([]byte("x"), "x")
	ok(t, err)
	ok(t, a.e.Publish(w.ctx, out))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, sync.ErrFork, logs.ErrFork)
	if !y.d.Forked() {
		t.Fatal("not forked")
	}
	_, err = y.e.WriteHead(w.ctx, a.vault, step, nil)
	want(t, err, logs.ErrFork)
	_, err = y.e.CreateOrg(w.ctx, y.d)
	want(t, err, logs.ErrFork)

	// A verifier's replica.
	acct := a.d.Log().Account()
	r, err := sync.Open(sync.Config{Transport: w.srv.Session(acct), Store: sync.NewMemStore(), StateKey: kek,
		Account: sync.NewLogReplica(acct), Holder: logs.NewID(), Server: origin, Now: func() uint64 { return 1 }})
	ok(t, err)
	_, err = r.WriteHead(w.ctx, a.vault, &items.Step{}, nil)
	want(t, err, sync.ErrInvalid)
	want(t, r.AppendVault(w.ctx, v.id, []*logs.Entry{en}), sync.ErrInvalid)
}

// A device that has not adopted the current AK (05 §6 step 7) writes nothing: its identity is superseded, and
// CreateVault and RotateVault refuse before anything is signed (account.ErrAKOutdated, not a log rejection).
func TestAKOutdatedWritesNoKeyring(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	_, out, err := x.d.AddRecoveryCodes()
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	z := x.pair("phone")
	var rc logs.ID
	for _, au := range x.d.Log().Authorities() {
		if au.Kind == logs.AuthorityRecovery {
			rc = au.ID
		}
	}
	out, err = x.d.RemoveAndRotate(logs.ReasonRemoval, x.e.VaultLog(x.vault), rc)
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	z.withFaults(failOn("GetEnvelopes"))
	_, err = z.e.SyncAccount(w.ctx)
	want(t, err, errBoom)
	z.withFaults(func(string, logs.ID) error { return nil })
	_, err = z.e.CreateVault(w.ctx, z.d, logs.VaultShared, nil)
	want(t, err, account.ErrAKOutdated)
	want(t, z.e.RotateVault(w.ctx, z.d, x.vault), account.ErrAKOutdated)
	// Nor does it upload what it signed with the superseded identity: no reader accepts such a head or entry.
	heads := len(w.srv.Heads(x.vault))
	st, err := z.e.NextHead(x.vault, z.d.Identity(), nil)
	ok(t, err)
	_, err = z.e.WriteHead(w.ctx, x.vault, st, nil)
	want(t, err, account.ErrAKOutdated)
	want(t, z.e.AppendVault(w.ctx, x.vault, nil), account.ErrAKOutdated)
	if n := len(w.srv.Heads(x.vault)); n != heads {
		t.Fatal("a head with the superseded identity was uploaded")
	}
}
