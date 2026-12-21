package harness_test

// Transparency log (spec/20, AP 4.2): a server that shows different account logs to different clients, rolls the
// tree back, forges heads, collude with witnesses, serves unlogged entries or forks a recovering device.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/internal/witness"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// transparent reopens the device's engine with the harness client as its transparency transport.
func (x *device) transparent() {
	x.n.t.Helper()
	e, err := sync.Open(sync.Config{Transport: x.transport(), Store: x.store, StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: x.d, Holder: x.d.Authority(), Server: origin, Joined: sync.JoinedGenesis, Status: sync.StatusConfirmed,
		Now: func() uint64 { return x.n.clock }, Transparency: x.transport().(sync.TransparencyTransport)})
	noErr(x.n.t, err)
	x.e = e
}

func (x *device) tsync() error {
	_, err := x.e.SyncTransparency(x.n.ctx)
	return err
}

func (x *device) alarm(err error, kind string) {
	x.n.t.Helper()
	if !errors.Is(err, sync.ErrTransparency) {
		x.n.t.Fatalf("got %v, want a transparency alarm", err)
	}
	if a := x.e.Transparency().Alarm; a == nil || a.Kind != kind {
		x.n.t.Fatalf("alarm %+v, want %s", a, kind)
	}
}

// newWitness is an honest witness polling the honest backend.
func (n *net) newWitness(t *testing.T) *witness.Witness {
	t.Helper()
	return &witness.Witness{Dir: t.TempDir(), Keys: crypto.GenerateAuthorityKeys(),
		State: tlog.NewWitnessState(origin), Server: n.back.Session(logs.ID{}), Now: func() time.Time { return time.Unix(int64(n.clock), 0) },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// split is alice (with a stolen, then removed second device), bob who can read alice's log and pins it, and a
// fork of alice's log in which the stolen device appended an entry at the position of alice's removal.
type split struct {
	n          *net
	alice, bob *device
	fork       [][]byte // alice's forked log (encoded)
	bobLog     [][]byte
}

func newSplit(t *testing.T) *split {
	t.Helper()
	n := newNet(t)
	alice := n.create("alice")
	a2 := alice.pair("a2")
	bob := n.create("bob")
	v := logs.NewID()
	noErr(t, alice.transport().CreateVault(n.ctx, v))
	n.back.SetRole(v, n.acct(bob.d), memserver.RoleRead)
	_, err := bob.e.Contact(n.ctx, n.acct(alice.d))
	noErr(t, err)
	stolen := stealKeys(t, a2.d)
	before := alice.d.Log().Entries()
	noErr(t, alice.e.SyncVaultLog(n.ctx, alice.vault))
	out, err := alice.d.RemoveAndRotate(logs.ReasonRemoval, alice.e.VaultLog(alice.vault), a2.d.Authority())
	noErr(t, err)
	noErr(t, alice.e.Publish(n.ctx, out))
	forged := next(t, n.acct(alice.d), before, logs.TypeAddCredential, logs.AddCredentialBody{
		CredentialID: []byte("attacker"), Name: bytes.Repeat([]byte{1}, crypto.Overhead+8)}).Sign(stolen)
	s := &split{n: n, alice: alice, bob: bob}
	for _, e := range append(before, forged) {
		s.fork = append(s.fork, e.Encode())
	}
	for _, e := range bob.d.Log().Entries() {
		s.bobLog = append(s.bobLog, e.Encode())
	}
	return s
}

// serveFork shows bob the fork of alice's log.
func (s *split) serveFork(clients ...string) {
	s.n.srv.Add(harness.Serve(harness.Sel{Clients: clients, Op: harness.OpGetLog, Kind: logs.KindAccount,
		ID: s.n.acct(s.alice.d)}, s.fork))
}

// branch is a separate tree that logs bob's log and alice's fork: the tree the server keeps for bob alone.
func (s *split) branch(t *testing.T) *memserver.Server {
	t.Helper()
	b := memserver.New(func() uint64 { return s.n.clock })
	b.SetTransparency(origin)
	for _, l := range []struct {
		acct logs.ID
		enc  [][]byte
	}{{s.n.acct(s.alice.d), s.fork}, {s.n.acct(s.bob.d), s.bobLog}} {
		for _, raw := range l.enc {
			en, err := logs.Decode(raw)
			noErr(t, err)
			h := en.Hash()
			noErr(t, b.Session(l.acct).AppendLog(s.n.ctx, logs.LogID{Kind: logs.KindAccount, ID: l.acct},
				sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: h, Bytes: raw}))
		}
	}
	return b
}

// TestRule_TL_SplitView: the server shows bob a fork of alice's log (signed by alice's stolen and removed device).
// In the one tree bob's monitoring finds that the logged entry differs (mismatch alarm); in a separate tree for bob
// a required witness has not co-signed it (no key material to alice: ErrUnwitnessed), and the witness's co-signature
// of the real tree relayed to bob is a split alarm.
func TestRule_TL_SplitView(t *testing.T) {
	s := newSplit(t)
	bob := s.bob
	bob.transparent()
	s.serveFork("bob")
	bob.transparent() // a new process: alice's log is fetched again
	bob.alarm(bob.tsync(), sync.AlarmMismatch)

	s = newSplit(t)
	n, bob := s.n, s.bob
	w := n.newWitness(t)
	n.back.SetTransparency(origin, w.Keys.Kid())
	_, err := w.Poll(n.ctx)
	noErr(t, err)
	noErr(t, bob.e.SetWitnesses([]crypto.Kid{w.Keys.Kid()}, 1))
	bob.transparent()
	s.serveFork("bob")
	n.srv.Add(harness.RouteTree([]string{"bob"}, s.branch(t))...)
	bob.transparent()
	noErr(t, bob.tsync()) // a consistent separate tree: monitoring alone cannot tell (M14 S1)
	v, err := bob.e.CreateVault(n.ctx, bob.d, logs.VaultShared, nil)
	noErr(t, err)
	err = bob.e.Grant(n.ctx, bob.d, v, []sync.Share{{Account: n.acct(s.alice.d), Role: logs.RoleRead}})
	if !errors.Is(err, sync.ErrUnwitnessed) {
		t.Fatalf("grant to the forked identity: %v", err)
	}
	// The server relays the witness's co-signature of the real tree: a larger tree than bob's view, which the
	// server must then have rolled back for bob.
	real, err := n.back.Session(logs.ID{}).GetTreeHead(n.ctx)
	noErr(t, err)
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"bob"}}, func(h *tlog.Served) { h.Cosigs = real.Cosigs }))
	bob.alarm(bob.tsync(), sync.AlarmRollback)
}

// TestRule_TL_TreeRollback: the server serves bob an older tree than it showed before: rollback alarm, kept until
// acknowledged.
func TestRule_TL_TreeRollback(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	alice.transparent()
	noErr(t, alice.tsync())
	before := n.back.Writes()
	n.create("bob")
	noErr(t, alice.tsync())
	for _, op := range []harness.Op{harness.OpGetTreeHead, harness.OpGetTreeLeaves, harness.OpGetConsistencyProof} {
		n.srv.Add(harness.Rollback(harness.Sel{Clients: []string{"alice"}, Op: op}, n.back, n.back.Writes()-before))
	}
	alice.alarm(alice.tsync(), sync.AlarmRollback)
	n.srv.Reset()
	if err := alice.tsync(); !errors.Is(err, sync.ErrTransparency) {
		t.Fatal("the alarm vanished when the server became honest again")
	}
	noErr(t, alice.e.AcceptTransparency(n.ctx))
}

// TestRule_TL_ForgedHead: a forged root, flipped leaves and a co-signature by a key nobody configured.
func TestRule_TL_ForgedHead(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	alice.transparent()
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"alice"}}, func(h *tlog.Served) { h.Root[0] ^= 1 }))
	alice.alarm(alice.tsync(), sync.AlarmSplit)

	n = newNet(t)
	alice = n.create("alice")
	alice.transparent()
	n.srv.Add(harness.Flip(harness.Sel{Clients: []string{"alice"}, Op: harness.OpGetTreeLeaves}, 0, 40, 0x01))
	if err := alice.tsync(); err == nil {
		t.Fatal("flipped leaf accepted")
	}
	// A co-signature of a key nobody configured counts for nothing.
	n = newNet(t)
	alice = n.create("alice")
	w := n.newWitness(t)
	noErr(t, alice.e.SetWitnesses([]crypto.Kid{w.Keys.Kid()}, 1))
	alice.transparent()
	rogue := crypto.GenerateAuthorityKeys()
	h, err := n.back.Session(logs.ID{}).GetTreeHead(n.ctx)
	noErr(t, err)
	c := tlog.Cosign(rogue, tlog.NewHead(origin, h.Size, h.Root), n.clock)
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"alice"}}, func(x *tlog.Served) {
		x.Cosigs = []tlog.ServedCosig{{Size: h.Size, Root: h.Root, Cosig: c.Encode()}}
	}))
	noErr(t, alice.tsync())
	if alice.e.Transparency().Witnessed != 0 {
		t.Fatal("a rogue co-signature counted")
	}
}

// TestRule_TL_WitnessCollusion: with k = 1 and the only witness colluding, bob's separate tree passes the key gate
// (the stated limit, M14 L1); with k = 2 and one honest witness it does not.
func TestRule_TL_WitnessCollusion(t *testing.T) {
	for _, k := range []uint64{1, 2} {
		s := newSplit(t)
		n, bob := s.n, s.bob
		honest := n.newWitness(t)
		colluding := crypto.GenerateAuthorityKeys()
		n.back.SetTransparency(origin, honest.Keys.Kid(), colluding.Kid())
		_, err := honest.Poll(n.ctx)
		noErr(t, err)
		kids := []crypto.Kid{colluding.Kid()}
		if k == 2 {
			kids = append(kids, honest.Keys.Kid())
			if bytes.Compare(kids[0][:], kids[1][:]) > 0 {
				kids[0], kids[1] = kids[1], kids[0]
			}
		}
		noErr(t, bob.e.SetWitnesses(kids, k))
		s.serveFork("bob")
		branch := s.branch(t)
		n.srv.Add(harness.RouteTree([]string{"bob"}, branch)...)
		bh, err := branch.Session(logs.ID{}).GetTreeHead(n.ctx)
		noErr(t, err)
		c := tlog.Cosign(colluding, tlog.NewHead(origin, bh.Size, bh.Root), n.clock)
		n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"bob"}}, func(h *tlog.Served) {
			h.Cosigs = []tlog.ServedCosig{{Size: bh.Size, Root: bh.Root, Cosig: c.Encode()}}
		}))
		bob.transparent()
		v, err := bob.e.CreateVault(n.ctx, bob.d, logs.VaultShared, nil)
		noErr(t, err)
		err = bob.e.Grant(n.ctx, bob.d, v, []sync.Share{{Account: n.acct(s.alice.d), Role: logs.RoleRead}})
		gated := errors.Is(err, sync.ErrUnwitnessed)
		if gated != (k == 2) {
			t.Fatalf("k = %d: %v", k, err)
		}
	}
}

// TestRule_TL_UnloggedEntry: the server serves alice's own newest entry but its tree does not hold it: alarm.
func TestRule_TL_UnloggedEntry(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	a2 := alice.pair("a2")
	alice.transparent()
	noErr(t, alice.tsync())
	b := memserver.New(func() uint64 { return n.clock })
	for _, en := range alice.d.Log().Entries()[:1] {
		h := en.Hash()
		noErr(t, b.Session(n.acct(alice.d)).AppendLog(n.ctx, logs.LogID{Kind: logs.KindAccount, ID: n.acct(alice.d)},
			sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: h, Bytes: en.Encode()}))
	}
	_ = a2
	n.srv.Add(harness.RouteTree([]string{"alice"}, b)...)
	alice.transparent()
	alice.store = sync.NewMemStore() // a device whose state was lost: no view, every own entry was validated
	alice.transparent()
	alice.alarm(alice.tsync(), sync.AlarmUnlogged)
}

// TestRule_TL_RecoveryFork: after losing every device, alice recovers on a fresh device; the server presents the
// fork. Against the logged tree it is a mismatch; in a separate tree the witness's co-signature is missing, so the
// confirmation by history is refused (CF-7, TL-10).
func TestRule_TL_RecoveryFork(t *testing.T) {
	for _, separate := range []bool{false, true} {
		s := newSplit(t)
		n := s.n
		w := n.newWitness(t)
		n.back.SetTransparency(origin, w.Keys.Kid())
		_, err := w.Poll(n.ctx)
		noErr(t, err)
		acct := n.acct(s.alice.d)
		s.serveFork("fresh")
		if separate {
			n.srv.Add(harness.RouteTree([]string{"fresh"}, s.branch(t))...)
		}
		tr := n.srv.Client("fresh", acct)
		e, err := sync.Open(sync.Config{Transport: tr, Store: sync.NewMemStore(), StateKey: bytes.Repeat([]byte{1}, 32),
			Account: sync.NewLogReplica(acct), Holder: logs.NewID(), Server: origin, Joined: sync.JoinedRecovery,
			Status: sync.StatusUnconfirmed, Now: func() uint64 { return n.clock },
			Transparency: tr.(sync.TransparencyTransport)})
		noErr(t, err)
		noErr(t, e.SetWitnesses([]crypto.Kid{w.Keys.Kid()}, 1))
		_, err = e.SyncAccount(n.ctx)
		noErr(t, err)
		_, err = e.SyncTransparency(n.ctx)
		if !separate {
			if !errors.Is(err, sync.ErrTransparency) {
				t.Fatalf("fork against the logged tree: %v", err)
			}
			if !errors.Is(e.CheckOwn(), sync.ErrTransparency) {
				t.Fatal("verdict")
			}
			continue
		}
		noErr(t, err)
		if !errors.Is(e.CheckOwn(), sync.ErrUnwitnessed) {
			t.Fatal("a fork in a separate tree passed the recovery check")
		}
	}
}

// TestRule_TL_SwitchKeepsPeerEvidence: the server logs another entry at a position of bob's log (the entry it shows
// someone else) and bob's own again, so that only the conflict is left as evidence of the equivocation. Alice's phone
// monitors bob. When the phone accepts a genuine resolution of a fork of alice's own log (TL-7a), the switch
// acknowledges alice's conflicts only: bob's conflict stays an alarm (`conflict`, naming bob's tag), and a second
// acknowledgement of the switch does not reset it.
func TestRule_TL_SwitchKeepsPeerEvidence(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	ctx := n.ctx
	codes, out, err := alice.d.AddRecoveryCodes()
	noErr(t, err)
	noErr(t, alice.e.Publish(ctx, out))
	bob := n.create("bob")
	v := logs.NewID()
	noErr(t, alice.transport().CreateVault(ctx, v))
	n.back.SetRole(v, n.acct(bob.d), memserver.RoleRead)
	phone := alice.pair("phone")
	_, err = phone.e.Contact(ctx, n.acct(bob.d))
	noErr(t, err)
	// The phone writes on a branch of alice's log the server shows it alone; alice's laptop on the main one.
	n.srv.Add(harness.Fork([]string{"phone"}, n.back.Clone()))
	offline, err := phone.d.AddCredential([]byte("phone"), "phone")
	noErr(t, err)
	noErr(t, phone.e.Publish(ctx, offline))
	n.srv.Reset()
	out, err = alice.d.AddCredential([]byte("laptop"), "laptop")
	noErr(t, err)
	noErr(t, alice.e.Publish(ctx, out))
	abandoned := offline.Account[0]
	n.back.LogLeaf(n.acct(alice.d), abandoned.Seq, abandoned.Hash()) // the server logged the phone's branch too
	envs := account.Envelopes{}
	for _, au := range alice.d.Log().Authorities() {
		kid := au.Kid()
		got, err := alice.transport().GetEnvelopes(ctx, kid[:], 0)
		noErr(t, err)
		for _, env := range got {
			en, _ := alice.d.Log().Entry(*env.LogSeq)
			envs[account.EnvelopeKey{Entry: en.Hash(), Recipient: kid}] = env.Payload
		}
	}
	noErr(t, alice.e.SyncVaultLog(ctx, alice.vault))
	out, err = alice.d.ResolveFork(account.ResolveParams{Keep: alice.d.Log().Entries(), Abandon: abandoned.Ref(),
		Code: codes[0], Envelopes: envs, Personal: alice.e.VaultLog(alice.vault)})
	noErr(t, err)
	noErr(t, alice.e.Publish(ctx, out))

	phone.transparent()
	phone.alarm(phone.tsync(), sync.AlarmConflict) // alice's own fork in the tree
	genesis := bob.d.Log().Entries()[0].Hash()
	n.back.LogLeaf(n.acct(bob.d), 0, logs.Hash{9})
	n.back.LogLeaf(n.acct(bob.d), 0, genesis)
	noErr(t, phone.e.AcceptResolution(ctx, phone.d, func(sync.Fork) bool { return true }))
	phone.alarm(phone.e.AcknowledgeSwitch(ctx), sync.AlarmConflict)
	if a := phone.e.Transparency().Alarm; a.Tag == nil || *a.Tag != tlog.Tag(n.acct(bob.d)) {
		t.Fatalf("the alarm does not name bob: %+v", a)
	}
	if err := phone.e.AcknowledgeSwitch(ctx); !errors.Is(err, sync.ErrTransparency) {
		t.Fatalf("a second switch acknowledgement: %v", err)
	}
	phone.alarm(phone.tsync(), sync.AlarmConflict)
}

// witnessView serves a witness the tree calls through the harness (mutations apply) and stores its co-signatures on
// the honest backend.
type witnessView struct {
	sync.TransparencyTransport
	back *memserver.Session
}

func (v witnessView) AddCosignature(ctx context.Context, c tlog.ServedCosig) (bool, error) {
	return v.back.AddCosignature(ctx, c)
}

// TestRule_TL_EmptyHeadWitness: the server shows a fresh witness the empty tree with another root than the empty one.
// The witness refuses it as a split and keeps its state, which still loads; it co-signs the honest tree afterwards.
func TestRule_TL_EmptyHeadWitness(t *testing.T) {
	n := newNet(t)
	dir := t.TempDir()
	_, err := witness.Init(dir, origin)
	noErr(t, err)
	keys, st, err := witness.Load(dir)
	noErr(t, err)
	n.back.SetTransparency(origin, keys.Kid())
	w := &witness.Witness{Dir: dir, Keys: keys, State: st, Now: func() time.Time { return time.Unix(int64(n.clock), 0) },
		Server: witnessView{TransparencyTransport: n.srv.Client("witness", logs.ID{}).(sync.TransparencyTransport),
			back: n.back.Session(logs.ID{})},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"witness"}}, func(h *tlog.Served) { h.Root = tlog.Hash{1} }))
	if _, err := w.Poll(n.ctx); !errors.Is(err, tlog.ErrSplit) {
		t.Fatalf("empty tree with another root: %v", err)
	}
	if _, st, err := witness.Load(dir); err != nil || st.Size != 0 || st.Root != tlog.EmptyRoot() {
		t.Fatalf("the witness's state after the refused head: %+v %v", st, err)
	}
	n.srv.Reset()
	n.create("alice")
	stored, err := w.Poll(n.ctx)
	noErr(t, err)
	if !stored {
		t.Fatal("the honest tree was not co-signed")
	}
}

// TestRule_TL_CosigAhead: an honest witness whose clock runs a day ahead. The server refuses its co-signature
// (TL-15); a server that kept one (stored before the rule, or served on purpose) gets nothing from it at a device that
// recovers: the co-signature is not counted, so it cannot pass as fresh for a day (TL-10). Once the witness's clock is
// right again, its next co-signature counts.
func TestRule_TL_CosigAhead(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	w := n.newWitness(t)
	n.back.SetTransparency(origin, w.Keys.Kid())
	w.Now = func() time.Time { return time.Unix(int64(n.clock+86400), 0) }
	if _, err := w.Poll(n.ctx); err == nil {
		t.Fatal("a co-signature a day ahead was stored")
	}
	h, err := n.back.Session(logs.ID{}).GetTreeHead(n.ctx)
	noErr(t, err)
	if len(h.Cosigs) != 0 {
		t.Fatal("the server kept the co-signature")
	}
	alice.store = sync.NewMemStore() // a device that recovers: no view yet
	alice.transparent()
	noErr(t, alice.e.SetWitnesses([]crypto.Kid{w.Keys.Kid()}, 1))
	c := tlog.Cosign(w.Keys, tlog.NewHead(origin, h.Size, h.Root), n.clock+86400)
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"alice"}}, func(x *tlog.Served) {
		x.Cosigs = []tlog.ServedCosig{{Size: h.Size, Root: h.Root, Cosig: c.Encode()}}
	}))
	noErr(t, alice.tsync())
	if alice.e.Transparency().Witnessed != 0 {
		t.Fatal("the co-signature from the future counted")
	}
	if !errors.Is(alice.e.CheckOwn(), sync.ErrUnwitnessed) {
		t.Fatal("the co-signature from the future passed as fresh")
	}
	n.srv.Reset()
	w.Now = func() time.Time { return time.Unix(int64(n.clock), 0) }
	stored, err := w.Poll(n.ctx)
	noErr(t, err)
	if !stored {
		t.Fatal("the honest co-signature was not stored")
	}
	noErr(t, alice.tsync())
	noErr(t, alice.e.CheckOwn())
}
