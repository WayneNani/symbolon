package harness_test

// Transparency log (spec/20, AP 4.2): a server that shows different account logs to different clients, rolls the
// tree back, forges heads, colludes with witnesses, serves unlogged entries or forks a recovering device.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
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

// treeOrigin is the origin of generation n of the tree that a client computes for the harness server (20 CP-1).
func treeOrigin(n uint64) string {
	o, err := tlog.Origin(origin, n)
	if err != nil {
		panic(err)
	}
	return o
}

// newWitness is a witness that the honest backend allows; Cosign lets it co-sign the backend's tree.
func (n *net) newWitness(name string) *memserver.Cosigner {
	w := memserver.NewCosigner(name, false)
	n.allowed = append(n.allowed, w.Cosigner)
	n.back.SetTransparency(treeOrigin(1), n.allowed...)
	return w
}

func (n *net) cosign(w *memserver.Cosigner) {
	n.t.Helper()
	noErr(n.t, w.Cosign(n.back, n.clock))
}

// requires makes the device require k of the witnesses.
func (x *device) requires(k uint64, ws ...*memserver.Cosigner) {
	x.n.t.Helper()
	var cs []tlog.Cosigner
	for _, w := range ws {
		cs = append(cs, w.Cosigner)
	}
	noErr(x.n.t, x.e.SetWitnesses(cs, k, nil))
}

// serveRecords shows a client these records instead of the stored ones.
func (n *net) serveRecords(client string, rs ...tlog.Record) {
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{client}}, func(h *tlog.Served) { h.Records = rs }))
}

// head returns the size and root of a server's tree.
func (n *net) head(s *memserver.Server) (uint64, tlog.Hash) {
	n.t.Helper()
	h, err := s.Session(logs.ID{}).GetTreeHead(n.ctx, treeOrigin(1))
	noErr(n.t, err)
	return h.Size, h.Root
}

// follower is a witness that keeps the newest checkpoint it co-signed (20 WI-2: tlog.Advance).
type follower struct {
	*memserver.Cosigner
	last tlog.Checkpoint
}

func (n *net) newFollower(name string) *follower {
	w := &follower{Cosigner: n.newWitness(name)}
	w.reset()
	return w
}

func (w *follower) reset() { w.last = tlog.Checkpoint{Origin: treeOrigin(1), Root: tlog.EmptyRoot()} }

// sign returns the co-signed newest checkpoint that tr serves, or why the witness refuses it.
func (w *follower) sign(n *net, tr sync.TransparencyTransport) (tlog.Record, error) {
	n.t.Helper()
	h, err := tr.GetTreeHead(n.ctx, treeOrigin(1))
	noErr(n.t, err)
	c, err := tlog.ParseNote(h.Checkpoint, treeOrigin(1))
	if err != nil {
		return tlog.Record{}, err
	}
	key, err := tlog.ParseVerifierKey(h.LogKey)
	noErr(n.t, err)
	proof, _ := tr.GetConsistencyProof(n.ctx, w.last.Size, c.Size)
	if w.last, err = tlog.Advance(w.last, c, key, proof); err != nil {
		return tlog.Record{}, err
	}
	return w.Record(c, n.clock), nil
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
	b.SetTransparency(treeOrigin(1))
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

// grant shares a new vault of bob with alice: the key gate (TL-8).
func (s *split) grant() error {
	s.n.t.Helper()
	v, err := s.bob.e.CreateVault(s.n.ctx, s.bob.d, logs.VaultShared, nil)
	noErr(s.n.t, err)
	return s.bob.e.Grant(s.n.ctx, s.bob.d, v, []sync.Share{{Account: s.n.acct(s.alice.d), Role: logs.RoleRead}})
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
	w := n.newWitness("w")
	n.cosign(w)
	bob.requires(1, w)
	bob.transparent()
	s.serveFork("bob")
	n.srv.Add(harness.RouteTree([]string{"bob"}, s.branch(t))...)
	bob.transparent()
	noErr(t, bob.tsync()) // a consistent separate tree: monitoring alone cannot tell (M14 S1)
	if err := s.grant(); !errors.Is(err, sync.ErrUnwitnessed) {
		t.Fatalf("grant to the forked identity: %v", err)
	}
	// The server relays the witness's co-signature of the real tree: a larger tree than bob's view, which the
	// server must then have rolled back for bob.
	real, err := n.back.Session(logs.ID{}).GetTreeHead(n.ctx, treeOrigin(1))
	noErr(t, err)
	n.serveRecords("bob", real.Records...)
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
	alice.requires(1, n.newWitness("w"))
	alice.transparent()
	size, root := n.head(n.back)
	n.serveRecords("alice", memserver.NewCosigner("rogue", false).Record(n.back.LogNote(size, root), n.clock))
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
		n := s.n
		honest, colluding := n.newWitness("honest"), n.newWitness("colluding")
		n.cosign(honest)
		s.bob.requires(k, []*memserver.Cosigner{colluding, honest}[:k]...)
		s.serveFork("bob")
		branch := s.branch(t)
		n.srv.Add(harness.RouteTree([]string{"bob"}, branch)...)
		size, root := n.head(branch)
		n.serveRecords("bob", colluding.Record(branch.LogNote(size, root), n.clock))
		s.bob.transparent()
		if err := s.grant(); errors.Is(err, sync.ErrUnwitnessed) != (k == 2) {
			t.Fatalf("k = %d: %v", k, err)
		}
	}
}

// TestRule_TL_ResetWitness: a witness that lost its state (a restore, a reset) co-signs a separate tree that it refused
// before. It counts as one of k only: with k = 2 bob's key gate waits for the honest one.
func TestRule_TL_ResetWitness(t *testing.T) {
	s := newSplit(t)
	n := s.n
	honest, w := n.newWitness("honest"), n.newFollower("reset")
	n.cosign(honest)
	_, err := w.sign(n, n.back.Session(logs.ID{}))
	noErr(t, err)
	branch := s.branch(t)
	if _, err := w.sign(n, branch.Session(logs.ID{})); !errors.Is(err, tlog.ErrRollback) {
		t.Fatalf("the witness with its state: %v", err)
	}
	w.reset()
	rec, err := w.sign(n, branch.Session(logs.ID{}))
	noErr(t, err)
	s.bob.requires(2, honest, w.Cosigner)
	s.serveFork("bob")
	n.srv.Add(harness.RouteTree([]string{"bob"}, branch)...)
	n.serveRecords("bob", rec)
	s.bob.transparent()
	if err := s.grant(); !errors.Is(err, sync.ErrUnwitnessed) {
		t.Fatalf("a reset witness alone: %v", err)
	}
}

// TestRule_TL_SecondOrigin: the server keeps a separate tree for bob under another origin, and the witness, which never
// compares origins, co-signs it. Bob computes the origin from the server URL: the records count for nothing.
func TestRule_TL_SecondOrigin(t *testing.T) {
	s := newSplit(t)
	n := s.n
	w := n.newWitness("w")
	s.bob.requires(1, w)
	s.serveFork("bob")
	branch := s.branch(t)
	n.srv.Add(harness.RouteTree([]string{"bob"}, branch)...)
	size, root := n.head(branch)
	other := memserver.New(func() uint64 { return n.clock })
	other.SetTransparency("other.example.org/symbolon-tlog/1")
	n.serveRecords("bob", w.Record(other.LogNote(size, root), n.clock))
	s.bob.transparent()
	if err := s.grant(); !errors.Is(err, sync.ErrUnwitnessed) {
		t.Fatalf("a checkpoint of another origin: %v", err)
	}
	if st := s.bob.e.Transparency(); st.Witnessed != 0 || st.Witnesses[0].Problem == nil {
		t.Fatalf("status %+v", st)
	}
}

// TestRule_TL_UnconfirmedGeneration: the server moves to a new generation that nobody announced. Alice's device reports
// it and accepts nothing of the new tree, however often the server is asked.
func TestRule_TL_UnconfirmedGeneration(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	alice.transparent()
	noErr(t, alice.tsync())
	before := alice.e.State().Encode()
	n.create("bob")
	n.back.SetTransparency(treeOrigin(2))
	for range 2 {
		if err := alice.tsync(); !errors.Is(err, sync.ErrGeneration) {
			t.Fatalf("an unconfirmed generation: %v", err)
		}
	}
	if !bytes.Equal(alice.e.State().Encode(), before) {
		t.Fatal("the state changed")
	}
}

// TestRule_TL_GenerationContinuity: the tree of the new generation holds a fork of alice's log. After bob's user confirmed
// the generation, the device finds the other entry where the old tree had alice's: a split alarm that names alice, also
// after a restart.
func TestRule_TL_GenerationContinuity(t *testing.T) {
	s := newSplit(t)
	n, bob := s.n, s.bob
	bob.transparent()
	noErr(t, bob.tsync())
	s.serveFork("bob")
	branch := s.branch(t)
	branch.SetTransparency(treeOrigin(2))
	n.srv.Add(harness.RouteTree([]string{"bob"}, branch)...)
	bob.transparent()
	bob.alarm(bob.e.ConfirmGeneration(n.ctx, 2), sync.AlarmSplit)
	bob.transparent()
	bob.alarm(bob.tsync(), sync.AlarmSplit)
	if a := bob.e.Transparency().Alarm; a.Tag == nil || *a.Tag != tlog.Tag(n.acct(s.alice.d)) {
		t.Fatalf("the alarm does not name alice: %+v", a)
	}
}

// TestRule_TL_StolenLogKey: a thief of the log key has the witness co-sign an invented continuation of the tree. The
// witness then refuses the real tree, so alice's device waits for witnesses (TL-8c) and reports staleness (TL-9). Shown
// the forged co-signature it raises a split alarm with evidence for third parties (CL-5); no invented leaf is accepted.
func TestRule_TL_StolenLogKey(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	w := n.newFollower("w")
	alice.requires(1, w.Cosigner)
	alice.transparent()
	noErr(t, alice.tsync())
	invented := n.back.Clone()
	invented.LogLeaf(logs.ID{9}, 0, logs.Hash{9})
	forged, err := w.sign(n, invented.Session(logs.ID{}))
	noErr(t, err)
	n.create("bob")
	if _, err := w.sign(n, n.back.Session(logs.ID{})); !errors.Is(err, tlog.ErrSplit) {
		t.Fatalf("the witness on the real tree: %v", err)
	}
	noErr(t, alice.tsync())
	n.clock += sync.StaleAfter
	noErr(t, alice.tsync())
	if st := alice.e.Transparency(); !st.OwnStale || !st.Witnesses[0].Stale || !errors.Is(alice.e.CheckOwn(), sync.ErrUnwitnessed) {
		t.Fatalf("without co-signatures %+v", st)
	}
	n.serveRecords("alice", forged)
	alice.alarm(alice.tsync(), sync.AlarmSplit)
	if size, _ := n.head(n.back); alice.e.Transparency().Size != size || alice.e.Transparency().Alarm.Evidence == nil {
		t.Fatalf("status %+v", alice.e.Transparency())
	}
}

// refusesRecord checks that a co-signer whose record the server changed does not count at a device that requires it: the
// status names the reason and the device's own log stays unwitnessed (TL-10).
func refusesRecord(t *testing.T, change func(note []byte) []byte, reason error) {
	t.Helper()
	n := newNet(t)
	alice := n.create("alice")
	w := n.newWitness("w")
	alice.requires(1, w)
	alice.transparent()
	n.cosign(w)
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"alice"}}, func(h *tlog.Served) {
		h.Records[0].Note = change(h.Records[0].Note)
	}))
	noErr(t, alice.tsync())
	if st := alice.e.Transparency(); st.Witnessed != 0 || !errors.Is(st.Witnesses[0].Problem, reason) {
		t.Fatalf("status %+v", st)
	}
	if err := alice.e.CheckOwn(); !errors.Is(err, sync.ErrUnwitnessed) {
		t.Fatalf("verdict %v", err)
	}
	n.srv.Reset()
	noErr(t, alice.tsync())
	noErr(t, alice.e.CheckOwn())
}

// lastLine returns the offset of the last line of a note, the co-signer's ML-DSA-44 line.
func lastLine(note []byte) int { return bytes.LastIndexByte(note[:len(note)-1], '\n') + 1 }

// TestRule_TL_TruncatedCosigner: the server drops the ML-DSA-44 line of a hybrid co-signer (CO-1).
func TestRule_TL_TruncatedCosigner(t *testing.T) {
	refusesRecord(t, func(b []byte) []byte { return b[:lastLine(b)] }, tlog.ErrUncosigned)
}

// TestRule_TL_DuplicateLines: a repeated signature line makes the whole note malformed (CP-3).
func TestRule_TL_DuplicateLines(t *testing.T) {
	refusesRecord(t, func(b []byte) []byte { return append(bytes.Clone(b), b[lastLine(b):]...) }, tlog.ErrMalformed)
}

// TestRule_TL_ExtensionLine: a checkpoint with an extension line is malformed (CP-2).
func TestRule_TL_ExtensionLine(t *testing.T) {
	refusesRecord(t, func(b []byte) []byte { return bytes.Replace(b, []byte("\n\n"), []byte("\nextension\n\n"), 1) }, tlog.ErrMalformed)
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
		w := n.newWitness("w")
		n.cosign(w)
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
		noErr(t, e.SetWitnesses([]tlog.Cosigner{w.Cosigner}, 1, nil))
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

// TestRule_TL_EmptyHeadWitness: the server shows a fresh witness the empty tree with another root than the empty one.
// The witness refuses the checkpoint and keeps its state; it co-signs the honest tree afterwards.
func TestRule_TL_EmptyHeadWitness(t *testing.T) {
	n := newNet(t)
	w := n.newFollower("w")
	view := n.srv.Client("witness", logs.ID{}).(sync.TransparencyTransport)
	n.srv.Add(harness.EditHead(harness.Sel{Clients: []string{"witness"}}, func(h *tlog.Served) {
		empty, other := tlog.EmptyRoot(), tlog.Hash{1}
		h.Checkpoint = bytes.Replace(n.back.LogNote(0, empty).Encode(), []byte(base64.StdEncoding.EncodeToString(empty[:])),
			[]byte(base64.StdEncoding.EncodeToString(other[:])), 1)
	}))
	if _, err := w.sign(n, view); !errors.Is(err, tlog.ErrMalformed) || w.last.Root != tlog.EmptyRoot() {
		t.Fatalf("empty tree with another root: %v, state %+v", err, w.last)
	}
	n.srv.Reset()
	n.create("alice")
	_, err := w.sign(n, view)
	noErr(t, err)
}

// TestRule_TL_CosigAhead: an honest witness whose clock runs a day ahead. The server refuses its record (TL-15); served on
// purpose, it gives the server nothing at a device that recovers: it is not counted, so it cannot pass as fresh for a day
// (TL-10). Its checkpoint is still compared with the view. Once the witness's clock is right again, its next record counts.
func TestRule_TL_CosigAhead(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	w := n.newWitness("w")
	if err := w.Cosign(n.back, n.clock+86400); !errors.Is(err, sync.ErrInvalid) {
		t.Fatalf("a co-signature a day ahead: %v", err)
	}
	alice.store = sync.NewMemStore() // a device that recovers: no view yet
	alice.transparent()
	alice.requires(1, w)
	size, root := n.head(n.back)
	n.serveRecords("alice", w.Record(n.back.LogNote(size, root), n.clock+86400))
	noErr(t, alice.tsync())
	if alice.e.Transparency().Witnessed != 0 {
		t.Fatal("the co-signature from the future counted")
	}
	if !errors.Is(alice.e.CheckOwn(), sync.ErrUnwitnessed) {
		t.Fatal("the co-signature from the future passed as fresh")
	}
	n.srv.Reset()
	n.cosign(w)
	noErr(t, alice.tsync())
	noErr(t, alice.e.CheckOwn())
	n.serveRecords("alice", w.Record(n.back.LogNote(size, tlog.Hash{1}), n.clock+86400))
	alice.alarm(alice.tsync(), sync.AlarmSplit)
}
