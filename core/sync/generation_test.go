package sync_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

const secondOrigin = "vault.example.org/symbolon-tlog/2"

// TestTransparencyUpgrade (20 §5.1): the transparency part of a state from before the C2SP formats is dropped when it
// is read; only its alarm stays, until the user acknowledges it.
func TestTransparencyUpgrade(t *testing.T) {
	type oldSeen struct {
		Kid  crypto.Kid `cbor:"kid"`
		Size uint64     `cbor:"size"`
		Root tlog.Hash  `cbor:"root"`
		Time uint64     `cbor:"time"`
		Seen uint64     `cbor:"seen"`
	}
	type oldTlog struct {
		View      tlog.View   `cbor:"view"`
		Witnesses []oldSeen   `cbor:"witnesses"`
		Threshold uint64      `cbor:"threshold"`
		Witnessed uint64      `cbor:"witnessed"`
		Baseline  uint64      `cbor:"baseline"`
		Alarm     *sync.Alarm `cbor:"alarm,omitempty"`
	}
	w := newWorld(t)
	a := w.create("a")
	a.transparent()
	a.mustSync()
	view := a.e.State().Tlog.View
	alarm := &sync.Alarm{Kind: sync.AlarmRollback, At: 5, Size: 7, Other: 6}
	b, err := cbor.Marshal(oldTlog{View: view, Witnesses: []oldSeen{{Kid: crypto.Kid{1}, Size: 1}}, Threshold: 1, Witnessed: 1,
		Alarm: alarm})
	ok(t, err)
	a.resealState(func(s *sync.ClientState) {
		s.Tlog = &sync.TlogState{}
		ok(t, cbor.Unmarshal(b, s.Tlog))
	})
	tt := a.transparent()
	st := a.e.Transparency()
	if st.Size != 0 || st.Generation != 1 || len(st.Witnesses) != 0 || st.Threshold != 0 || st.Alarm == nil || *st.Alarm != *alarm {
		t.Fatalf("after the update %+v", st)
	}
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmRollback)
	ok(t, a.e.AcceptTransparency(w.ctx))
	a.reopenWith(tt)
	if st = a.mustSync(); st.Size != view.Size {
		t.Fatalf("scanned %d of %d leaves", st.Size, view.Size)
	}
}

// TestGeneration (CL-1): another generation is reported and taken only on the user's confirmation of the one the server
// runs; the configured witnesses stay, what they signed does not.
func TestGeneration(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	want(t, a.e.ConfirmGeneration(w.ctx, 2), sync.ErrInvalid) // no transport
	k := w.witness()
	ok(t, a.e.SetWitnesses([]tlog.Cosigner{k.Cosigner}, 1, new(uint64(0))))
	tt := a.transparent()
	w.cosign(k)
	size := a.mustSync().Size
	rotate(t, a) // the new tree holds more of the own log than the old view
	w.srv.SetTransparency(secondOrigin, w.witnesses...)
	before := a.e.State().Counter
	_, err := a.tsync()
	want(t, err, sync.ErrGeneration)
	for n, target := range map[uint64]error{0: sync.ErrInvalid, 1: sync.ErrInvalid, 3: sync.ErrGeneration} {
		want(t, a.e.ConfirmGeneration(w.ctx, n), target)
	}
	if st := a.e.Transparency(); st.Alarm != nil || st.Generation != 1 || st.Size != size || a.e.State().Counter != before {
		t.Fatalf("a refused generation changed the state: %+v", st)
	}
	ok(t, a.e.ConfirmGeneration(w.ctx, 2))
	a.reopenWith(tt)
	st := a.e.Transparency()
	size++
	if st.Generation != 2 || st.Size != size || st.Threshold != 1 || !st.PQSet || len(st.Witnesses) != 1 || st.Witnessed != 0 || st.Witnesses[0].Size != 0 {
		t.Fatalf("after the confirmation %+v", st)
	}
	if a.e.State().Tlog.Former != nil {
		t.Fatal("the reached entries of the old generation are kept")
	}
	want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
	w.cosign(k)
	a.mustSync()
	ok(t, a.e.CheckOwn())
	// An alarm that stands stays; the generation is taken all the same, so that the user can acknowledge it.
	a.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = &sync.Alarm{Kind: sync.AlarmRollback} })
	a.reopenWith(tt)
	w.srv.SetTransparency("vault.example.org/symbolon-tlog/3")
	want(t, a.e.ConfirmGeneration(w.ctx, 3), sync.ErrTransparency)
	ok(t, a.e.AcceptTransparency(w.ctx))
	if st := a.e.Transparency(); st.Generation != 3 || st.Alarm != nil || st.Size != size {
		t.Fatalf("after the acknowledgement %+v", st)
	}
}

// TestGenerationContinuity (CL-1): an entry of a monitored account that the new tree holds at another value is a split
// alarm that names the account, also when the tree reaches it only later or in the generation after the next.
func TestGenerationContinuity(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("a"), w.create("b")
	rotate(t, b)
	link(t, w, a, b)
	_, err := a.e.Contact(w.ctx, acct(b))
	ok(t, err)
	tt := a.transparent()
	size := a.mustSync().Size
	// The new trees end one leaf earlier (the restore lost b's newest entry); a has not validated that entry, and the
	// server no longer serves b's log to a.
	a.resealState(func(s *sync.ClientState) {
		for i := range s.Peers {
			s.Peers[i].Seen = logs.LogRef{}
		}
		s.Copies = nil
	})
	a.tr = &faulty{Transport: a.tr, hook: func(op string, id logs.ID) error {
		if op == "GetLog" && id == acct(b) {
			return sync.ErrForbidden
		}
		return nil
	}}
	a.reopenWith(tt)
	leaves := mustLeaves(t, w, size)
	i := size - 1
	for l, _ := tlog.DecodeLeaf(leaves[i]); l.Account != tlog.Tag(acct(b)); l, _ = tlog.DecodeLeaf(leaves[i]) {
		i--
	}
	short := append(append([][]byte(nil), leaves[:i]...), leaves[i+1:]...)
	tt.tree = short
	for i, o := range []string{secondOrigin, "vault.example.org/symbolon-tlog/3"} {
		n := uint64(i) + 2
		w.srv.SetTransparency(o)
		ok(t, a.e.ConfirmGeneration(w.ctx, n))
		if f := a.e.State().Tlog.Former; len(f) != 1 || f[0].Tag != tlog.Tag(acct(b)) || len(f[0].Entries) != 2*32 {
			t.Fatalf("generation %d: former entries %+v", n, f)
		}
	}
	other, err := tlog.DecodeLeaf(leaves[i])
	ok(t, err)
	other.Entry[0] ^= 1
	tt.tree = append(append([][]byte(nil), short...), other.Encode())
	_, err = a.tsync()
	a.alarmed(err, sync.AlarmSplit)
	if got := a.e.Transparency().Alarm.Tag; got == nil || *got != tlog.Tag(acct(b)) {
		t.Fatalf("the alarm names %v", got)
	}
	// The honest entry fits.
	a.resealState(func(s *sync.ClientState) { s.Tlog.Alarm = nil })
	a.reopenWith(tt)
	tt.tree = append(append([][]byte(nil), short...), leaves[i])
	a.mustSync()
	if a.e.State().Tlog.Former != nil {
		t.Fatal("reached entries kept")
	}
}

// TestGenerationAcknowledged: the user's acknowledgement of the split of an account drops what the generation before
// held of it, also by a switch (TL-7a); other accounts' entries stay; waived positions are not compared.
func TestGenerationAcknowledged(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	rotate(t, a)
	tt := a.transparent()
	a.mustSync()
	own := tlog.Tag(acct(a))
	former := []tlog.TagLog{{Tag: own, Entries: make([]byte, 64)}, {Tag: tlog.Hash{0: 0xff, 1: 0xff}, Entries: make([]byte, 32)}}
	if own[0] == 0xff {
		t.Skip("the tags would not be sorted")
	}
	for name, tc := range map[string]struct {
		waive  uint64
		alarm  *sync.Alarm
		accept bool
		left   int
		err    error
	}{
		"split":                    {0, nil, false, 2, sync.ErrTransparency},
		"waived":                   {2, nil, false, 1, nil},
		"one of two waived":        {1, nil, false, 2, sync.ErrTransparency},
		"acknowledged":             {0, &sync.Alarm{Kind: sync.AlarmSplit, Tag: &own}, true, 1, nil},
		"another alarm":            {0, &sync.Alarm{Kind: sync.AlarmMismatch, Tag: &own}, true, 2, sync.ErrTransparency},
		"a split of the tree only": {0, &sync.Alarm{Kind: sync.AlarmSplit}, true, 2, sync.ErrTransparency},
	} {
		a.resealState(func(s *sync.ClientState) {
			s.Tlog.Former, s.Tlog.Alarm = append([]tlog.TagLog(nil), former...), tc.alarm
			s.Tlog.Former[0].WaiveTo = tc.waive
		})
		a.reopenWith(tt)
		var err error
		if tc.accept {
			err = a.e.AcceptTransparency(w.ctx)
		} else {
			_, err = a.tsync()
		}
		if left := len(a.e.State().Tlog.Former); !errors.Is(err, tc.err) || left != tc.left {
			t.Errorf("%s: %v, %d left", name, err, left)
		}
	}
	// A further generation keeps the older entries, which the view of this one contradicts.
	a.resealState(func(s *sync.ClientState) { s.Tlog.Former, s.Tlog.Alarm = former[:1], nil })
	a.reopenWith(tt)
	w.srv.SetTransparency(secondOrigin)
	a.alarmed(a.e.ConfirmGeneration(w.ctx, 2), sync.AlarmSplit)
}

// TestGenerationHandoverAndGossip (CL-4): a device takes a higher generation from a handover, with the head as a floor
// of the new tree, and ignores the head of a lower one; gossip of another generation is not compared.
func TestGenerationHandoverAndGossip(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k := w.witness()
	ok(t, a.e.SetWitnesses([]tlog.Cosigner{k.Cosigner}, 1, new(uint64(0))))
	a.transparent()
	size := a.mustSync().Size
	a2 := a.pair("a2")
	a2.transparent()
	a2.mustSync()
	old := a.e.Handover()
	w.srv.SetTransparency(secondOrigin, w.witnesses...)
	ok(t, a.e.ConfirmGeneration(w.ctx, 2))
	_, err := a2.e.MergeHandover(w.ctx, a.e.Handover())
	ok(t, err)
	if s := a2.e.State().Tlog; s.Generation != 2 || s.View.Size != 0 || s.Floor == nil || s.Floor.Size < size || len(s.Former) != 1 || s.PQMin == nil || len(s.Witnesses) != 1 {
		t.Fatalf("after the handover of generation 2: %+v", s)
	}
	a2.mustSync()
	_, err = a2.e.MergeHandover(w.ctx, old)
	ok(t, err)
	if s := a2.e.State().Tlog; s.Generation != 2 || s.Floor != nil {
		t.Fatalf("after the handover of generation 1: %+v", s)
	}
	for i, n := range []uint64{0, 1, 3} { // 0: a device from before the switch
		craft(t, a2, a.holder, a2.d.AKEpoch(), uint64(i)+1, a2.d.AK(), gossip{Logs: a2.e.State().Logs, Heads: []sync.HeadRef{},
			Tlog: &sync.GossipTree{N: n, TreeRef: sync.TreeRef{Size: 1, Root: tlog.Hash{9}}}})
		ok(t, a2.e.CheckGossip(w.ctx, a2.d.AK(), a2.d.AKEpoch()))
	}
	// A handover without a generation is malformed (20 TL-6a).
	h, err := sync.DecodeHandover(old)
	ok(t, err)
	h.Tlog.Generation = 0
	_, err = sync.DecodeHandover(h.Encode())
	want(t, err, sync.ErrMalformed)
}

// TestPostQuantumMinimum (CO-6, CL-2): with a post-quantum capable co-signer configured, one of the required ones must be
// such; the user may lower it, and the setting survives a restart.
func TestPostQuantumMinimum(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	pq, classical := memserver.NewCosigner("pq", false), memserver.NewCosigner("classical", true)
	w.srv.SetTransparency(treeOrigin, pq.Cosigner, classical.Cosigner)
	a.requires(1, pq, classical)
	tt := a.transparent()
	w.cosign(classical)
	st := a.mustSync()
	if st.PQMin != 1 || st.PQDefault != 1 || st.PQSet || st.Witnessed != 0 || st.Witnesses[0].PostQuantum() || !st.Witnesses[1].PostQuantum() {
		t.Fatalf("by default %+v", st)
	}
	want(t, a.e.CheckOwn(), sync.ErrUnwitnessed)
	ok(t, a.e.SetWitnesses([]tlog.Cosigner{pq.Cosigner, classical.Cosigner}, 1, new(uint64(0))))
	a.reopenWith(tt)
	if st = a.e.Transparency(); st.PQMin != 0 || st.PQDefault != 1 || !st.PQSet || st.Witnessed != st.Size {
		t.Fatalf("lowered %+v", st)
	}
	ok(t, a.e.CheckOwn())
}

// TestTransparencyEvidence (CL-5): a split alarm about a checkpoint that the log key signed holds what proves it to a
// third party, as far as this device has a signed checkpoint of its own view.
func TestTransparencyEvidence(t *testing.T) {
	w := newWorld(t)
	a := w.create("a")
	k, low := w.witness(), memserver.NewCosigner("a", false) // names after and before the origin
	other := w.create("other")
	rotate(t, other)
	fake := tlog.Root([]tlog.Hash{{9}})
	fork := append(mustLeaves(t, w, 1), tlog.NewLeaf(logs.ID{9}, 0, tlog.Hash{9}).Encode(), tlog.NewLeaf(logs.ID{8}, 0, tlog.Hash{9}).Encode())
	forged := w.srv.LogNote(3, tlog.Root(treeHashes(fork)))
	otherKey := func(h tlog.Served) tlog.Served {
		other, err := crypto.NewNoteSigner(treeOrigin, crypto.NoteEd25519, make([]byte, 32))
		ok(t, err)
		c := tlog.Checkpoint{Origin: treeOrigin, Size: 3, Root: mustRoot(t, w, 3)}
		line, err := tlog.Sign(other, c, 0)
		ok(t, err)
		h.LogKey, h.Checkpoint = tlog.NewVerifierKey(other.Key()).String(), tlog.Note{Checkpoint: c, Lines: []tlog.Line{line}}.Encode()
		return h
	}
	falseRoot := func(tt *tl) {
		tt.tree = mustLeaves(t, w, 3)
		tt.head = func(h tlog.Served) tlog.Served {
			h = signed(w.srv.LogNote(3, mustRoot(t, w, 3)))(h)
			h.Root = fake
			return h
		}
	}
	for name, tc := range map[string]struct {
		first     uint64 // the size of the first view
		lie       func(tt *tl)
		small     uint64
		large     uint64
		own       func(tlog.Served) tlog.Served // what the first scan is served, nil: the signed checkpoint of the view
		wantProof bool
	}{
		"same size":   {3, func(tt *tl) { tt.serves(w.record(k, 3, fake, w.clock)) }, 3, 3, nil, true},
		"smaller":     {3, func(tt *tl) { tt.serves(w.record(k, 1, fake, w.clock)) }, 1, 3, nil, true},
		"no log line": {3, func(tt *tl) { tt.serves(without(t, w.record(k, 1, fake, w.clock), 0)) }, 0, 0, nil, false},
		"no signed own": {3, func(tt *tl) { tt.serves(w.record(k, 1, fake, w.clock)) }, 0, 0, func(h tlog.Served) tlog.Served {
			h.Checkpoint = without(t, w.record(k, 3, mustRoot(t, w, 3), w.clock), 0).Note
			return h
		}, false},
		"no signed own, but one of another size": {3, func(tt *tl) { tt.serves(w.record(k, 1, fake, w.clock)) }, 0, 0, func(h tlog.Served) tlog.Served {
			h.Checkpoint = without(t, w.record(k, 2, mustRoot(t, w, 2), w.clock), 0).Note
			return h
		}, false},
		"own under another key": {3, func(tt *tl) { tt.serves(w.record(k, 1, fake, w.clock)) }, 0, 0, otherKey, false},
		"neither under the key": {3, func(tt *tl) { tt.serves(without(t, w.record(k, 1, fake, w.clock), 0)) }, 0, 0, otherKey, false},
		"own lags": {3, func(tt *tl) { tt.serves(w.record(k, 1, fake, w.clock)) }, 0, 0, func(h tlog.Served) tlog.Served {
			h.Checkpoint = w.srv.LogNote(2, mustRoot(t, w, 2)).Encode()
			return h
		}, false},
		"own from records": {3, func(tt *tl) { tt.serves(w.record(low, 1, fake, w.clock)) }, 1, 2, func(h tlog.Served) tlog.Served {
			for _, r := range []tlog.Record{w.record(k, 1, mustRoot(t, w, 1), w.clock), w.record(k, 2, mustRoot(t, w, 2), w.clock), w.record(k, 1, mustRoot(t, w, 1), w.clock)} {
				h.Records = append(h.Records, r, without(t, w.record(k, 3, mustRoot(t, w, 3), w.clock), 0))
			}
			return h
		}, true},
		"served larger": {2, func(tt *tl) { tt.tree = fork; tt.head = signed(forged) }, 2, 3, nil, true},
		"served, leaves of another tree": {2, func(tt *tl) {
			tt.tree, tt.head = fork, signed(forged)
			tt.leaves = func(start, _ uint64, in [][]byte) [][]byte {
				if start == 0 {
					return fork[1:]
				}
				return in
			}
		}, 0, 0, nil, false},
		"served root is not the signed one": {2, falseRoot, 0, 0, nil, false},
		"served root is not the signed one, no proof": {2, func(tt *tl) {
			falseRoot(tt)
			tt.errProof = errBoom
		}, 0, 0, nil, false},
		"served, a malformed leaf": {2, func(tt *tl) {
			tt.tree, tt.head = fork, signed(forged)
			tt.leaves = func(start, _ uint64, in [][]byte) [][]byte {
				if start == 0 {
					return [][]byte{{1}, {1}}
				}
				return in
			}
		}, 0, 0, nil, false},
		"served, no leaves": {2, func(tt *tl) {
			tt.tree, tt.head = fork, signed(forged)
			tt.leaves = func(start, _ uint64, in [][]byte) [][]byte { return in[:start/2] }
		}, 0, 0, nil, false},
		"served, no proof": {2, func(tt *tl) { tt.tree, tt.head, tt.errProof = fork, signed(forged), errBoom }, 0, 0, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			tt := &tl{s: w.srv.Session(acct(a)), tree: mustLeaves(t, w, tc.first)}
			e, err := a.open(func(c *sync.Config) { c.Store, c.Transparency = sync.NewMemStore(), tt })
			ok(t, err)
			ok(t, e.SetWitnesses([]tlog.Cosigner{k.Cosigner, low.Cosigner}, 1, nil))
			if tt.head = tc.own; tc.own == nil {
				tt.head = signed(w.srv.LogNote(tc.first, mustRoot(t, w, tc.first)))
			}
			_, err = e.SyncTransparency(w.ctx)
			ok(t, err)
			if strings.HasPrefix(name, "no signed own") && e.State().Tlog.Signed != nil {
				t.Fatal("a checkpoint without a line of the log key kept")
			}
			tc.lie(tt)
			_, err = e.SyncTransparency(w.ctx)
			want(t, err, sync.ErrTransparency)
			al := e.Transparency().Alarm
			if al.Kind != sync.AlarmSplit || (al.Evidence != nil) != tc.wantProof {
				t.Fatalf("alarm %+v", al)
			}
			if tc.wantProof {
				checkEvidence(t, al.Evidence, tc.small, tc.large)
			}
		})
	}
}

// signed serves a log-signed checkpoint with its size and root.
func signed(n tlog.Note) func(tlog.Served) tlog.Served {
	return func(h tlog.Served) tlog.Served {
		h.Size, h.Root, h.Checkpoint, h.Records = n.Size, n.Root, n.Encode(), nil
		return h
	}
}

// checkEvidence judges the evidence as a third party does: two checkpoints under one key, and a proof that the larger
// tree had another root at the smaller size.
func checkEvidence(t *testing.T, e *sync.Evidence, small, large uint64) {
	t.Helper()
	key, err := tlog.ParseVerifierKey(e.LogKey)
	ok(t, err)
	var ns [2]tlog.Note
	for i, b := range [][]byte{e.Small, e.Large} {
		ns[i], err = tlog.ParseNote(b, treeOrigin)
		ok(t, err)
		if valid, err := ns[i].CheckLog(key); err != nil || !valid || len(ns[i].Lines) != 1 {
			t.Fatalf("checkpoint %d: %v, %v, %d lines", i, valid, err, len(ns[i].Lines))
		}
	}
	if ns[0].Size != small || ns[1].Size != large || ns[0].Root == e.Root {
		t.Fatalf("sizes %d and %d", ns[0].Size, ns[1].Size)
	}
	ok(t, tlog.VerifyConsistency(small, large, e.Root, ns[1].Root, e.Proof))
}
