package sync_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// crossing is an own device y that uploads a head in the personal vault right after its other device x rotated the
// account, and whose sync after the upload fails: nobody accepted that head before the rotation (03 AN-2).
func crossing(t *testing.T) (w *world, x, y, z *dev, v logs.ID) {
	t.Helper()
	w = newWorld(t)
	x = w.create("alice")
	x.write(logs.NewID(), login("before"))
	y, z = x.pair("phone"), x.pair("laptop")
	v, _ = x.d.Log().PersonalVault()
	fl := y.withFaults(nil)
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = y.e.SyncVault(w.ctx, v)
	ok(t, err)
	fl.hook = func(op string, _ logs.ID) error {
		if op == "PutHead" {
			fl.hook = failOn("GetLog")
			rotate(t, x)
		}
		return nil
	}
	_, err = y.tryWrite(v, logs.NewID(), login("crossed"))
	want(t, err, errBoom)
	fl.hook = nil
	return w, x, y, z, v
}

// anchors writes the empty head of the re-anchoring as the clients do (05 §6 step 5).
func (x *dev) anchors(v logs.ID) error {
	if err := x.e.StaleHeads(x.w.ctx, v); err != nil {
		return err
	}
	st, err := x.e.NextHead(v, x.d.Identity(), nil)
	ok(x.w.t, err)
	_, err = x.e.WriteHead(x.w.ctx, v, st, nil)
	return err
}

// TestWrittenHead (03 AN-2, 07 CS-13b): the device that signed a head before it learned of a rotation by another own
// device accepts it, also after a restart, and anchors it. Every other own device waits until then and refuses to
// anchor it: only the device that signed it can tell it from a forgery.
func TestWrittenHead(t *testing.T) {
	w, x, y, z, v := crossing(t)
	for _, d := range []*dev{x, z} {
		_, err := d.e.SyncVault(w.ctx, v)
		want(t, err, logs.ErrAnchorPending)
	}
	want(t, x.e.StaleHeads(w.ctx, v), logs.ErrStaleIdentity)
	_, err := y.e.SyncAccount(w.ctx)
	ok(t, err)
	ok(t, y.e.StaleHeads(w.ctx, v)) // also before the sync of the vault
	if got := y.e.State().Written; len(got) != 1 || got[0].Vault != v {
		t.Fatalf("recorded %v", got)
	}
	other := sync.HeadRef{Vault: lastVault, Seq: 1} // of another vault
	y.resealState(func(st *sync.ClientState) { st.Written = append(st.Written, other) })
	y.reopen()
	y.e.State().Written[0] = other // a copy
	if y.e.State().Written[0] == other {
		t.Fatal("the state is shared with the caller")
	}
	ok(t, y.e.LoadIdentity(w.ctx, y.d))
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = y.e.Sync(w.ctx)
	ok(t, err)
	if got := y.e.State().Written; len(got) != 1 || got[0] != other {
		t.Fatalf("after the head was accepted: %v", got)
	}
	ok(t, y.anchors(v))
	for i, d := range []*dev{x, y, z} {
		_, err := d.e.SyncVault(w.ctx, v)
		ok(t, err)
		if h, _ := d.e.VaultState(v).Head(); h.Seq != 2 {
			t.Fatalf("device %d at head %d", i, h.Seq)
		}
	}
}

// TestWrittenHeadTwice: the device writes again before a sync took its first head in. The second head loses the position
// to the first one, which stays known.
func TestWrittenHeadTwice(t *testing.T) {
	w, x, y, _, v := crossing(t)
	counter := y.e.State().Counter
	_, err := y.tryWrite(v, logs.NewID(), login("again"))
	want(t, err, sync.ErrConflict)
	if got := y.e.State().Written; len(got) != 2 {
		t.Fatalf("recorded %v", got)
	}
	if y.e.State().Counter != counter+1 { // one state write (07 CS-4)
		t.Fatalf("state %d after %d", y.e.State().Counter, counter)
	}
	_, err = y.e.Sync(w.ctx)
	ok(t, err)
	if got := y.e.State().Written; len(got) != 0 {
		t.Fatalf("after the head was accepted: %v", got)
	}
	ok(t, y.e.LoadIdentity(w.ctx, y.d))
	ok(t, y.anchors(v))
	_, err = x.e.SyncVault(w.ctx, v)
	ok(t, err)
}

// TestWrittenHeadDuring: the sync right after the upload learns of the rotation. The own head is accepted there.
func TestWrittenHeadDuring(t *testing.T) {
	w := newWorld(t)
	x := w.create("alice")
	x.write(logs.NewID(), login("before"))
	y := x.pair("phone")
	v, _ := x.d.Log().PersonalVault()
	fl := y.withFaults(nil)
	_, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = y.e.SyncVault(w.ctx, v)
	ok(t, err)
	fl.hook = during("PutHead", func() { rotate(t, x) })
	revs, err := y.tryWrite(v, logs.NewID(), login("crossed"))
	ok(t, err)
	if len(revs) != 1 {
		t.Fatalf("%d revisions", len(revs))
	}
}

// TestAnchoredByOther (03 AN-1, AN-2): entries and heads by the superseded identity that this device never validated are
// no reason to stop once another own device anchored them with the current identity. A chain that only claims it is.
func TestAnchoredByOther(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	y := a.pair("phone")
	y.mustRead(t, v, 1)
	a.mustRead(t, v, 1)
	first := len(w.srv.Heads(v))

	ok(t, y.e.RotateVault(w.ctx, y.d, v))
	y.writeIn(v, logs.NewID(), login("by the old identity"))
	y.write(logs.NewID(), login("in the personal vault"))
	b.mustRead(t, v, 2)
	b.writeIn(v, logs.NewID(), login("by bob"))
	y.mustRead(t, v, 3)
	rotate(t, y)
	_, err := a.e.SyncAccount(w.ctx)
	ok(t, err)
	ok(t, a.e.LoadIdentity(w.ctx, a.d))
	_, err = a.e.LoadKeyring(w.ctx, a.d)
	ok(t, err)
	want(t, a.e.RotateVault(w.ctx, a.d, v), logs.ErrStaleIdentity) // not anchored yet
	ok(t, y.e.RotateVault(w.ctx, y.d, v))
	want(t, a.e.StaleHeads(w.ctx, v), logs.ErrStaleIdentity) // the entries are, the heads are not
	ok(t, y.anchors(v))
	ok(t, y.anchors(v))
	ok(t, y.anchors(y.vault))

	heads, other := w.srv.Heads(v), w.srv.Heads(y.vault)
	late := heads[first:]
	if len(late) != 4 {
		t.Fatalf("%d heads", len(late))
	}
	rec, err := sync.DecodeHeadRecord(late[2])
	ok(t, err)
	rec.Head[len(rec.Head)-1] ^= 1
	for name, served := range map[string][][]byte{
		"without the anchor":   late[:2],
		"signature":            {late[0], late[1], rec.Encode()},
		"without a successor":  {late[0], late[2], late[3]},
		"the first head again": {late[0], heads[0]},
		"a stale head after":   {late[0], late[1], late[2], late[0]},
		"another vault":        other[len(other)-2:],
		"its first head":       {late[0], other[0]},
	} {
		a.withRewriter(&rewriter{heads: func([][]byte) [][]byte { return served }})
		if err := a.e.StaleHeads(w.ctx, v); !errors.Is(err, logs.ErrStaleIdentity) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	a.reopen()
	ok(t, a.e.LoadIdentity(w.ctx, a.d))
	_, err = a.e.LoadKeyring(w.ctx, a.d)
	ok(t, err)
	ok(t, a.e.StaleHeads(w.ctx, v))
	ok(t, a.e.RotateVault(w.ctx, a.d, v))
	a.mustRead(t, v, 3)
	ok(t, a.anchors(v))
	b.mustRead(t, v, 3)
}

// TestWrittenHeadOnly: only the recorded head and the chain before it count. A later head by the superseded identity
// (a removed authority holds it) stays a possible forgery, also for the device that signed the head before it, and so
// does every head once the record is gone.
func TestWrittenHeadOnly(t *testing.T) {
	w, x, y, _, v := crossing(t)
	oldID, author := y.d.Identity(), y.e.Author()
	raw := w.srv.Heads(v)
	rec, err := sync.DecodeHeadRecord(raw[len(raw)-1])
	ok(t, err)
	last, err := items.DecodeSignedHead(rec.Head)
	ok(t, err)
	st := items.NewVaultState(items.ID(v)) // a state at y's head, to sign the next one
	*st = *x.e.VaultState(v)
	blobs := items.BlobMap{}
	for _, c := range rec.Changes {
		got, err := y.tr.GetBlobs(w.ctx, v, []sync.BlobRef{{Item: logs.ID(c.Item), Rev: c.Rev, Hash: logs.Hash(c.Blob)}})
		ok(t, err)
		blobs[c.Blob] = got[0].Bytes
	}
	_, err = st.AcceptChain(y.e.Reader(), []items.Step{{Head: rec.Head, Changes: rec.Changes}}, blobs)
	ok(t, err)
	step, err := st.NextHead(oldID, last.Head.VaultLog, author, nil)
	ok(t, err)
	next, err := items.DecodeSignedHead(step.Head)
	ok(t, err)
	r := sync.HeadRecord{Head: step.Head, Changes: []items.Triple{}}
	ok(t, x.tr.PutHead(w.ctx, v, sync.HeadAppend{Seq: next.Head.Seq, Prev: (*logs.Hash)(next.Head.Prev),
		Hash: logs.Hash(next.HeadHash), Record: r.Encode()}))

	_, err = y.e.Sync(w.ctx)
	want(t, err, logs.ErrAnchorPending)
	want(t, y.e.StaleHeads(w.ctx, v), logs.ErrStaleIdentity)

	w, _, y, _, v = crossing(t)
	y.resealState(func(st *sync.ClientState) { st.Written = nil })
	_, err = y.e.Sync(w.ctx)
	want(t, err, logs.ErrAnchorPending)
	want(t, y.e.StaleHeads(w.ctx, v), logs.ErrStaleIdentity)
}

// TestWrittenHeadNotRecorded: a head whose record cannot be stored is not uploaded.
func TestWrittenHeadNotRecorded(t *testing.T) {
	w := newWorld(t)
	x := w.create("alice")
	x.write(logs.NewID(), login("before"))
	n := len(w.srv.Heads(x.vault))
	store := &failingStore{}
	e, err := x.open(func(c *sync.Config) { store.Store = c.Store; c.Store = store })
	ok(t, err)
	_, err = e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	st, err := x.e.NextHead(x.vault, x.d.Identity(), nil)
	ok(t, err)
	store.save = errBoom
	_, err = e.WriteHead(w.ctx, x.vault, st, nil)
	want(t, err, errBoom)
	if len(w.srv.Heads(x.vault)) != n {
		t.Fatal("uploaded")
	}
}

// TestResumeWaiting (SH-9, AN-1): alice's rotation of the vault could not send its envelopes, and her copy of the log
// waits for the anchor of bob, who cannot write it without his envelope. Resume sends it, because the usable part of
// the log lists bob; carol, granted by the entry that waits, gets hers once bob anchored it.
func TestResumeWaiting(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	b.mustRead(t, v, 1)
	b.grant(t, v, logs.RoleRead, c)
	rotate(t, b)
	fl := a.withFaults(nil)
	_, err := a.e.LoadVaultKeys(w.ctx, a.d, v)
	want(t, err, logs.ErrAnchorPending)
	fl.hook = failOn("PutVaultEnvelope")
	want(t, a.e.RotateVault(w.ctx, a.d, v), errBoom)
	if n := len(a.e.Outbox()); n != 3 { // two envelopes and the mirror
		t.Fatalf("%d follow-ups", n)
	}
	keyed := func() error {
		_, err := b.e.LoadVaultKeys(w.ctx, b.d, v)
		ok(t, err)
		_, err = b.e.Keys().TK(items.ID(v), 1)
		return err
	}
	want(t, keyed(), sync.ErrNoKey)
	n, err := a.e.Resume(w.ctx)
	want(t, err, errBoom)
	if n != 1 { // the mirror
		t.Fatalf("resumed %d", n)
	}
	fl.hook = nil
	a.reopen() // the copy ends at the usable part
	n, err = a.e.Resume(w.ctx)
	want(t, err, logs.ErrAnchorPending)
	if out := a.e.Outbox(); n != 1 || len(out) != 1 || out[0].Target != acct(c) {
		t.Fatalf("resumed %d, left %+v", n, out)
	}
	ok(t, keyed())
	ok(t, b.e.RotateVault(w.ctx, b.d, v)) // his anchor
	n, err = a.e.Resume(w.ctx)
	ok(t, err)
	if n != 1 || len(a.e.Outbox()) != 0 {
		t.Fatalf("resumed %d, left %+v", n, a.e.Outbox())
	}
	c.mustRead(t, v, 1)
}

// TestResumeWaitingMirror (RV-9, AN-1): while the log waits for an anchor, a role in the server's access mirror that no
// waiting entry changes is set all the same (see TestResumeMirrorWaitingLog for the others).
func TestResumeWaitingMirror(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleRead, c)
	b.mustRead(t, v, 1)
	role := func() string {
		list, err := w.srv.Session(acct(c)).ListVaults(w.ctx)
		ok(t, err)
		i := slices.IndexFunc(list, func(m sync.Membership) bool { return m.ID == v })
		return list[i].Role
	}
	l := a.e.VaultLog(v)
	entry, _ := l.Entry(l.Len() - 1) // carol's grant
	d := f.join(t, "dave")
	b.grant(t, v, logs.RoleRead, d) // waits for bob's anchor after his rotation
	rotate(t, b)
	w.srv.SetRole(v, acct(c), "write") // as before a lowered role that a fork resolution carries over (03 FR-7)
	a.resealState(func(st *sync.ClientState) {
		st.Outbox = []sync.Followup{{Log: vaultID(v), Entry: entry.Ref(), Kind: sync.FollowVaultMirror, Target: acct(c)}}
	})
	n, err := a.e.Resume(w.ctx)
	ok(t, err)
	if n != 1 || len(a.e.Outbox()) != 0 || role() != "read" {
		t.Fatalf("resumed %d, left %+v, role %s", n, a.e.Outbox(), role())
	}
	want(t, a.e.SyncVaultLog(w.ctx, v), logs.ErrAnchorPending)
}

// TestResumeWaitingKeeps: while the log waits, the envelope of a member that a later entry removed is kept, also when
// the log cannot be read again.
func TestResumeWaitingKeeps(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b, c, d := f.join(t, "bob"), f.join(t, "carol"), f.join(t, "dave")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleAdmin, b)
	a.grant(t, v, logs.RoleRead, c, d)
	b.mustRead(t, v, 1)
	fl := a.withFaults(nil)
	_, err := a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	fl.hook = failOn("PutVaultEnvelope")
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(d)})
	want(t, err, errBoom)
	b.withFaults(failOn("PutVaultEnvelope")) // his own envelopes are not alice's matter
	_ = b.e.SyncVaultLog(w.ctx, v)
	appendVault(t, b, v, logs.TypeRevoke, logs.RevokeBody{Principal: acct(c), Head: b.lastHead(v)})
	rotate(t, b)
	a.reopen()
	before := len(a.e.Outbox()) // bob's and carol's envelopes, dave's mirror change
	n, err := a.e.Resume(w.ctx)
	want(t, err, logs.ErrAnchorPending)
	if out := a.e.Outbox(); before != 3 || n != 2 || len(out) != 1 || out[0].Target != acct(c) {
		t.Fatalf("resumed %d of %d, left %+v", n, before, out)
	}
	if f.member(d, v) {
		t.Fatal("dave, whom no waiting entry names, is still in the mirror")
	}
	fl = a.withFaults(nil)
	calls := 0
	fl.hook = func(op string, _ logs.ID) error {
		if op == "GetLog" {
			if calls++; calls > 1 {
				return errBoom
			}
		}
		return nil
	}
	n, err = a.e.Resume(w.ctx)
	if err == nil || n != 0 || len(a.e.Outbox()) != 1 {
		t.Fatalf("resumed %d (%v), left %+v", n, err, a.e.Outbox())
	}
}
