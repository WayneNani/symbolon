package sync_test

import (
	"bytes"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

func TestSyncVaultLog(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("alice"), w.create("bob")
	v := share(t, a, b)
	a.withFaults(failOn("GetLog", v.id))
	_, err := a.e.SyncVault(w.ctx, v.id)
	want(t, err, errBoom)
	want(t, a.e.SyncVaultLog(w.ctx, v.id), errBoom)
	a.reopen()

	// A vault that does not exist: nothing to sync, no high-water mark.
	empty := logs.NewID()
	_, err = a.e.SyncVault(w.ctx, empty)
	ok(t, err)
	for _, h := range a.e.State().Logs.Vaults {
		if h.ID == empty {
			t.Fatal("empty vault got a high-water mark")
		}
	}

	// Fork of the vault log (FR-6): the server serves another valid entry at a validated seq.
	v.appendTo(t, a, logs.TypeAnchor, logs.AnchorBody{})
	alt := vaultEntry(t, v.id, v.entries[1], a, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: b.d.Log().Account(),
		Role: logs.RoleRead})
	hs := harness.New(w.srv)
	a.tr = hs.Client("alice", a.d.Log().Account())
	a.reopen()
	ok(t, a.e.SyncVaultLog(w.ctx, v.id))
	hs.Add(harness.Serve(harness.Sel{Op: harness.OpGetLog, ID: v.id}, [][]byte{v.entries[2].Encode()}))
	hs.Add(harness.Replay(harness.Sel{Op: harness.OpGetLog, ID: v.id}, 0, alt.Encode()))
	want(t, a.e.SyncVaultLog(w.ctx, v.id), sync.ErrFork, logs.ErrFork)

	// Rollback of the vault log: the live copy and a fresh copy after a restart detect it.
	hs.Reset()
	hs.Add(harness.Drop(harness.Sel{Op: harness.OpGetLog, ID: v.id}, func(i int, _ []byte) bool { return true }))
	want(t, a.e.SyncVaultLog(w.ctx, v.id), sync.ErrRollback)
	a.reopen()
	want(t, a.e.SyncVaultLog(w.ctx, v.id), sync.ErrRollback)
	if a.e.VaultLog(v.id).Len() != 0 {
		t.Fatal("a rejected vault log replaced the copy")
	}
	hs.Reset()
	ok(t, a.e.SyncVaultLog(w.ctx, v.id))

	// An undecodable entry.
	last := v.last()
	h := last.Hash()
	ok(t, w.srv.Session(a.d.Log().Account()).AppendLog(w.ctx, last.Log, sync.Append{Seq: last.Seq + 1, Prev: &h,
		Bytes: []byte{0xff}}))
	want(t, a.e.SyncVaultLog(w.ctx, v.id), logs.ErrMalformed)
}

func TestSyncHeads(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	item := logs.NewID()
	x.write(item, login("v0"))
	hs := harness.New(w.srv)
	x.tr = hs.Client("x", x.d.Log().Account())
	x.reopen()
	_, err := x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	heads := harness.Sel{Op: harness.OpGetHeads, ID: x.vault}
	blobs := harness.Sel{Op: harness.OpGetBlobs, ID: x.vault}

	// After a restart the accepted triples' blobs are fetched; a withheld one is a selective deletion (HD-7).
	hs.Add(harness.DropAll(blobs))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, sync.ErrMissing, items.ErrMissing)
	hs.Reset()
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)

	x.withFaults(failOn("GetHeads"))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, errBoom)
	x.withFaults(failOn("GetBlobs"))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, errBoom)
	x.tr = hs.Client("x", x.d.Log().Account())
	x.reopen()
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)

	// The server serves nothing at the accepted position (rollback of the head chain).
	hs.Add(harness.DropAll(heads))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, sync.ErrRollback)
	hs.Reset()

	// The first served record at the accepted position is undecodable or another head (fork).
	bad := sync.HeadRecord{Head: []byte{0xa0}}
	hs.Add(harness.Replay(heads, 0, bad.Encode()))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, items.ErrUnknownFormat)
	hs.Reset()
	cur, _ := x.e.VaultState(x.vault).Head()
	other := items.NewVaultState(items.ID(x.vault))
	pos, _ := x.e.Position(x.vault)
	st, err := other.NextHead(x.d.Identity(), pos, x.e.Author(), nil)
	ok(t, err)
	if cur.Seq != 0 {
		t.Fatal(cur)
	}
	forked := sync.HeadRecord{Head: st.Head}
	hs.Add(harness.Replay(heads, 0, forked.Encode()))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, sync.ErrFork, items.ErrFork)
	hs.Reset()

	// A withheld blob of a new head (HD-7) and an undecodable head record.
	y := x.pair("phone")
	y.write(logs.NewID(), login("by phone"))
	hs.Add(harness.DropAll(blobs))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, sync.ErrMissing)
	hs.Reset()
	hs.Add(harness.Replay(heads, 1, []byte{0xff}))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	want(t, err, sync.ErrMalformed)
	hs.Reset()
	revs, err := x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	if len(revs) != 1 {
		t.Fatalf("%d revisions", len(revs))
	}
}

func TestWriteHead(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	_, err := x.e.WriteHead(w.ctx, x.vault, &items.Step{Head: []byte{0xff}}, nil)
	want(t, err, sync.ErrInvalid)

	// Two devices write on the same head: the second loses the race (SY-3), syncs, rebases and writes again.
	sx := x.seal(x.vault, logs.NewID(), login("x"))
	sy := y.seal(y.vault, logs.NewID(), login("y"))
	stx, err := x.e.NextHead(x.vault, x.d.Identity(), []*items.Sealed{sx})
	ok(t, err)
	sty, err := y.e.NextHead(y.vault, y.d.Identity(), []*items.Sealed{sy})
	ok(t, err)
	_, err = x.e.WriteHead(w.ctx, x.vault, stx, []*items.Sealed{sx})
	ok(t, err)
	_, err = y.e.WriteHead(w.ctx, y.vault, sty, []*items.Sealed{sy})
	want(t, err, sync.ErrConflict)
	_, err = y.e.SyncVault(w.ctx, y.vault)
	ok(t, err)
	y.write(logs.NewID(), login("y again"))

	y.withFaults(failOn("PutBlob"))
	_, err = y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	_, err = y.tryWrite(y.vault, logs.NewID(), login("z"))
	want(t, err, errBoom)
}

func TestAppendAndPublish(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	out, err := x.d.AddCredential([]byte("c"), "c")
	ok(t, err)
	x.withFaults(failOn("AppendLog"))
	_, err = x.e.AppendAccount(w.ctx, out.Account)
	want(t, err, errBoom)
	want(t, x.e.Publish(w.ctx, out), errBoom)
	x.reopen()
	notices, err := x.e.AppendAccount(w.ctx, out.Account)
	ok(t, err)
	if len(notices) != 0 {
		t.Fatalf("own entries are not notices: %+v", notices)
	}

	// AppendVault refuses entries of another log and reports transport errors.
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	g, _ := x.e.VaultLog(x.vault).Entry(0)
	want(t, x.e.AppendVault(w.ctx, logs.NewID(), []*logs.Entry{g}), sync.ErrInvalid)
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{g}), sync.ErrConflict)
	x.withFaults(failOn("CreateVault"))
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{g}), errBoom)
	anchor := vaultEntry(t, x.vault, g, x, logs.TypeAnchor, logs.AnchorBody{})
	x.withFaults(failOn("AppendLog"))
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{anchor}), errBoom)
	x.reopen()

	// Publish: envelopes and wraps fail to store; the account log cannot be synced.
	pk, err := x.d.AddPasskey(bytes.Repeat([]byte{1}, 32), logs.NewID(), []byte("cred"), true, "key")
	ok(t, err)
	x.withFaults(failOn("PutEnvelope"))
	want(t, x.e.Publish(w.ctx, pk), errBoom)
	x.reopen()
	more, err := x.d.AddCredential([]byte("d"), "d")
	ok(t, err)
	x.withFaults(failOn("GetLog"))
	want(t, x.e.Publish(w.ctx, more), errBoom)
	d, created, err := account.Create(opts("new"))
	ok(t, err)
	z := w.device(d, w.srv.Session(d.Log().Account()), sync.JoinedGenesis)
	z.withFaults(failOn("PutEnvelope"))
	want(t, z.e.Publish(w.ctx, created), errBoom)
}

func TestLoadKeyringAndOpenAK(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	x.withFaults(failOn("GetLog", x.vault))
	_, err := x.e.LoadKeyring(w.ctx, x.d)
	want(t, err, errBoom)
	x.withFaults(failOn("GetEnvelopes"))
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	want(t, err, errBoom)
	_, err = x.e.OpenAK(w.ctx, stealKeys(t, x.d))
	want(t, err, sync.ErrNotFound) // the genesis device holds AK_0 locally
	x.reopen()

	// After a rotation both wraps open: the new one under the new AK, the old one under the AK the device keeps in
	// its history (AK-4).
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	n, err := x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	if n != 2 {
		t.Fatalf("%d keys", n)
	}
	x.write(logs.NewID(), login("epoch 1"))
	ok(t, x.e.LoadIdentity(w.ctx, x.d)) // the epoch-0 wrap fails, the epoch-1 wrap opens
	other := w.create("other")
	want(t, x.e.LoadIdentity(w.ctx, other.d), account.ErrIdentity)

	// A passkey's AK envelope opens; a garbage envelope for an authority without a valid one does not.
	prf := bytes.Repeat([]byte{2}, 32)
	id := logs.NewID()
	pk, err := x.d.AddPasskey(prf, id, []byte("cred"), true, "key")
	ok(t, err)
	keys, err := crypto.DeriveAuthorityKeys(prf, id[:])
	ok(t, err)
	kid := keys.Kid()
	_, err = x.e.AppendAccount(w.ctx, pk.Account)
	ok(t, err)
	_, err = x.tr.PutEnvelope(w.ctx, sync.Envelope{ID: logs.NewID(), Recipient: kid[:], Payload: []byte{0xa0}})
	ok(t, err)
	_, err = x.e.OpenAK(w.ctx, keys)
	want(t, err, logs.ErrEnvelope)
	_, err = x.tr.PutEnvelope(w.ctx, sync.Envelope{ID: logs.NewID(), Recipient: kid[:], Payload: pk.Envelopes[0].Bytes})
	ok(t, err)
	ak, err := x.e.OpenAK(w.ctx, keys)
	ok(t, err)
	if !bytes.Equal(ak, x.d.AK()) {
		t.Fatal("wrong AK")
	}
	x.withFaults(failOn("GetEnvelopes"))
	_, err = x.e.OpenAK(w.ctx, keys)
	want(t, err, errBoom)
	want(t, x.e.LoadIdentity(w.ctx, x.d), errBoom)
}

func TestHeadRecord(t *testing.T) {
	r := sync.HeadRecord{Head: []byte{1}, Changes: []items.Triple{{Rev: 1}}}
	got, err := sync.DecodeHeadRecord(r.Encode())
	ok(t, err)
	if len(got.Changes) != 1 {
		t.Fatal(got)
	}
	big, err := cbor.Marshal(sync.HeadRecord{Head: make([]byte, sync.MaxHeadRecord)})
	ok(t, err)
	for name, b := range map[string][]byte{"cbor": {0xff}, "large": big} {
		if _, err := sync.DecodeHeadRecord(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func FuzzDecodeHeadRecord(f *testing.F) {
	r := sync.HeadRecord{Head: []byte{1}, Changes: []items.Triple{{Rev: 1}}}
	f.Add(r.Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := sync.DecodeHeadRecord(b); err == nil {
			if !bytes.Equal(r.Encode(), b) {
				t.Fatal("record does not re-encode")
			}
		}
	})
}

// TestLoadKeyringNewestAKOnly: a device paired after a rotation holds only the newest AK; the keyring wrap of the
// older epoch does not open until the device walks the ak-prev chain (account.Device.LoadAKChain, AK-4).
func TestLoadKeyringNewestAKOnly(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	y := x.pair("phone")
	n, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	if n != 1 {
		t.Fatalf("%d keys", n)
	}
}
