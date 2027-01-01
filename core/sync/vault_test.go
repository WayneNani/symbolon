package sync_test

import (
	"bytes"
	"context"
	"strings"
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

	y.withFaults(failOn("PutBlobs"))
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
	// Entries are validated before anything is uploaded: the genesis again (the copy holds the mark beyond it), a
	// grant in a personal vault (VL-2); the server's log stays as it was.
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{g}), sync.ErrRollback)
	ref := x.d.Log().Ref()
	grant := vaultEntry(t, x.vault, g, x, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &ref},
		Bundle: logs.KeyOf(x.d.Log().Epoch().Identity), Role: logs.RoleRead, Envelope: logs.Hash{1}})
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{grant}), logs.ErrMalformed)
	anchor1 := vaultEntry(t, x.vault, g, x, logs.TypeAnchor, logs.AnchorBody{})
	grant2 := vaultEntry(t, x.vault, anchor1, x, logs.TypeGrant, logs.GrantBody{Principal: logs.Principal{Account: &ref},
		Bundle: logs.KeyOf(x.d.Log().Epoch().Identity), Role: logs.RoleRead, Envelope: logs.Hash{1}})
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{anchor1, grant2}), logs.ErrMalformed) // every entry
	if n := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: x.vault})); n != 1 {
		t.Fatalf("an invalid entry reached the server: %d entries", n)
	}
	nv := logs.NewID()
	ng := vaultEntry(t, nv, nil, x, logs.TypeGenesis, logs.VaultGenesisBody{Vault: nv,
		Owner: logs.Owner{Account: &ref}, Kind: logs.VaultShared, TKCommit: logs.Hash{1}})
	x.withFaults(failOn("CreateVault"))
	want(t, x.e.AppendVault(w.ctx, nv, []*logs.Entry{ng}), errBoom)
	anchor := vaultEntry(t, x.vault, g, x, logs.TypeAnchor, logs.AnchorBody{})
	x.withFaults(failOn("GetLog", x.vault))
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{anchor}), errBoom)
	x.withFaults(failOn("AppendLog"))
	want(t, x.e.AppendVault(w.ctx, x.vault, []*logs.Entry{anchor}), errBoom)
	x.reopen()
	ok(t, x.e.AppendVault(w.ctx, x.vault, nil))
	// A served log that does not validate stops the upload (only the first fetch is forged, so an engine that
	// ignored it would upload and sync without an error).
	forged := 0
	bad, err := x.open(func(c *sync.Config) {
		c.Transport = &rewriter{Transport: x.tr, log: func(_ logs.LogID, out [][]byte) [][]byte {
			forged++
			if forged == 1 {
				return append(out, out[0])
			}
			return out
		}}
	})
	ok(t, err)
	want(t, bad.AppendVault(w.ctx, x.vault, []*logs.Entry{anchor}), logs.ErrChain)
	if n := len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: x.vault})); n != 1 {
		t.Fatalf("uploaded after a forged log: %d entries", n)
	}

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
	keys, err := crypto.DeriveAuthorityKeysOf(testGen(), prf, id[:])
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

// envFilter is a Transport whose GetEnvelopes results pass through fn (withheld, failing or replaced envelopes).
type envFilter struct {
	sync.Transport
	fn func(recipient []byte, envs []sync.Envelope) ([]sync.Envelope, error)
}

func (f envFilter) GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	envs, err := f.Transport.GetEnvelopes(ctx, recipient, after)
	if err != nil {
		return nil, err
	}
	return f.fn(recipient, envs)
}

// onRecipient returns a filter function that applies fn to the envelopes of one recipient tag only.
func onRecipient(tag []byte, fn func([]sync.Envelope) ([]sync.Envelope, error)) func([]byte, []sync.Envelope) ([]sync.Envelope, error) {
	return func(r []byte, envs []sync.Envelope) ([]sync.Envelope, error) {
		if !bytes.Equal(r, tag) {
			return envs, nil
		}
		return fn(envs)
	}
}

func withhold([]sync.Envelope) ([]sync.Envelope, error) { return nil, nil }

func fail([]sync.Envelope) ([]sync.Envelope, error) { return nil, errBoom }

// filtered reopens the device's engine over an envelope filter.
func (x *dev) filtered(fn func([]byte, []sync.Envelope) ([]sync.Envelope, error)) {
	x.w.t.Helper()
	e, err := x.open(func(c *sync.Config) { c.Transport = envFilter{Transport: x.tr, fn: fn} })
	ok(x.w.t, err)
	x.e = e
}

// TestLoadKeyringAKChain (OI-31): a device paired after a rotation holds only the newest AK; LoadKeyring walks the
// ak-prev chain (AK-4) and opens the keyring wrap of the older epoch, so the device reads items written before the
// rotation. Withheld ak-prev wraps leave the older epoch without a key; a failing fetch is returned.
func TestLoadKeyringAKChain(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	item := logs.NewID()
	x.write(item, login("before"))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	x.anchor()
	y := x.pair("phone")
	n, err := y.e.LoadKeyring(w.ctx, y.d)
	ok(t, err)
	if n != 2 {
		t.Fatalf("%d keys, want both epochs", n)
	}
	if got := title(t, y, item); got != "before" {
		t.Fatalf("phone reads %q", got)
	}

	// A restarted phone holds only its saved (newest) AK again.
	z := y
	z.d, err = account.Restore(y.d.Log(), y.d.Saved(), opts("phone"))
	ok(t, err)
	z.filtered(onRecipient(sync.WrapRecipient(account.BlobAKPrev), withhold))
	n, err = z.e.LoadKeyring(w.ctx, z.d)
	ok(t, err)
	if n != 1 {
		t.Fatalf("%d keys without the ak-prev wrap", n)
	}
	z.filtered(onRecipient(sync.WrapRecipient(account.BlobAKPrev), fail))
	_, err = z.e.LoadKeyring(w.ctx, z.d)
	want(t, err, errBoom)
	z.filtered(onRecipient(sync.WrapRecipient(account.BlobKeyring), fail))
	_, err = z.e.LoadKeyring(w.ctx, z.d)
	want(t, err, errBoom)
}

// anchor re-anchors the personal vault after the device rotated (AN-2): it loads the new epoch's TK and writes an
// empty head with the new identity (HD-8).
func (x *dev) anchor() {
	x.w.t.Helper()
	_, err := x.e.LoadKeyring(x.w.ctx, x.d)
	ok(x.w.t, err)
	st, err := x.e.NextHead(x.vault, x.d.Identity(), nil)
	ok(x.w.t, err)
	_, err = x.e.WriteHead(x.w.ctx, x.vault, st, nil)
	ok(x.w.t, err)
}

// title syncs a device's personal vault and returns the title of an item.
func title(t testing.TB, x *dev, item logs.ID) string {
	t.Helper()
	_, err := x.e.SyncVault(x.w.ctx, x.vault)
	ok(t, err)
	rev, err := x.e.Open(x.vault, item)
	ok(t, err)
	p, err := rev.Plain()
	ok(t, err)
	return p.Title
}

// TestAdoptRotation (OI-31): a device that was online while another device rotated adopts the rotation on its next
// account sync (AK-3: the envelope of the rotate, AK-2 checked), loads the new identity, reloads the personal
// keyring in Sync and keeps reading and writing. Withheld, forged or unfetchable envelopes and identity wraps fail
// the sync.
func TestAdoptRotation(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	item := logs.NewID()
	x.write(item, login("before"))
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	_, err = x.e.LoadKeyring(w.ctx, x.d)
	ok(t, err)
	x.write(item, login("after"))

	kid := y.d.Kid()
	// The server withholds the envelope, fails to serve it, or serves an envelope for another entry.
	y.filtered(onRecipient(kid[:], withhold))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, logs.ErrEnvelope)
	y.filtered(onRecipient(kid[:], fail))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, errBoom)
	y.filtered(onRecipient(kid[:], func(envs []sync.Envelope) ([]sync.Envelope, error) {
		return []sync.Envelope{{Payload: []byte{0xa0}}, envs[0]}, nil // the pairing envelope names another entry
	}))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, logs.ErrEnvelope)
	if y.d.AKCurrent() {
		t.Fatal("adopted without the rotate's envelope")
	}
	// The identity wrap of the new epoch is withheld: the AK is adopted, the identity does not load.
	y.filtered(onRecipient(sync.WrapRecipient(account.BlobIdentity), withhold))
	_, err = y.e.SyncAccount(w.ctx)
	want(t, err, account.ErrIdentity)
	// The keyring cannot be fetched after the adoption in a full Sync.
	z := x.pair("tablet")
	ok(t, x.e.SyncVaultLog(w.ctx, x.vault))
	out, err = x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	ok(t, x.e.Publish(w.ctx, out))
	x.anchor()
	z.filtered(onRecipient(sync.WrapRecipient(account.BlobKeyring), fail))
	_, err = z.e.Sync(w.ctx)
	want(t, err, errBoom)

	y.filtered(func(_ []byte, envs []sync.Envelope) ([]sync.Envelope, error) { return envs, nil })
	_, err = y.e.Sync(w.ctx)
	ok(t, err)
	if !y.d.AKCurrent() || y.d.Identity() == nil {
		t.Fatal("rotation not adopted")
	}
	if got := title(t, y, item); got != "after" {
		t.Fatalf("phone reads %q", got)
	}
	y.write(item, login("phone"))
	if got := title(t, x, item); got != "phone" {
		t.Fatalf("laptop reads %q", got)
	}
}

// TestRaceLoserKeepsItemWritable is the regression test of OI-77 (RB-9): a writer loses the head race (SY-3) after its
// blob of (item, rev) was stored, which needs a request for each step (TestTogetherAllOrNone). The loser stays at the server as a candidate that no head references; every later
// write of the item, by the loser or by another writer, still succeeds (SY-6), and history and a restarted reader
// follow the accepted revisions only.
func TestRaceLoserKeepsItemWritable(t *testing.T) {
	w := newWorld(t)
	x := w.create("laptop")
	y := x.pair("phone")
	y.alone = true
	y.reopen()
	y.round(t)
	item := logs.NewID()
	x.write(item, login("v0"))
	_, err := y.e.SyncVault(w.ctx, y.vault)
	ok(t, err)

	// y seals revision 1 of the item on the current head; x moves the head first (another item).
	sy := y.seal(y.vault, item, login("loser"))
	sty, err := y.e.NextHead(y.vault, y.d.Identity(), []*items.Sealed{sy})
	ok(t, err)
	x.write(logs.NewID(), login("other"))
	_, err = y.e.WriteHead(w.ctx, y.vault, sty, []*items.Sealed{sy})
	want(t, err, sync.ErrConflict)
	if _, stored := w.srv.Blob(y.vault, sync.BlobRef{Item: item, Rev: 1, Hash: logs.Hash(sy.Triple().Blob)}); !stored {
		t.Fatal("the loser's blob is not stored")
	}

	// The loser rebases and writes revision 1 again; then the other writer writes revision 2.
	_, err = y.e.SyncVault(w.ctx, y.vault)
	ok(t, err)
	y.write(item, login("v1"))
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	x.write(item, login("v2"))

	// A second loser at the same position as an accepted revision: x loses against y on revision 3.
	_, err = y.e.SyncVault(w.ctx, y.vault)
	ok(t, err)
	sx := x.seal(x.vault, item, login("loser 2"))
	stx, err := x.e.NextHead(x.vault, x.d.Identity(), []*items.Sealed{sx})
	ok(t, err)
	y.write(item, login("v3"))
	_, err = x.e.WriteHead(w.ctx, x.vault, stx, []*items.Sealed{sx})
	want(t, err, sync.ErrConflict)
	_, err = x.e.SyncVault(w.ctx, x.vault)
	ok(t, err)
	x.write(item, login("v4"))

	// A restarted reader fetches every accepted triple by its hash; the history follows prev, not the losers.
	z := w.device(y.d, w.srv.Session(y.d.Log().Account()), sync.JoinedPairing)
	z.store = sync.NewMemStore()
	z.reopen()
	_, err = z.e.LoadKeyring(w.ctx, z.d)
	ok(t, err)
	_, err = z.e.SyncVault(w.ctx, z.vault)
	ok(t, err)
	cur, hist, err := z.e.History(w.ctx, z.vault, item, 10)
	ok(t, err)
	titles := []string{revTitle(t, cur)}
	for _, r := range hist {
		titles = append(titles, revTitle(t, r))
	}
	if got := strings.Join(titles, ","); got != "v4,v3,v2,v1,v0" {
		t.Fatalf("history %s", got)
	}
}

func revTitle(t *testing.T, r *items.Revision) string {
	t.Helper()
	p, err := r.Plain()
	ok(t, err)
	return p.Title
}
