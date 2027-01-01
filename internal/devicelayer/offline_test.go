package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

var stateKey = crypto.Secret(bytes.Repeat([]byte{0x17}, 32))

// lying is the device's transport with answers a malicious server rewrites.
type lying struct {
	sync.Transport
	logs  func(id logs.LogID, raw [][]byte) [][]byte
	heads func(vault logs.ID, raw [][]byte) [][]byte
}

func (l *lying) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	raw, err := l.Transport.GetLog(ctx, id, from)
	if err == nil && l.logs != nil {
		raw = l.logs(id, raw)
	}
	return raw, err
}

func (l *lying) GetHeads(ctx context.Context, vault logs.ID, from uint64) (sync.HeadPage, error) {
	raw, err := l.Transport.GetHeads(ctx, vault, from)
	if err == nil && l.heads != nil {
		raw.Records = l.heads(vault, raw.Records)
	}
	return raw, err
}

// broken fails every call the recorder wraps.
type broken struct{ sync.Transport }

func (broken) GetLog(context.Context, logs.LogID, uint64) ([][]byte, error) { return nil, errInjected }
func (broken) AppendLog(context.Context, logs.LogID, sync.Append) error     { return errInjected }
func (broken) GetHeads(context.Context, logs.ID, uint64) (sync.HeadPage, error) {
	return sync.HeadPage{}, errInjected
}
func (broken) PutHead(context.Context, logs.ID, sync.HeadAppend) error    { return errInjected }
func (broken) PutBlobs(context.Context, logs.ID, ...sync.BlobData) error  { return errInjected }
func (broken) PutEnvelope(context.Context, sync.Envelope) (uint64, error) { return 0, errInjected }
func (broken) ListVaults(context.Context) ([]sync.Membership, error)      { return nil, errInjected }
func (broken) GetBlobs(context.Context, logs.ID, []sync.BlobRef) ([]sync.BlobData, error) {
	return nil, errInjected
}

func (broken) GetEnvelopes(context.Context, []byte, uint64) ([]sync.Envelope, error) {
	return nil, errInjected
}

func (broken) GetVaultEnvelopes(context.Context, logs.ID, uint64) ([]sync.Envelope, error) {
	return nil, errInjected
}

// online opens the device's engine over its stored state as an app session does: t (nil: the device's transport)
// recorded into a new offline copy.
func (w *world) online(t sync.Transport) *OfflineCopy {
	w.t.Helper()
	if t == nil {
		t = w.tr
	}
	c := NewOfflineCopy(w.files, stateKey, w.d.Authority())
	e, err := sync.Open(sync.Config{Transport: c.Transport(t), Store: c.Store(w.estore), StateKey: stateKey,
		Account: w.d, Holder: w.d.Authority(), Server: "https://vault.example.org", Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: w.clock})
	must(w.t, err)
	w.eng = e
	return c
}

// syncAll syncs like an app: account, identity, keyring, the personal vault, then the given vaults and the list of
// shared vaults.
func syncAll(t *testing.T, w *world, e *sync.Engine, t2 sync.Transport, vaults ...logs.ID) error {
	t.Helper()
	if _, err := e.SyncAccount(w.ctx); err != nil {
		return err
	}
	if err := e.LoadIdentity(w.ctx, w.d); err != nil {
		return err
	}
	if _, err := e.LoadKeyring(w.ctx, w.d); err != nil {
		return err
	}
	if _, err := e.SyncVault(w.ctx, w.personal()); err != nil {
		return err
	}
	for _, v := range vaults {
		if _, err := e.LoadVaultKeys(w.ctx, w.d, v); err != nil {
			return err
		}
		if _, err := e.SyncVault(w.ctx, v); err != nil {
			return err
		}
	}
	_, err := t2.ListVaults(w.ctx)
	return err
}

// offline opens an engine over the stored offline copy and a read-only store.
func (w *world) offline() (*sync.Engine, *Replay) {
	w.t.Helper()
	r, err := LoadOffline(w.files, stateKey, w.d.Authority())
	must(w.t, err)
	if r == nil {
		w.t.Fatal("no offline copy")
	}
	e, err := sync.Open(sync.Config{Transport: r, Store: ReadOnly(w.estore), StateKey: stateKey, Account: w.d,
		Holder: w.d.Authority(), Server: "https://vault.example.org", Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: w.clock})
	must(w.t, err)
	return e, r
}

// titles are the item titles of a vault as an engine holds them, sorted.
func titles(t *testing.T, e *sync.Engine, vault logs.ID) []string {
	t.Helper()
	var out []string
	for _, tr := range e.VaultState(vault).Triples() {
		rev, err := e.Open(vault, logs.ID(tr.Item))
		must(t, err)
		p, err := rev.Plain()
		must(t, err)
		out = append(out, p.Title)
	}
	sort.Strings(out)
	return out
}

func (w *world) stored(name string) []byte {
	b, _ := w.files.Store.Load(name)
	return b
}

// TestOfflineCopy (07 CS-18, OI-74): an online session keeps the copy that its state vouches for; offline, an engine
// over the copy reads every vault exactly as validated, writes nothing to the state, and every call beyond the reads
// fails with ErrOffline.
func TestOfflineCopy(t *testing.T) {
	w := newWorld(t)
	c := w.online(nil)
	rt := c.Transport(w.tr)
	must(t, syncAll(t, w, w.eng, rt, w.secrets, w.shared))
	want := map[logs.ID][]string{}
	for _, v := range []logs.ID{w.personal(), w.secrets, w.shared} {
		want[v] = titles(t, w.eng, v)
	}
	c.Flush()
	state := w.stored(sync.StateFile)

	e, r := w.offline()
	must(t, syncAll(t, w, e, r, w.secrets, w.shared))
	for v, ts := range want {
		if got := titles(t, e, v); !slices.Equal(got, ts) {
			t.Fatalf("vault %s offline: %v, want %v", v, got, ts)
		}
	}
	if !bytes.Equal(w.stored(sync.StateFile), state) {
		t.Fatal("the offline engine wrote the client state")
	}
	ms, err := r.ListVaults(w.ctx)
	must(t, err)
	if !slices.ContainsFunc(ms, func(m sync.Membership) bool { return m.ID == w.shared }) {
		t.Fatalf("vault list %+v", ms)
	}
	// Reads beyond the copy and every write fail with ErrOffline.
	unknown := logs.NewID()
	if _, err := r.GetLog(w.ctx, logs.LogID{Kind: logs.KindVault, ID: unknown}, 0); !errors.Is(err, ErrOffline) {
		t.Fatalf("unknown log: %v", err)
	}
	if _, err := r.GetHeads(w.ctx, unknown, 0); !errors.Is(err, ErrOffline) {
		t.Fatalf("unknown heads: %v", err)
	}
	if _, err := r.GetBlobs(w.ctx, unknown, nil); !errors.Is(err, ErrOffline) {
		t.Fatalf("unknown blobs: %v", err)
	}
	if es, err := r.GetEnvelopes(w.ctx, []byte("wrap/none"), 0); err != nil || len(es) != 0 {
		t.Fatalf("unknown envelopes: %v %v", es, err)
	}
	if es, err := r.GetVaultEnvelopes(w.ctx, unknown, 0); err != nil || len(es) != 0 {
		t.Fatalf("unknown vault envelopes: %v %v", es, err)
	}
	if hs, err := r.GetHeads(w.ctx, w.personal(), 1<<40); err != nil || len(hs.Records) != 0 {
		t.Fatalf("heads after the accepted one: %v %v", hs, err)
	}
	if es, err := r.GetLog(w.ctx, logs.LogID{Kind: logs.KindVault, ID: w.personal()}, 1<<40); err != nil || len(es) != 0 {
		t.Fatalf("entries after the mark: %v %v", es, err)
	}
	if bs, err := r.GetBlobs(w.ctx, w.personal(), []sync.BlobRef{{Hash: sync.Hash{1}}}); err != nil || len(bs) != 0 {
		t.Fatalf("a blob the copy lacks: %v %v", bs, err)
	}
	if _, err := (&Replay{f: &offlineFile{}}).ListVaults(w.ctx); !errors.Is(err, ErrOffline) {
		t.Fatalf("no vault list: %v", err)
	}
	id, ctx := logs.NewID(), w.ctx
	refused := []error{
		r.AppendLog(ctx, logs.LogID{}, sync.Append{}), r.CreateVault(ctx, id), r.PutHead(ctx, id, sync.HeadAppend{}),
		r.PutBlobs(ctx, id, sync.BlobData{}), r.CompletePairing(ctx, id, nil), r.CompleteConfirmation(ctx, id, nil),
		r.PutGossip(ctx, nil), r.SetVaultMember(ctx, id, id, "", 0), r.CreateOrg(ctx, id), r.SetOrgMember(ctx, id, id, ""),
		r.CreateOrgInvite(ctx, id, id, sync.Hash{}), r.RedeemOrgInvite(ctx, id, nil),
		r.PutOrgProposal(ctx, id, id, nil, 0), r.PutOrgApproval(ctx, id, id, nil), r.DeleteOrgProposal(ctx, id, id),
		r.RevokeAuthority(ctx, id), r.OpenPairingWindow(ctx),
	}
	_, err = r.PutEnvelope(ctx, sync.Envelope{})
	refused = append(refused, err)
	_, err = r.FetchRecovery(ctx, "h")
	refused = append(refused, err)
	_, err = r.CreatePairing(ctx, id, id, nil)
	refused = append(refused, err)
	_, err = r.GetPairingRequest(ctx, id)
	refused = append(refused, err)
	_, _, err = r.TakePairingResponse(ctx, id, nil)
	refused = append(refused, err)
	_, err = r.CreateConfirmation(ctx, id, nil)
	refused = append(refused, err)
	_, err = r.GetConfirmationRequest(ctx, id)
	refused = append(refused, err)
	_, _, err = r.TakeConfirmationResponse(ctx, id, nil)
	refused = append(refused, err)
	_, err = r.GetGossip(ctx)
	refused = append(refused, err)
	_, err = r.PutVaultEnvelope(ctx, id, id, 0, nil)
	refused = append(refused, err)
	_, err = r.PutMachineEnvelope(ctx, id, id, 0, nil)
	refused = append(refused, err)
	_, err = r.ListOrgs(ctx)
	refused = append(refused, err)
	_, err = r.ListOrgInvites(ctx, id)
	refused = append(refused, err)
	_, err = r.ListOrgProposals(ctx, id)
	refused = append(refused, err)
	for i, err := range refused {
		if !errors.Is(err, ErrOffline) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	// A write through the offline engine stops at the transport; the state stays.
	if _, err := e.CreateVault(w.ctx, w.d, logs.VaultSecrets, nil); !errors.Is(err, ErrOffline) {
		t.Fatalf("a vault created offline: %v", err)
	}
	if !bytes.Equal(w.stored(sync.StateFile), state) {
		t.Fatal("the offline engine wrote the client state")
	}
}

// TestOfflineCopyValidatedOnly (07 CS-18): the copy holds only what the state vouches for. A server that serves
// other entries or heads at validated positions, or unvalidated entries beyond the mark, changes nothing in it; the
// device's own writes join it without a sync.
func TestOfflineCopyValidatedOnly(t *testing.T) {
	w := newWorld(t)
	lie := &lying{Transport: w.tr}
	c := w.online(lie)
	rt := c.Transport(lie)
	must(t, syncAll(t, w, w.eng, rt, w.secrets))
	c.Flush()
	first := w.stored(FileOffline)
	pv := logs.LogID{Kind: logs.KindVault, ID: w.personal()}
	other, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindVault, ID: w.secrets}, 0)
	must(t, err)
	otherHeads, err := w.tr.GetHeads(w.ctx, w.secrets, 0)
	must(t, err)
	mark := w.eng.State().Logs.Vaults
	var pvMark logs.LogRef
	for _, m := range mark {
		if m.ID == w.personal() {
			pvMark = m.HWM
		}
	}
	// Above the mark: an entry that does not chain (another log's, renumbered).
	junk, err := logs.Decode(other[0])
	must(t, err)
	junk.Seq = pvMark.Seq + 1
	lie.logs = func(id logs.LogID, raw [][]byte) [][]byte {
		if id != pv {
			return raw
		}
		return append(slices.Clone(other), junk.Encode(), []byte{0xff})
	}
	w.reopenOver(c, lie)
	if err := syncAll(t, w, w.eng, rt); err == nil {
		t.Fatal("the entries were accepted")
	}
	c.Flush()
	if !bytes.Equal(w.stored(FileOffline), first) {
		t.Fatal("rejected entries changed the offline copy")
	}
	lie.logs = nil
	lie.heads = func(vault logs.ID, raw [][]byte) [][]byte {
		if vault != w.personal() {
			return raw
		}
		bad := sync.HeadRecord{Head: []byte{1}}
		return append(append(slices.Clone(otherHeads.Records), bad.Encode(), []byte{0xff}), raw...)
	}
	w.reopenOver(c, lie)
	if err := syncAll(t, w, w.eng, rt); err == nil {
		t.Fatal("the heads were accepted")
	}
	c.Flush()
	if !bytes.Equal(w.stored(FileOffline), first) {
		t.Fatal("rejected heads changed the offline copy")
	}
	// The honest server again, and an item written by this device: in the copy without another sync.
	lie.logs, lie.heads = nil, nil
	w.reopenOver(c, lie)
	must(t, syncAll(t, w, w.eng, rt, w.secrets))
	w.put(w.personal(), "Neu")
	c.Flush()
	e, _ := w.offline()
	must(t, syncAll(t, w, e, rt, w.secrets))
	if got := titles(t, e, w.personal()); !slices.Contains(got, "Neu") || !slices.Contains(got, "Mail") {
		t.Fatalf("personal offline: %v", got)
	}
}

// reopenOver opens a new engine over the stored state with the same offline copy (a later sync of the session).
func (w *world) reopenOver(c *OfflineCopy, t sync.Transport) {
	w.t.Helper()
	e, err := sync.Open(sync.Config{Transport: c.Transport(t), Store: c.Store(w.estore), StateKey: stateKey,
		Account: w.d, Holder: w.d.Authority(), Server: "https://vault.example.org", Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: w.clock})
	must(w.t, err)
	w.eng = e
}

// TestOfflineCopyFlush: a flush without a saved state or with a state that does not open keeps nothing; an
// unchanged copy is not written again; a copy beyond the bound empties the file; failed writes are retried; a
// session that does not sync every vault keeps the stored copy of the others.
func TestOfflineCopyFlush(t *testing.T) {
	w := newWorld(t)
	NewOfflineCopy(w.files, stateKey, w.d.Authority()).Flush()
	if w.stored(FileOffline) != nil {
		t.Fatal("a copy without a state")
	}
	c := w.online(nil)
	state := c.latest
	c.latest = []byte{1}
	c.Flush()
	if w.stored(FileOffline) != nil {
		t.Fatal("a copy for a state that does not open")
	}
	c.latest = state
	rt := c.Transport(w.tr)
	must(t, syncAll(t, w, w.eng, rt, w.secrets, w.shared))
	w.files.failSave = errInjected
	c.Flush()
	if w.stored(FileOffline) != nil {
		t.Fatal("a failed write")
	}
	w.files.failSave = nil
	// The digest write fails: the copy is written again by the next flush.
	w.files.Store = &digestFails{Store: w.files.Store}
	c.Flush()
	first := w.stored(FileOffline)
	if first == nil || c.digest != nil {
		t.Fatal("copy or digest")
	}
	w.files.Store = w.files.Store.(*digestFails).Store
	c.Flush()
	second := w.stored(FileOffline)
	if bytes.Equal(first, second) {
		t.Fatal("not written again after the digest failed")
	}
	c.Flush()
	if !bytes.Equal(second, w.stored(FileOffline)) {
		t.Fatal("an unchanged copy was written again")
	}
	// A new session finds the digest on disk; one that does not open counts as none.
	c2 := w.online(nil)
	must(t, syncAll(t, w, w.eng, c2.Transport(w.tr), w.secrets, w.shared))
	c2.Flush()
	if !bytes.Equal(second, w.stored(FileOffline)) {
		t.Fatal("a new session rewrote an unchanged copy")
	}
	must(t, w.files.Store.Save(FileOfflineDigest, []byte{1}))
	c3 := w.online(nil)
	must(t, syncAll(t, w, w.eng, c3.Transport(w.tr), w.secrets, w.shared))
	c3.Flush()
	if bytes.Equal(second, w.stored(FileOffline)) {
		t.Fatal("not rewritten with a damaged digest")
	}
	// A session that syncs only the personal vault keeps the others from the stored copy.
	c4 := w.online(nil)
	must(t, syncAll(t, w, w.eng, c4.Transport(w.tr)))
	w.put(w.personal(), "Neu")
	c4.Flush()
	e, r := w.offline()
	must(t, syncAll(t, w, e, r, w.secrets, w.shared))
	if got := titles(t, e, w.secrets); !slices.Equal(got, []string{"db"}) {
		t.Fatalf("secrets offline: %v", got)
	}
	// A stored copy that cannot be read: the vaults this session did not sync are left out, and it is tried once.
	c5 := w.online(nil)
	must(t, syncAll(t, w, w.eng, c5.Transport(w.tr)))
	w.put(w.personal(), "Neuer")
	w.files.failLoad = errInjected
	c5.Flush()
	w.files.failLoad = nil
	if !c5.seeded {
		t.Fatal("not seeded")
	}
	w.put(w.personal(), "Am neuesten")
	c5.Flush()
	e, r = w.offline()
	must(t, syncAll(t, w, e, r))
	if _, err := e.SyncVault(w.ctx, w.secrets); err == nil {
		t.Fatal("a vault without a copy synced offline")
	}
	// No stored copy at all.
	must(t, w.files.Store.Save(FileOffline, nil))
	c6 := w.online(nil)
	must(t, syncAll(t, w, w.eng, c6.Transport(w.tr)))
	w.put(w.personal(), "Zuletzt")
	c6.Flush()
	// Beyond the bound: the file is emptied, there is no copy.
	defer func(n int) { offlineLimit = n }(offlineLimit)
	offlineLimit = 10
	w.put(w.personal(), "Zu groß")
	c6.Flush()
	if r, err := LoadOffline(w.files, stateKey, w.d.Authority()); r != nil || err != nil {
		t.Fatalf("a copy beyond the bound: %v %v", r, err)
	}
}

// blobCalls counts the blobs that the server is asked for, per call.
type blobCalls struct {
	sync.Transport
	calls []int
}

func (a *blobCalls) GetBlobs(ctx context.Context, vault logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	a.calls = append(a.calls, len(refs))
	return a.Transport.GetBlobs(ctx, vault, refs)
}

// TestOfflineCopyHeld (07 CS-24): until the first flush of a session the server is asked only for the blobs that the stored
// copy lacks, and not at all when it lacks none; after the flush, and without a copy, for every blob.
func TestOfflineCopyHeld(t *testing.T) {
	w := newWorld(t)
	run := func(c *OfflineCopy, a *blobCalls) []int {
		a.calls = nil
		must(t, syncAll(t, w, w.eng, c.Transport(a), w.secrets, w.shared))
		return a.calls
	}
	a := &blobCalls{Transport: w.tr}
	c := w.online(a)
	all := run(c, a)
	if len(all) < 2 {
		t.Fatalf("the first sync asked for %v", all)
	}
	c.Flush()
	w.reopenOver(c, a)
	if got := run(c, a); !slices.Equal(got, all) {
		t.Fatalf("after the flush the server was asked for %v, want %v", got, all)
	}
	c.Flush()

	c = w.online(a)
	if got := run(c, a); len(got) != 0 {
		t.Fatalf("the server was asked for %v, which the copy holds", got)
	}
	c.Flush()
	_, err := w.bobEng.SyncVault(w.ctx, w.shared)
	must(t, err)
	w.putWith(w.bobEng, w.bobD, w.shared, "new")
	c = w.online(a)
	if got := run(c, a); !slices.Equal(got, []int{1}) {
		t.Fatalf("the server was asked for %v, want the new blob", got)
	}
	if !slices.Contains(titles(t, w.eng, w.shared), "new") {
		t.Fatal("the new item is missing")
	}
	c.Flush()
	e, r := w.offline()
	must(t, syncAll(t, w, e, r, w.secrets, w.shared))
	if got, want := titles(t, e, w.shared), titles(t, w.eng, w.shared); !slices.Equal(got, want) {
		t.Fatalf("the next copy holds %v, want %v", got, want)
	}
	// The copy that the caller opened already is not read again.
	c = w.online(a)
	c.Use(r)
	must(t, w.files.Save(FileOffline, nil))
	if got := run(c, a); len(got) != 0 {
		t.Fatalf("the server was asked for %v, which the given copy holds", got)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	must(t, err)
	return b
}

// digestFails is a store whose digest writes fail.
type digestFails struct{ sync.Store }

func (d *digestFails) Save(name string, b []byte) error {
	if name == FileOfflineDigest {
		return errInjected
	}
	return d.Store.Save(name, b)
}

// loadFails is a store that fails to load one file.
type loadFails struct {
	sync.Store
	name string
}

func (l *loadFails) Load(name string) ([]byte, error) {
	if name == l.name {
		return nil, errInjected
	}
	return l.Store.Load(name)
}

// saves is a store that records the names of the files written, and fails at one.
type saves struct {
	sync.Store
	names []string
	fail  string
}

func (s *saves) Save(name string, b []byte) error {
	if name == s.fail {
		return errInjected
	}
	s.names = append(s.names, name)
	return s.Store.Save(name, b)
}

// TestOfflineCopyParts (07 CS-18): a change writes only the files that it touches, the digests last; a write that broke off is
// made up for; a part beyond the bound costs only its own blobs.
func TestOfflineCopyParts(t *testing.T) {
	w := newWorld(t)
	rec := &saves{Store: w.files.Store}
	w.files.Store = rec
	c := w.online(nil)
	must(t, syncAll(t, w, w.eng, c.Transport(w.tr), w.secrets, w.shared))
	written := func() []string {
		t.Helper()
		rec.names = nil
		c.Flush()
		return rec.names
	}
	if got := written(); len(got) != offlineParts+2 {
		t.Fatalf("the first copy wrote %d files", len(got))
	}
	if got := written(); len(got) != 0 {
		t.Fatalf("unchanged, and wrote %v", got)
	}
	blobs := maps.Clone(c.rec.blobs)
	changed := func() (out []string) {
		for h := range c.rec.blobs {
			if _, ok := blobs[h]; !ok {
				out = append(out, offlinePart(partOf(h)))
			}
		}
		return append(out, FileOffline, FileOfflineDigest)
	}
	w.put(w.personal(), "Neu")
	if got := written(); !slices.Equal(got, changed()) || len(got) != 3 {
		t.Fatalf("a new item wrote %v, want %v", got, changed())
	}
	for _, fail := range []int{0, 1, 2} {
		blobs = maps.Clone(c.rec.blobs)
		w.put(w.personal(), fmt.Sprintf("Nummer %d", fail))
		name := changed()[fail]
		rec.fail = name
		c.Flush()
		rec.fail = ""
		if got := written(); !slices.Equal(got, changed()) {
			t.Fatalf("after %s failed: wrote %v, want %v", name, got, changed())
		}
	}
	e, r := w.offline()
	must(t, syncAll(t, w, e, r, w.secrets, w.shared))
	if got, want := titles(t, e, w.personal()), titles(t, w.eng, w.personal()); !slices.Equal(got, want) {
		t.Fatalf("offline %v, want %v", got, want)
	}
	for h := range c.rec.blobs {
		if i := int(h[0]) >> 2; partOf(h) != i {
			t.Fatalf("part %d of %x, want %d", partOf(h), h[0], i)
		}
	}

	defer func(n int) { offlineLimit = n }(offlineLimit)
	offlineLimit = len(mustMarshal(t, r.f))
	big := sync.BlobData{Bytes: make([]byte, offlineLimit)}
	c.rec.addBlob(big)
	h := items.Hash(crypto.Hash(big.Bytes))
	c.write(r.f)
	got, err := LoadOffline(w.files, stateKey, w.d.Authority())
	must(t, err)
	for x := range c.rec.blobs {
		if _, ok := got.blobs[x]; ok == (partOf(x) == partOf(h)) {
			t.Fatalf("blob %x: held %v", x[:2], ok)
		}
	}
}

// TestLoadOffline: no copy, an empty one, a load failure, one that does not open, does not decode or has another
// version.
func TestLoadOffline(t *testing.T) {
	files := &store{Store: sync.NewMemStore()}
	holder := logs.NewID()
	if r, err := LoadOffline(files, stateKey, holder); r != nil || err != nil {
		t.Fatal("no copy")
	}
	must(t, files.Save(FileOffline, nil))
	if r, err := LoadOffline(files, stateKey, holder); r != nil || err != nil {
		t.Fatal("an empty copy")
	}
	files.failLoad = errInjected
	if _, err := LoadOffline(files, stateKey, holder); !errors.Is(err, errInjected) {
		t.Fatalf("load: %v", err)
	}
	files.failLoad = nil
	seal := func(pt []byte) { must(t, files.Save(FileOffline, SealFile(stateKey, holder, FileOffline, 0, pt))) }
	must(t, files.Save(FileOffline, []byte{1, 2, 3}))
	if _, err := LoadOffline(files, stateKey, holder); !errors.Is(err, ErrOfflineCopy) {
		t.Fatalf("does not open: %v", err)
	}
	seal([]byte{0xff})
	if _, err := LoadOffline(files, stateKey, holder); !errors.Is(err, ErrOfflineCopy) {
		t.Fatalf("does not decode: %v", err)
	}
	seal(mustMarshal(t, offlineFile{V: 1}))
	if _, err := LoadOffline(files, stateKey, holder); !errors.Is(err, ErrOfflineCopy) {
		t.Fatalf("version: %v", err)
	}
	// A part is missing (no blob of it is held), does not load, does not open, does not decode.
	seal(mustMarshal(t, offlineFile{V: offlineVersion}))
	r, err := LoadOffline(files, stateKey, holder)
	must(t, err)
	if len(r.blobs) != 0 {
		t.Fatal("blobs from nowhere")
	}
	last := offlinePart(offlineParts - 1)
	files.Store = &loadFails{Store: files.Store, name: last}
	if _, err := LoadOffline(files, stateKey, holder); !errors.Is(err, errInjected) {
		t.Fatalf("a part does not load: %v", err)
	}
	files.Store = files.Store.(*loadFails).Store
	for name, b := range map[string][]byte{
		"does not open":   SealFile(stateKey, holder, offlinePart(0), 0, mustMarshal(t, offlineBlobs{})),
		"does not decode": SealFile(stateKey, holder, last, 0, []byte{0xff}),
	} {
		must(t, files.Save(last, b))
		if _, err := LoadOffline(files, stateKey, holder); !errors.Is(err, ErrOfflineCopy) {
			t.Fatalf("a part %s: %v", name, err)
		}
	}
}

// TestRecorder: the recorder passes failures on and records nothing for them; envelopes are recorded only from
// cursor 0; entries, heads and blobs that do not decode are not recorded; a chain whose entry names no predecessor
// ends.
func TestRecorder(t *testing.T) {
	c := NewOfflineCopy(sync.NewMemStore(), stateKey, logs.NewID())
	r := c.Transport(broken{})
	ctx, id := context.Background(), logs.NewID()
	errs := []error{r.AppendLog(ctx, logs.LogID{}, sync.Append{}), r.PutHead(ctx, id, sync.HeadAppend{}),
		r.PutBlobs(ctx, id, sync.BlobData{})}
	_, err := r.GetLog(ctx, logs.LogID{}, 0)
	errs = append(errs, err)
	_, err = r.GetHeads(ctx, id, 0)
	errs = append(errs, err)
	_, err = r.GetBlobs(ctx, id, []sync.BlobRef{{}})
	errs = append(errs, err)
	_, err = r.GetEnvelopes(ctx, nil, 0)
	errs = append(errs, err)
	_, err = r.PutEnvelope(ctx, sync.Envelope{})
	errs = append(errs, err)
	_, err = r.GetVaultEnvelopes(ctx, id, 0)
	errs = append(errs, err)
	_, err = r.ListVaults(ctx)
	errs = append(errs, err)
	for i, err := range errs {
		if !errors.Is(err, errInjected) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if len(c.rec.logs)+len(c.rec.heads)+len(c.rec.blobs)+len(c.rec.envs)+len(c.rec.vaultEnvs) != 0 || c.rec.hasVaults {
		t.Fatal("a failure was recorded")
	}

	w := newWorld(t)
	c = w.online(nil)
	r = c.Transport(w.tr)
	tag := []byte("wrap/keyring")
	_, err = r.GetEnvelopes(w.ctx, tag, 5)
	must(t, err)
	_, err = r.GetVaultEnvelopes(w.ctx, w.secrets, 5)
	must(t, err)
	if len(c.rec.envs)+len(c.rec.vaultEnvs) != 0 {
		t.Fatal("envelopes after a cursor were recorded")
	}
	c.rec.addEntry(logs.LogID{}, []byte{0xff})
	c.rec.addHead(id, []byte{0xff})
	c.rec.addHead(id, (&sync.HeadRecord{Head: []byte{1}}).Encode())
	if len(c.rec.logs)+len(c.rec.heads) != 0 {
		t.Fatal("objects that do not decode were recorded")
	}
	// An entry at seq 1 without prev ends the chain.
	raw, err := w.tr.GetLog(w.ctx, logs.LogID{Kind: logs.KindVault, ID: w.secrets}, 0)
	must(t, err)
	e, err := logs.Decode(raw[0])
	must(t, err)
	e.Seq = 1
	vl := logs.LogID{Kind: logs.KindVault, ID: w.secrets}
	c.rec.addEntry(vl, e.Encode())
	if _, ok := c.rec.chain(vl, e.Ref()); ok {
		t.Fatal("a chain without its predecessor")
	}
	// A blob already recorded keeps its first record.
	c.rec.addBlob(sync.BlobData{Rev: 1, Bytes: []byte("x")})
	c.rec.addBlob(sync.BlobData{Rev: 2, Bytes: []byte("x")})
	if c.rec.blobs[items.Hash(crypto.Hash([]byte("x")))].Rev != 2 {
		t.Fatal("blob")
	}
}

// TestOfflineCopyOwnWrites: a vault this device creates and writes joins the copy from its own uploads (entries,
// keyring wrap, head, blob), without a sync; a session that synced everything needs no stored copy.
func TestOfflineCopyOwnWrites(t *testing.T) {
	w := newWorld(t)
	c := w.online(nil)
	rt := c.Transport(w.tr)
	must(t, syncAll(t, w, w.eng, rt, w.secrets, w.shared))
	for _, o := range []logs.ID{w.org, w.bobOrg} {
		_, err := w.eng.SyncOrg(w.ctx, o)
		must(t, err)
	}
	v, err := w.eng.CreateVault(w.ctx, w.d, logs.VaultSecrets, nil)
	must(t, err)
	w.put(v, "eigen")
	c.Flush()
	if c.seeded {
		t.Fatal("a complete session read the stored copy")
	}
	e, r := w.offline()
	must(t, syncAll(t, w, e, r, v))
	if got := titles(t, e, v); !slices.Equal(got, []string{"eigen"}) {
		t.Fatalf("own vault offline: %v", got)
	}
	// Envelopes after a cursor beyond them: none.
	if es, err := r.GetEnvelopes(w.ctx, []byte(sync.WrapRecipient(account.BlobKeyring)), 1<<40); err != nil ||
		len(es) != 0 {
		t.Fatalf("envelopes after the cursor: %v %v", es, err)
	}
	// The store passes other files and failures on.
	st := &store{Store: sync.NewMemStore()}
	cs := c.Store(st)
	must(t, cs.Save("other", []byte{1}))
	st.failSave = errInjected
	if err := cs.Save(sync.StateFile, []byte{1}); !errors.Is(err, errInjected) {
		t.Fatalf("save: %v", err)
	}
}

// TestPrune: the chain is found among several candidates in any order; positions without a mark are skipped; a
// head or blob the recording lacks makes the copy incomplete; a seed adds the vault list only where none was
// recorded.
func TestPrune(t *testing.T) {
	w := newWorld(t)
	vl := logs.LogID{Kind: logs.KindVault, ID: w.secrets}
	raw, err := w.tr.GetLog(w.ctx, vl, 0)
	must(t, err)
	rec := newRecording()
	last, err := logs.Decode(raw[len(raw)-1])
	must(t, err)
	junk, err := logs.Decode(raw[len(raw)-1])
	must(t, err)
	junk.Prev = &logs.Hash{1} // another entry at the mark's position
	if junk.Hash() == last.Hash() {
		t.Fatal("junk")
	}
	rec.marks[vl] = last.Seq
	rec.addEntry(vl, junk.Encode()) // a wrong candidate first
	for _, b := range raw {
		rec.addEntry(vl, b)
	}
	if chain, ok := rec.chain(vl, last.Ref()); !ok || len(chain) != len(raw) {
		t.Fatal("chain among candidates")
	}
	if len(logMarks(&sync.ClientState{})) != 0 {
		t.Fatal("a mark without a hash")
	}
	st := w.eng.State()
	_, complete := newRecording().prune(st)
	if complete {
		t.Fatal("an empty recording is complete")
	}
	// The head is recorded, but under another hash, or without its blobs.
	heads, err := w.tr.GetHeads(w.ctx, w.secrets, 0)
	must(t, err)
	rec = newRecording()
	for _, h := range heads.Records {
		rec.addHead(w.secrets, h)
	}
	for _, hs := range st.Heads {
		if hs.Vault != w.secrets {
			continue
		}
		f, kept := &offlineFile{}, map[items.Hash]sync.BlobData{}
		if rec.pruneHead(f, kept, hs) {
			t.Fatal("complete without blobs")
		}
		other := hs
		other.Hash[0] ^= 1
		if rec.pruneHead(f, kept, other) {
			t.Fatal("complete with another head")
		}
	}
	rec = newRecording()
	rec.seed(&Replay{f: &offlineFile{}})
	if rec.hasVaults {
		t.Fatal("vault list from a copy without one")
	}
	rec.seed(&Replay{f: &offlineFile{HasVaults: true, Vaults: []offlineMember{{ID: w.shared}}}})
	rec.seed(&Replay{f: &offlineFile{HasVaults: true}})
	if !rec.hasVaults || len(rec.vaults) != 1 {
		t.Fatalf("vault list %+v", rec.vaults)
	}
}

// TestStoreWrappers (07 CS-4a): the copy's store passes the locks of the store below on; the store of a local session
// keeps what is saved in memory only.
func TestStoreWrappers(t *testing.T) {
	mem := sync.NewMemStore()
	must(t, mem.Save("x", []byte("1")))
	var c OfflineCopy
	below, copied := sync.Locker(mem), c.Store(mem).(sync.Locker)
	release, err := below.TryLock("session")
	must(t, err)
	if _, err := copied.TryLock("session"); !errors.Is(err, sync.ErrLocked) {
		t.Errorf("the lock of the store below: %v", err)
	}
	release()
	type plain struct{ sync.Store }
	if _, err := c.Store(plain{mem}).(sync.Locker).TryLock("session"); err != nil {
		t.Errorf("a store without locks: %v", err)
	}

	ro := ReadOnly(mem)
	must(t, ro.Save("x", []byte("2")))
	mine, err := ro.Load("x")
	must(t, err)
	stored, err := mem.Load("x")
	must(t, err)
	if string(mine) != "2" || string(stored) != "1" {
		t.Errorf("read back %q, stored %q", mine, stored)
	}
}
