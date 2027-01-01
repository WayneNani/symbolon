package devicelayer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	stdsync "sync"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// The offline copy of the apps (07 CS-18, OI-74): what a device needs to open its vaults read-only while the server
// is unreachable, and only what the device has already validated. An app records the server's answers (Recorder)
// and, after every write of the client state, keeps of them exactly what that state vouches for (prune): the entries
// of every account, org and vault log up to its high-water mark or pin, chained back from it to genesis; per vault
// the head record of the accepted head and the blobs of its triples (HD-7); and, as last served, the envelopes, the
// TK envelopes and the vault list, which the engine authenticates on use (keys, epochs, roles). The copy is a few
// files beside the state under K_state (CS-2): one with everything but the blobs, and the blobs spread over offlineParts
// files by their hash, so that a change writes only what it touches. Offline, Replay serves it to a new engine over the persisted state, which
// validates everything again against the same marks; nothing is ever written (ErrOffline).

// Files of the offline copy beside the client state: everything but the blobs, the blobs (offlinePart), and the digests of
// the files last written, so that a session finds out without reading the copy which of its own would differ.
const (
	FileOffline       = "offline"
	FileOfflineDigest = "offline-digest"
)

// offlineParts is the number of files with the blobs; the first bits of a blob's hash name its file.
const offlineParts = 64

// offlinePart names the file with the blobs of part i.
func offlinePart(i int) string { return fmt.Sprintf("%s-%02x", FileOffline, i) }

// partOf returns the part of a blob.
func partOf(h items.Hash) int { return int(h[0]) * offlineParts / 256 }

// MaxOffline bounds each encoded file of the copy. What is larger is not kept (the file is emptied): the app then needs the
// server for what it held.
const MaxOffline = cbor.MaxInput - 4096

// offlineLimit is MaxOffline; tests lower it.
var offlineLimit = MaxOffline

// offlineVersion is the format version of the copy.
const offlineVersion = 2

// ErrOffline: the device runs on its offline copy; the server is not reached and nothing is written.
var ErrOffline = errors.New("offline: this device reads its own validated copy and writes nothing")

// ErrOfflineCopy: the offline copy does not open or decode.
var ErrOfflineCopy = errors.New("the offline copy does not open")

// offlineFile is the stored copy without the blobs, before sealing.
type offlineFile struct {
	V              uint64             `cbor:"v"`
	Logs           []offlineLog       `cbor:"logs"`
	Heads          []offlineHead      `cbor:"heads"`
	Envelopes      []offlineEnvelopes `cbor:"envelopes"`
	VaultEnvelopes []offlineEnvelopes `cbor:"vault_envelopes"`
	Vaults         []offlineMember    `cbor:"vaults"`
	HasVaults      bool               `cbor:"has_vaults"`
}

// offlineLog is a log from genesis up to its mark.
type offlineLog struct {
	Log     logs.LogID `cbor:"log"`
	Entries [][]byte   `cbor:"entries"`
}

// offlineHead is the accepted head record of a vault.
type offlineHead struct {
	Vault  logs.ID `cbor:"vault"`
	Seq    uint64  `cbor:"seq"`
	Record []byte  `cbor:"record"`
}

// offlineBlobs is the content of one part: blobs of the triples of the accepted heads, sorted by hash.
type offlineBlobs struct {
	Blobs []offlineBlob `cbor:"blobs"`
}

type offlineBlob struct {
	Item  logs.ID `cbor:"item"`
	Rev   uint64  `cbor:"rev"`
	Bytes []byte  `cbor:"bytes"`
}

// offlineEnvelopes are the envelopes last served for a recipient tag (Envelopes) or a vault (VaultEnvelopes).
type offlineEnvelopes struct {
	Key       []byte            `cbor:"key"`
	Envelopes []offlineEnvelope `cbor:"envelopes"`
}

type offlineEnvelope struct {
	ID        logs.ID `cbor:"id"`
	Recipient []byte  `cbor:"recipient"`
	LogSeq    *uint64 `cbor:"log_seq,omitempty"`
	Payload   []byte  `cbor:"payload"`
	Cursor    uint64  `cbor:"cursor"`
}

type offlineMember struct {
	ID   logs.ID `cbor:"id"`
	Role string  `cbor:"role"`
}

// entry is a recorded log entry.
type entry struct {
	hash logs.Hash
	prev *logs.Hash
	raw  []byte
}

// head is a recorded head record.
type head struct {
	hash items.Hash
	raw  []byte
}

// recording is what a session recorded: log entries and head records as candidates per position (several only when
// a server served different objects at one position; the prune keeps the chain the state vouches for), blobs by
// hash, and the last served envelopes and vault list. Recorded bytes are the transport's answers, not copied: the
// engine does not change them.
type recording struct {
	logs      map[logs.LogID]map[uint64][]entry
	marks     map[logs.LogID]uint64 // the mark of each log at the last prune: candidates above it are replaced
	heads     map[logs.ID]map[uint64][]head
	headAt    map[logs.ID]uint64 // the accepted head of each vault at the last prune
	blobs     map[items.Hash]sync.BlobData
	envs      map[string][]sync.Envelope // by recipient tag
	vaultEnvs map[string][]sync.Envelope // by vault id
	vaults    []sync.Membership
	hasVaults bool
}

func newRecording() *recording {
	return &recording{logs: map[logs.LogID]map[uint64][]entry{}, marks: map[logs.LogID]uint64{},
		heads: map[logs.ID]map[uint64][]head{}, headAt: map[logs.ID]uint64{},
		blobs: map[items.Hash]sync.BlobData{}, envs: map[string][]sync.Envelope{},
		vaultEnvs: map[string][]sync.Envelope{}}
}

// addEntry records a log entry; one that does not decode is not recorded (the engine rejects it as well). At or
// below the log's last mark it joins the candidates of its position; above, it replaces them.
func (r *recording) addEntry(id logs.LogID, raw []byte) {
	e, err := logs.Decode(raw)
	if err != nil {
		return
	}
	byseq := r.logs[id]
	if byseq == nil {
		byseq = map[uint64][]entry{}
		r.logs[id] = byseq
	}
	en := entry{hash: e.Hash(), prev: e.Prev, raw: raw}
	cands := byseq[e.Seq]
	if slices.ContainsFunc(cands, func(c entry) bool { return c.hash == en.hash }) {
		return
	}
	if mark, marked := r.marks[id]; marked && e.Seq <= mark {
		byseq[e.Seq] = append(cands, en)
		return
	}
	byseq[e.Seq] = []entry{en}
}

// addHead records a head record like addEntry.
func (r *recording) addHead(vault logs.ID, raw []byte) {
	rec, err := sync.DecodeHeadRecord(raw)
	if err != nil {
		return
	}
	sh, err := items.DecodeSignedHead(rec.Head)
	if err != nil {
		return
	}
	byseq := r.heads[vault]
	if byseq == nil {
		byseq = map[uint64][]head{}
		r.heads[vault] = byseq
	}
	h := head{hash: sh.HeadHash, raw: raw}
	cands := byseq[sh.Head.Seq]
	if slices.ContainsFunc(cands, func(c head) bool { return c.hash == h.hash }) {
		return
	}
	if at, ok := r.headAt[vault]; ok && sh.Head.Seq <= at {
		byseq[sh.Head.Seq] = append(cands, h)
		return
	}
	byseq[sh.Head.Seq] = []head{h}
}

// addBlob records a blob by its hash.
func (r *recording) addBlob(b sync.BlobData) { r.blobs[items.Hash(crypto.Hash(b.Bytes))] = b }

// chain returns the entries of a log from genesis to mark, chained back from the mark (each entry's prev is the
// hash of the one before), or false if the recording does not hold them.
func (r *recording) chain(id logs.LogID, mark logs.LogRef) ([]entry, bool) {
	byseq := r.logs[id]
	out := make([]entry, mark.Seq+1)
	want := mark.Hash
	for seq := mark.Seq; ; seq-- {
		i := slices.IndexFunc(byseq[seq], func(c entry) bool { return c.hash == want })
		if i < 0 {
			return nil, false
		}
		out[seq] = byseq[seq][i]
		if seq == 0 {
			return out, true
		}
		if out[seq].prev == nil {
			return nil, false
		}
		want = *out[seq].prev
	}
}

// logMarks are the positions the state vouches for: the own account log, the org and vault logs and the account logs
// of the pinned peers, sorted by log.
func logMarks(st *sync.ClientState) []offlineMark {
	var out []offlineMark
	add := func(kind logs.Kind, id logs.ID, ref logs.LogRef) {
		if ref.Hash != (logs.Hash{}) {
			out = append(out, offlineMark{Log: logs.LogID{Kind: kind, ID: id}, Mark: ref})
		}
	}
	add(logs.KindAccount, st.Account.Account, st.Logs.Account)
	for _, p := range st.Peers {
		add(logs.KindAccount, p.Account.Account, p.Seen)
	}
	for _, o := range st.Logs.Orgs {
		add(logs.KindOrg, o.ID, o.HWM)
	}
	for _, v := range st.Logs.Vaults {
		add(logs.KindVault, v.ID, v.HWM)
	}
	slices.SortFunc(out, func(a, b offlineMark) int { return compareLogs(a.Log, b.Log) })
	return out
}

type offlineMark struct {
	Log  logs.LogID
	Mark logs.LogRef
}

func compareLogs(a, b logs.LogID) int {
	if c := strings.Compare(string(a.Kind), string(b.Kind)); c != 0 {
		return c
	}
	return bytes.Compare(a.ID[:], b.ID[:])
}

// prune returns the copy that st vouches for without the blobs, which stay in the recording, reports whether the recording
// held all of it, and drops from the recording what no longer can become part of a copy: candidates at or below a mark that
// are not on its chain, head records below the accepted head and blobs of no accepted triple.
func (r *recording) prune(st *sync.ClientState) (*offlineFile, bool) {
	f := &offlineFile{V: offlineVersion, HasVaults: r.hasVaults}
	complete := true
	own := logs.LogID{Kind: logs.KindAccount, ID: st.Account.Account}
	for _, m := range logMarks(st) {
		r.marks[m.Log] = m.Mark.Seq
		chain, ok := r.chain(m.Log, m.Mark)
		if !ok && m.Log == own {
			// The own account log is restored from the served log before the engine records anything; the state's
			// copy of the own branch (07 CS-13) holds the acknowledged entries.
			for _, raw := range st.AccountLog {
				r.addEntry(own, raw)
			}
			chain, ok = r.chain(m.Log, m.Mark)
		}
		if !ok {
			complete = false
			continue
		}
		byseq := r.logs[m.Log]
		l := offlineLog{Log: m.Log}
		for seq, e := range chain {
			byseq[uint64(seq)] = []entry{e}
			l.Entries = append(l.Entries, e.raw)
		}
		f.Logs = append(f.Logs, l)
	}
	kept := map[items.Hash]sync.BlobData{}
	for _, hs := range st.Heads {
		if !r.pruneHead(f, kept, hs) {
			complete = false
		}
	}
	r.blobs = kept
	f.Envelopes = storedSets(r.envs)
	f.VaultEnvelopes = storedSets(r.vaultEnvs)
	for _, m := range r.vaults {
		f.Vaults = append(f.Vaults, offlineMember{ID: m.ID, Role: m.Role})
	}
	return f, complete
}

// pruneHead keeps the record of a vault's accepted head in f and the blobs of its triples in kept; it reports whether the
// recording held them all.
func (r *recording) pruneHead(f *offlineFile, kept map[items.Hash]sync.BlobData, hs sync.HeadState) bool {
	r.headAt[hs.Vault] = hs.Seq
	byseq := r.heads[hs.Vault]
	i := slices.IndexFunc(byseq[hs.Seq], func(c head) bool { return logs.Hash(c.hash) == hs.Hash })
	if i < 0 {
		return false
	}
	h := byseq[hs.Seq][i]
	for seq := range byseq {
		if seq < hs.Seq {
			delete(byseq, seq)
		}
	}
	byseq[hs.Seq] = []head{h}
	f.Heads = append(f.Heads, offlineHead{Vault: hs.Vault, Seq: hs.Seq, Record: h.raw})
	complete := true
	for _, t := range hs.Items {
		b, ok := r.blobs[t.Blob]
		if !ok {
			complete = false
			continue
		}
		kept[t.Blob] = b
	}
	return complete
}

// parts returns the hashes of the recorded blobs by part, each sorted.
func (r *recording) parts() (out [offlineParts][]items.Hash) {
	for h := range r.blobs {
		out[partOf(h)] = append(out[partOf(h)], h)
	}
	for _, p := range out {
		slices.SortFunc(p, func(a, b items.Hash) int { return bytes.Compare(a[:], b[:]) })
	}
	return out
}

// storedSets returns recorded envelope sets in their stored form, sorted by key.
func storedSets(m map[string][]sync.Envelope) []offlineEnvelopes {
	out := make([]offlineEnvelopes, 0, len(m))
	for k, es := range m {
		set := offlineEnvelopes{Key: []byte(k), Envelopes: make([]offlineEnvelope, 0, len(es))}
		for _, e := range es {
			set.Envelopes = append(set.Envelopes, offlineEnvelope{ID: e.ID, Recipient: e.Recipient, LogSeq: e.LogSeq,
				Payload: e.Payload, Cursor: e.Cursor})
		}
		out = append(out, set)
	}
	slices.SortFunc(out, func(a, b offlineEnvelopes) int { return bytes.Compare(a.Key, b.Key) })
	return out
}

func servedEnvelopes(es []offlineEnvelope, after uint64) []sync.Envelope {
	out := []sync.Envelope{}
	for _, e := range es {
		if e.Cursor > after {
			out = append(out, sync.Envelope{ID: e.ID, Recipient: slices.Clone(e.Recipient), LogSeq: e.LogSeq,
				Payload: slices.Clone(e.Payload), Cursor: e.Cursor})
		}
	}
	return out
}

// seed adds a stored copy to the recording, where it lacks something the state vouches for (a vault or log that
// this session did not sync): entries, head records and blobs join as candidates, envelopes and the vault list only
// where none were recorded in this session.
func (r *recording) seed(c *Replay) {
	f := c.f
	for _, l := range f.Logs {
		for _, raw := range l.Entries {
			r.addEntry(l.Log, raw)
		}
	}
	for _, h := range f.Heads {
		r.addHead(h.Vault, h.Record)
	}
	maps.Copy(r.blobs, c.blobs)
	seedSets(r.envs, f.Envelopes)
	seedSets(r.vaultEnvs, f.VaultEnvelopes)
	if !r.hasVaults && f.HasVaults {
		for _, m := range f.Vaults {
			r.vaults = append(r.vaults, sync.Membership{ID: m.ID, Role: m.Role})
		}
		r.hasVaults = true
	}
}

func seedSets(m map[string][]sync.Envelope, sets []offlineEnvelopes) {
	for _, set := range sets {
		if _, ok := m[string(set.Key)]; !ok {
			m[string(set.Key)] = servedEnvelopes(set.Envelopes, 0)
		}
	}
}

// LoadOffline opens the offline copy of holder from files: nil, nil if there is none (or it is empty);
// ErrOfflineCopy if it does not open under key or does not decode.
func LoadOffline(files sync.Store, key crypto.Secret, holder logs.ID) (*Replay, error) {
	pt, err := loadSealed(files, key, holder, FileOffline)
	if pt == nil {
		return nil, err
	}
	r := &Replay{f: &offlineFile{}, blobs: map[items.Hash]sync.BlobData{}}
	if cbor.Unmarshal(pt, r.f) != nil || r.f.V != offlineVersion {
		return nil, ErrOfflineCopy
	}
	for i := range offlineParts {
		pt, err := loadSealed(files, key, holder, offlinePart(i))
		if err != nil {
			return nil, err
		}
		if pt == nil {
			continue
		}
		var p offlineBlobs
		if cbor.Unmarshal(pt, &p) != nil {
			return nil, ErrOfflineCopy
		}
		for _, b := range p.Blobs {
			r.blobs[items.Hash(crypto.Hash(b.Bytes))] = sync.BlobData{Item: b.Item, Rev: b.Rev, Bytes: b.Bytes}
		}
	}
	return r, nil
}

// loadSealed opens a file of the offline copy: nil, nil if there is none or it is empty.
func loadSealed(files sync.Store, key crypto.Secret, holder logs.ID, name string) ([]byte, error) {
	raw, err := files.Load(name)
	if errors.Is(err, sync.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	pt, err := OpenFile(key, holder, name, 0, raw)
	if err != nil {
		return nil, ErrOfflineCopy
	}
	return pt, nil
}

// OfflineCopy records the server's answers of an online session and keeps the offline copy beside the client state.
// It is safe for concurrent use.
type OfflineCopy struct {
	mu     stdsync.Mutex
	rec    *recording
	files  sync.Store
	key    crypto.Secret
	holder logs.ID
	latest []byte  // the state read or saved last
	digest []byte  // the digests of the files on disk, as FileOfflineDigest; nil until read, and after a failed write
	seeded bool    // the stored copy was added to the recording
	stored *Replay // the stored copy until the first Flush (held); nil until read, or without one
	synced bool    // the first Flush was
}

// NewOfflineCopy returns the offline copy of holder in files.
func NewOfflineCopy(files sync.Store, key crypto.Secret, holder logs.ID) *OfflineCopy {
	return &OfflineCopy{rec: newRecording(), files: files, key: key, holder: holder}
}

// Use makes r the stored copy, which the caller opened already.
func (c *OfflineCopy) Use(r *Replay) { c.stored = r }

// Transport returns t with the recording of its answers.
func (c *OfflineCopy) Transport(t sync.Transport) sync.Transport {
	return &recorder{Transport: t, c: c}
}

// Store returns s, which remembers the client state read or written last for the next Flush.
func (c *OfflineCopy) Store(s sync.Store) sync.Store { return &copyStore{Store: s, c: c} }

// Flush writes the offline copy that the stored state vouches for; the app calls it after every sync and at the
// lock. Where this session's recording lacks something the state vouches for (a vault it did not sync), the stored
// copy fills in, once per session. Only the files that differ from the stored ones (by digest) are written; one beyond
// MaxOffline is emptied. Until the flush, and after a write that fails, the older copy trails the state:
// offline, the vaults it no longer covers fail validation and are left out. A state that does not open is not the
// engine's: nothing is kept.
func (c *OfflineCopy) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stored, c.synced = nil, true // the engine holds what it accepted; anything else comes from the server
	if c.latest == nil {
		return
	}
	st, err := sync.OpenState(c.key, c.holder, c.latest)
	if err != nil {
		return
	}
	f, complete := c.rec.prune(st)
	if !complete && !c.seeded {
		c.seeded = true
		if r, err := LoadOffline(c.files, c.key, c.holder); err == nil && r != nil {
			c.rec.seed(r)
			f, _ = c.rec.prune(st)
		}
	}
	c.write(f)
}

// write stores f and the recorded blobs, as far as the files differ. The digests come last: after a failure the next write
// compares with the ones of the files before it.
func (c *OfflineCopy) write(f *offlineFile) {
	const size = crypto.HashSize
	old := c.digest
	if old == nil {
		old, _ = loadSealed(c.files, c.key, c.holder, FileOfflineDigest)
	}
	if len(old) != (offlineParts+1)*size {
		old = nil // none: every file is written
	}
	c.digest = nil
	var digest []byte
	differs := func(sum []byte) bool {
		at := len(digest)
		digest = append(digest, sum...)
		return old == nil || !bytes.Equal(old[at:at+size], sum)
	}
	save := func(name string, pt []byte) bool {
		out := []byte{}
		if len(pt) <= offlineLimit {
			out = SealFile(c.key, c.holder, name, 0, pt)
		}
		return c.files.Save(name, out) == nil
	}
	for i, part := range c.rec.parts() {
		if !differs(digestOf(part)) {
			continue
		}
		p := offlineBlobs{Blobs: make([]offlineBlob, 0, len(part))}
		for _, h := range part {
			b := c.rec.blobs[h]
			p.Blobs = append(p.Blobs, offlineBlob{Item: b.Item, Rev: b.Rev, Bytes: b.Bytes})
		}
		pt, _ := cbor.Marshal(p) // fixed types always encode
		if !save(offlinePart(i), pt) {
			return
		}
	}
	pt, _ := cbor.Marshal(f) // fixed types always encode
	sum := crypto.Hash(pt)
	if differs(sum[:]) && !save(FileOffline, pt) {
		return
	}
	if !bytes.Equal(digest, old) && !save(FileOfflineDigest, digest) {
		return
	}
	c.digest = digest
}

// digestOf returns the digest of a part: the hash of the hashes of its blobs, which commit to them.
func digestOf(part []items.Hash) []byte {
	var all []byte
	for _, h := range part {
		all = append(all, h[:]...)
	}
	sum := crypto.Hash(all)
	return sum[:]
}

// copyStore is the engine's store with the offline copy.
type copyStore struct {
	sync.Store
	c *OfflineCopy
}

// Load implements sync.Store.
func (s *copyStore) Load(name string) ([]byte, error) {
	data, err := s.Store.Load(name)
	return data, s.note(name, data, err)
}

// Save implements sync.Store.
func (s *copyStore) Save(name string, data []byte) error {
	return s.note(name, data, s.Store.Save(name, data))
}

// note remembers the client state that was read or written without an error, which it returns.
func (s *copyStore) note(name string, data []byte, err error) error {
	if err == nil && name == sync.StateFile {
		s.c.mu.Lock()
		s.c.latest = data
		s.c.mu.Unlock()
	}
	return err
}

// TryLock implements sync.Locker with the locks of the store below: other processes may use its directory (CS-4a).
func (s *copyStore) TryLock(name string) (func(), error) {
	l, shared := s.Store.(sync.Locker)
	if !shared {
		return func() {}, nil
	}
	return l.TryLock(name)
}

// ReadOnly returns s without writes: what is loaded or saved stays in memory, where a later Load finds it, whatever
// another holder writes to s meanwhile. An engine over the offline copy re-validates what the state already holds; nothing
// of it is written back.
func ReadOnly(s sync.Store) sync.Store { return &readOnly{Store: s, files: map[string][]byte{}} }

type readOnly struct {
	sync.Store
	mu    stdsync.Mutex
	files map[string][]byte
}

func (r *readOnly) Load(name string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b, ok := r.files[name]; ok {
		return bytes.Clone(b), nil
	}
	b, err := r.Store.Load(name)
	if err == nil {
		r.files[name] = bytes.Clone(b)
	}
	return b, err
}

func (r *readOnly) Save(name string, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files[name] = bytes.Clone(data)
	return nil
}

// recorder is a transport that records its answers and the device's own writes into an OfflineCopy.
type recorder struct {
	sync.Transport
	c *OfflineCopy
}

func (r *recorder) lock() func() {
	r.c.mu.Lock()
	return r.c.mu.Unlock
}

// GetLog implements sync.Transport.
func (r *recorder) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	raw, err := r.Transport.GetLog(ctx, id, from)
	if err != nil {
		return nil, err
	}
	defer r.lock()()
	for _, b := range raw {
		r.c.rec.addEntry(id, b)
	}
	return raw, nil
}

// AppendLog implements sync.Transport.
func (r *recorder) AppendLog(ctx context.Context, id logs.LogID, e sync.Append) error {
	if err := r.Transport.AppendLog(ctx, id, e); err != nil {
		return err
	}
	defer r.lock()()
	r.c.rec.addEntry(id, e.Bytes)
	return nil
}

// GetHeads implements sync.Transport.
func (r *recorder) GetHeads(ctx context.Context, vault logs.ID, from uint64) (sync.HeadPage, error) {
	page, err := r.Transport.GetHeads(ctx, vault, from)
	if err != nil {
		return sync.HeadPage{}, err
	}
	defer r.lock()()
	for _, b := range page.Records {
		r.c.rec.addHead(vault, b)
	}
	return page, nil
}

// PutHead implements sync.Transport.
func (r *recorder) PutHead(ctx context.Context, vault logs.ID, h sync.HeadAppend) error {
	if err := r.Transport.PutHead(ctx, vault, h); err != nil {
		return err
	}
	defer r.lock()()
	r.c.rec.addHead(vault, h.Record)
	return nil
}

// held returns the blobs of refs that the stored copy holds and the other refs; after the first Flush of the session it holds
// none. A blob is named by its hash, so the server could only serve the same bytes.
func (c *OfflineCopy) held(ctx context.Context, vault logs.ID, refs []sync.BlobRef) (out []sync.BlobData, rest []sync.BlobRef) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.synced && c.stored == nil {
		c.stored, _ = LoadOffline(c.files, c.key, c.holder) // one that does not open holds nothing
	}
	if c.stored == nil {
		return nil, refs
	}
	out, _ = c.stored.GetBlobs(ctx, vault, refs) // a vault that the copy lacks has none
	type revision struct {
		item logs.ID
		rev  uint64
	}
	have := make(map[revision]bool, len(out))
	for _, b := range out {
		have[revision{b.Item, b.Rev}] = true
		c.rec.addBlob(b)
	}
	return out, slices.DeleteFunc(slices.Clone(refs), func(r sync.BlobRef) bool { return have[revision{r.Item, r.Rev}] })
}

// GetBlobs implements sync.Transport: the server is asked only for what the device does not hold.
func (r *recorder) GetBlobs(ctx context.Context, vault logs.ID, refs []sync.BlobRef) ([]sync.BlobData, error) {
	held, rest := r.c.held(ctx, vault, refs)
	if len(rest) == 0 {
		return held, nil
	}
	got, err := r.Transport.GetBlobs(ctx, vault, rest)
	if err != nil {
		return nil, err
	}
	defer r.lock()()
	for _, b := range got {
		r.c.rec.addBlob(b)
	}
	return append(held, got...), nil
}

// PutBlobs implements sync.Transport.
func (r *recorder) PutBlobs(ctx context.Context, vault logs.ID, blobs ...sync.BlobData) error {
	if err := r.Transport.PutBlobs(ctx, vault, blobs...); err != nil {
		return err
	}
	defer r.lock()()
	for _, b := range blobs {
		r.c.rec.addBlob(b)
	}
	return nil
}

// GetEnvelopes implements sync.Transport: the answer from cursor 0 replaces the recorded envelopes of the tag.
func (r *recorder) GetEnvelopes(ctx context.Context, recipient []byte, after uint64) ([]sync.Envelope, error) {
	es, err := r.Transport.GetEnvelopes(ctx, recipient, after)
	if err != nil {
		return nil, err
	}
	if after == 0 {
		defer r.lock()()
		r.c.rec.envs[string(recipient)] = es
	}
	return es, nil
}

// PutEnvelope implements sync.Transport: the stored envelope joins the recorded ones of its tag.
func (r *recorder) PutEnvelope(ctx context.Context, e sync.Envelope) (uint64, error) {
	cursor, err := r.Transport.PutEnvelope(ctx, e)
	if err != nil {
		return 0, err
	}
	defer r.lock()()
	e.Cursor = cursor
	k := string(e.Recipient)
	r.c.rec.envs[k] = append(slices.Clone(r.c.rec.envs[k]), e)
	return cursor, nil
}

// GetVaultEnvelopes implements sync.Transport like GetEnvelopes.
func (r *recorder) GetVaultEnvelopes(ctx context.Context, vault logs.ID, after uint64) ([]sync.Envelope, error) {
	es, err := r.Transport.GetVaultEnvelopes(ctx, vault, after)
	if err != nil {
		return nil, err
	}
	if after == 0 {
		defer r.lock()()
		r.c.rec.vaultEnvs[string(vault[:])] = es
	}
	return es, nil
}

// ListVaults implements sync.Transport.
func (r *recorder) ListVaults(ctx context.Context) ([]sync.Membership, error) {
	ms, err := r.Transport.ListVaults(ctx)
	if err != nil {
		return nil, err
	}
	defer r.lock()()
	r.c.rec.vaults, r.c.rec.hasVaults = ms, true
	return ms, nil
}
