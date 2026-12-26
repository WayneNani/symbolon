package items

import (
	"maps"
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// HeadRef names an accepted head by sequence number and head hash (spec 07 §2 heads).
type HeadRef struct {
	Seq  uint64
	Hash Hash
}

// Step is one head of a chain as served by the server: the signed head and the triples that are new or changed
// relative to its predecessor (SY-5). For a snapshot (AcceptSnapshot) Changes lists every triple. The triples are
// untrusted hints: a present blob must carry the triple's item and revision, and the flat hash of the signed head
// authenticates the triple of a purged revision (HD-5a).
type Step struct {
	Head    []byte
	Changes []Triple
}

// BlobSource returns blob bytes by blob hash. Results are untrusted; every blob is re-hashed.
type BlobSource interface {
	Blob(h Hash) ([]byte, bool)
}

// BlobMap is a BlobSource backed by a map.
type BlobMap map[Hash][]byte

// Blob implements BlobSource.
func (m BlobMap) Blob(h Hash) ([]byte, bool) {
	b, ok := m[h]
	return b, ok
}

// VaultState is a client's accepted view of one vault: the last accepted head, the triples of that head, the
// ik_kids of every revision seen (IT-5) and the highest account-log position per author (HD-6). Every method that
// accepts heads either applies all of them or leaves the state unchanged.
type VaultState struct {
	vault     ID
	head      *Head
	headHash  Hash
	triples   map[ID]Triple
	sorted    []Triple // triples by item id, without those of changed; replaced, never modified
	changed   []ID     // items set since the last sort
	ikKids    map[ID]bool
	authorSeq map[ID]uint64
}

// NewVaultState returns the empty state of vault (no head accepted).
func NewVaultState(vault ID) *VaultState {
	return &VaultState{vault: vault, triples: map[ID]Triple{}, ikKids: map[ID]bool{}, authorSeq: map[ID]uint64{}}
}

func (s *VaultState) clone() *VaultState {
	return &VaultState{vault: s.vault, head: s.head, headHash: s.headHash, triples: maps.Clone(s.triples),
		sorted: s.sorted, changed: slices.Clone(s.changed),
		ikKids: maps.Clone(s.ikKids), authorSeq: maps.Clone(s.authorSeq)}
}

// Vault returns the vault id.
func (s *VaultState) Vault() ID { return s.vault }

// Head returns the last accepted head, if any.
func (s *VaultState) Head() (HeadRef, bool) {
	if s.head == nil {
		return HeadRef{}, false
	}
	return HeadRef{Seq: s.head.Seq, Hash: s.headHash}, true
}

// Triples returns the triples of the accepted head, sorted by item id.
func (s *VaultState) Triples() []Triple { return slices.Clone(s.sorted) }

// set makes t the triple of its item. A sort must follow before the state is read by Triples.
func (s *VaultState) set(t Triple) {
	s.triples[t.Item] = t
	s.changed = append(s.changed, t.Item)
}

// sort puts the changed triples into sorted and leaves the others in their order: a chain of many small heads over a
// large vault must not sort the whole vault for each head.
func (s *VaultState) sort() {
	slices.SortFunc(s.changed, compareIDs)
	out := make([]Triple, 0, len(s.triples))
	rest := s.sorted
	for _, item := range slices.Compact(s.changed) {
		n, found := slices.BinarySearchFunc(rest, item, func(t Triple, id ID) int { return compareIDs(t.Item, id) })
		out = append(append(out, rest[:n]...), s.triples[item])
		if found {
			n++
		}
		rest = rest[n:]
	}
	s.sorted, s.changed = append(out, rest...), nil
}

// Lookup returns the triple of item in the accepted head.
func (s *VaultState) Lookup(item ID) (Triple, bool) {
	t, ok := s.triples[item]
	return t, ok
}

// logSeq returns the vault-log seq of the accepted head (0 without a head).
func (s *VaultState) logSeq() uint64 {
	if s.head == nil {
		return 0
	}
	return s.head.VaultLog.Seq
}

// nextRev returns the revision number the next revision of item must carry: 0 for a new item, else rev + 1.
func (s *VaultState) nextRev(item ID) uint64 {
	t, ok := s.triples[item]
	if !ok {
		return 0
	}
	return t.Rev + 1
}

// NextRevisionKey returns a fresh key for the next revision of item on top of the accepted head: revision 0
// without predecessor for a new item, else rev + 1 with prev = the blob hash of the accepted revision (HI-1).
func (s *VaultState) NextRevisionKey(item ID) *RevisionKey {
	t, ok := s.triples[item]
	if !ok {
		return NewRevisionKey(s.vault, item, 0, nil)
	}
	return NewRevisionKey(s.vault, item, t.Rev+1, &t.Blob)
}

// prevOK reports whether a revision header continues the accepted triple of its item (HI-1): a new item has no
// triple and, after the rev check, rev 0 and prev null (DecodeBlob); an existing item needs prev = its blob hash.
func (s *VaultState) prevOK(hd *Header) bool {
	t, ok := s.triples[hd.Item]
	if !ok {
		return true
	}
	return *hd.Prev == t.Blob
}

// AcceptChain accepts a chain of heads that extends the last accepted head (HD-2…HD-7, HD-11). Without an accepted head
// the chain must start at the vault's first head (seq 0). A head signed by a superseded identity must be anchored by
// a later head of the same account in the same chain whose account-log position is at or after the rotation (AN-1),
// else ErrAnchorPending. The blob of a change may be missing only for an item that the chain changes again later and
// whose last revision in the chain is a tombstone (HD-5a, a purged item). It returns every revision of the chain's
// changes that was opened and verified. The barriers of the vault log are checked also without new heads; a chain that
// contradicts one is ErrFork, one that ends before a named head ErrMissing, both as a BarrierError. On error the state
// is unchanged.
func (s *VaultState) AcceptChain(r *Reader, steps []Step, blobs BlobSource) ([]*Revision, error) {
	return s.accept(r, steps, blobs, true)
}

// AcceptPart is AcceptChain for the first part of a chain whose rest follows in another call, with another reader: the
// chain may still end before a head that a barrier names. The caller must call AcceptChain for the rest, also when it is
// empty, before it uses the state. A part without steps does nothing, whatever the reader.
func (s *VaultState) AcceptPart(r *Reader, steps []Step, blobs BlobSource) ([]*Revision, error) {
	if len(steps) == 0 {
		return nil, nil
	}
	return s.accept(r, steps, blobs, false)
}

func (s *VaultState) accept(r *Reader, steps []Step, blobs BlobSource, complete bool) ([]*Revision, error) {
	w, out, pending, err := s.walk(r, steps, blobs, complete)
	if err != nil {
		return nil, err
	}
	if len(pending) > 0 {
		return nil, ErrAnchorPending
	}
	*s = *w
	return out, nil
}

// Waiting is a head of a chain that waits for the anchor of its author (AN-1): the author's account and the head's
// seq.
type Waiting struct {
	Account ID
	Seq     uint64
}

// Waiting checks a chain as AcceptChain does and reports the heads for which AcceptChain would stop with
// ErrAnchorPending: every head of an account whose obligation is still open at the end of the chain, from the one that
// opened it, by seq. A chain that AcceptChain accepts has none; any other error is AcceptChain's. The state is never
// changed (a release of the authors, 03 AN-4, is decided on this list).
func (s *VaultState) Waiting(r *Reader, steps []Step, blobs BlobSource) ([]Waiting, error) {
	_, _, waiting, err := s.walk(r, steps, blobs, true)
	return waiting, err
}

// obligations are the open AN-1 obligations along a chain: per account the account-log position that an anchoring head
// must reach, and the heads that wait for one, by seq.
type obligations struct {
	need  map[ID]uint64
	heads []Waiting
}

// chainWalk is what the steps of one walk share.
type chainWalk struct {
	checks   chainChecks
	barriers []Barrier
	pending  obligations
	purged   map[ID]Triple
}

// walk verifies a chain on a copy of the state and returns the copy, the revisions and the heads that still wait. With
// complete the chain must reach every head that a barrier names (HD-11 c). That comes before the open obligations: the
// heads that are missing may hold the anchors.
func (s *VaultState) walk(r *Reader, steps []Step, blobs BlobSource, complete bool) (
	*VaultState, []*Revision, []Waiting, error) {
	w := s.clone()
	barriers, err := r.Authority.Barriers(s.vault)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := s.checkAccepted(barriers); err != nil {
		return nil, nil, nil, err
	}
	var out []*Revision
	checks := checkChain(r, s.vault, steps, blobs)
	c := &chainWalk{checks: checks, barriers: barriers, pending: obligations{need: map[ID]uint64{}},
		purged: purgedItems(checks, steps)}
	for i := range steps {
		revs, err := w.step(c, checks.heads[i], steps[i].Changes)
		if err != nil {
			return nil, nil, nil, err
		}
		out = append(out, revs...)
	}
	if complete {
		end, ok := w.Head()
		if err := checkComplete(barriers, end, ok, len(steps) == 0); err != nil {
			return nil, nil, nil, err
		}
	}
	return w, out, c.pending.heads, nil
}

// purgedItems returns, for every item that has a change without a blob in the chain, its last triple in the chain
// if that triple's blob opens as a tombstone (HD-5a). Other items are absent, so their missing blobs stay
// ErrMissing.
func purgedItems(checks chainChecks, steps []Step) map[ID]Triple {
	last := map[ID]Triple{}
	missing := map[ID]bool{}
	for i := range steps {
		for _, t := range steps[i].Changes {
			last[t.Item] = t
			if _, ok := checks.blobs[t.Blob]; !ok {
				missing[t.Item] = true
			}
		}
	}
	out := map[ID]Triple{}
	for item := range missing {
		if checks.isTombstone(last[item]) {
			out[item] = last[item]
		}
	}
	return out
}

// isTombstone reports whether the blob of t is present, has t's hash and opens as a tombstone.
func (c chainChecks) isTombstone(t Triple) bool {
	rev, err := c.revision(t.Blob)
	if err != nil {
		return false
	}
	return rev.IsTombstone()
}

// step verifies one head against the working state and applies it.
func (s *VaultState) step(c *chainWalk, head *headCheck, changes []Triple) ([]*Revision, error) {
	if err := s.link(c.barriers, head); err != nil {
		return nil, err
	}
	h := &head.head.Head
	c.pending.anchor(h.Seq, h.Author, head.identity)
	revs, err := s.applyChanges(c.checks, h, changes, c.purged)
	if err != nil {
		return nil, err
	}
	if err := s.finish(head.head); err != nil {
		return nil, err
	}
	return revs, nil
}

// link verifies a checked head as the successor of the working state, without its content: HD-2, HD-3 (the anchor is
// judged along the chain), HD-4, HD-6 and HD-11 a and b.
func (s *VaultState) link(barriers []Barrier, c *headCheck) error {
	if err := s.ownHead(c); err != nil {
		return err
	}
	sh := c.head
	if err := s.checkLink(sh); err != nil {
		return err
	}
	if err := s.checkOrder(&sh.Head); err != nil {
		return err
	}
	if c.err != nil {
		return c.err
	}
	return checkBarriers(barriers, sh.ref(), sh.Head.VaultLog.Seq, false)
}

// anchor applies AN-1 along a chain: a head by an account clears that account's obligation if its account-log
// position is at or after the rotation; a head by a superseded identity opens (or raises) an obligation. While it is
// open, every head of the account waits.
func (o *obligations) anchor(seq uint64, a Author, id Identity) {
	if a.Ref.Seq >= o.need[a.Account] { // also without an open obligation (need 0)
		delete(o.need, a.Account)
		o.heads = slices.DeleteFunc(o.heads, func(w Waiting) bool { return w.Account == a.Account })
	}
	if id.Superseded {
		o.need[a.Account] = max(o.need[a.Account], id.RotatedAt)
	}
	if _, open := o.need[a.Account]; open {
		o.heads = append(o.heads, Waiting{Account: a.Account, Seq: seq})
	}
}

// ownHead reports a head that did not decode or that belongs to another vault.
func (s *VaultState) ownHead(c *headCheck) error {
	if c.formErr != nil {
		return c.formErr
	}
	if c.head.Head.Vault != s.vault {
		return ErrIntegrity
	}
	return nil
}

// checkLink enforces HD-2: the head is the successor of the last accepted head.
func (s *VaultState) checkLink(sh *SignedHead) error {
	h := &sh.Head
	if s.head == nil {
		return firstLink(h)
	}
	if h.Seq < s.head.Seq {
		return ErrRollback
	}
	if h.Seq == s.head.Seq {
		return sameSeq(sh.HeadHash, s.headHash)
	}
	if h.Seq > s.head.Seq+1 {
		return ErrMissing
	}
	if *h.Prev != s.headHash {
		return ErrFork
	}
	return nil
}

// firstLink requires the first head of a vault when nothing has been accepted (HD-1); later heads need a snapshot.
func firstLink(h *Head) error {
	if h.Seq != 0 {
		return ErrMissing
	}
	return nil
}

// sameSeq classifies a head at the accepted position: the accepted head itself is not newer (rollback to the same
// state), another head is a fork.
func sameSeq(got, have Hash) error {
	if got == have {
		return ErrRollback
	}
	return ErrFork
}

// checkOrder enforces HD-4 (vault-log position never decreases) and HD-6 (per author, account-log position never
// decreases).
func (s *VaultState) checkOrder(h *Head) error {
	if h.VaultLog.Seq < s.logSeq() {
		return ErrRollback
	}
	if h.Author.Ref.Seq < s.authorSeq[h.Author.Account] {
		return ErrRollback
	}
	return nil
}

// record enforces IT-5 (ik_kid never reused within the vault) and stores the revision's triple.
func (s *VaultState) record(rev *Revision) error {
	if s.ikKids[rev.Header.IKKid] {
		return ErrIntegrity
	}
	s.ikKids[rev.Header.IKKid] = true
	s.set(rev.Triple())
	s.noteAuthor(rev.Header.Author)
	return nil
}

// noteAuthor raises the recorded account-log position of an author. An author at its genesis (seq 0) is recorded too:
// a snapshot names every author.
func (s *VaultState) noteAuthor(a Author) {
	s.authorSeq[a.Account] = max(s.authorSeq[a.Account], a.Ref.Seq)
}

// applyChanges enforces HD-5 for the changes of head h: each blob opens (IT-1…IT-6), carries its triple's item and
// revision, was written with the head's vault-log position and author, is a new item at rev 0 or the next revision
// of an existing item whose prev is the accepted blob hash (HI-1), and each item changes at most once. A change of
// a purged item without a blob is applied from its triple alone (HD-5a).
func (s *VaultState) applyChanges(checks chainChecks, h *Head, changes []Triple, purged map[ID]Triple) ([]*Revision, error) {
	if len(changes) > MaxItems {
		return nil, ErrIntegrity
	}
	changed := make(map[ID]bool, len(changes))
	revs := make([]*Revision, 0, len(changes))
	for _, c := range changes {
		if _, ok := checks.blobs[c.Blob]; !ok {
			if err := s.applyPurged(c, changed, purged); err != nil {
				return nil, err
			}
			continue
		}
		rev, err := checks.revision(c.Blob)
		if err != nil {
			return nil, err
		}
		if rev.Triple() != c {
			return nil, ErrIntegrity
		}
		if err := checkChange(&rev.Header, h, changed); err != nil {
			return nil, err
		}
		if rev.Header.Rev != s.nextRev(rev.Header.Item) {
			return nil, ErrIntegrity
		}
		if !s.prevOK(&rev.Header) {
			return nil, ErrIntegrity
		}
		if err := s.record(rev); err != nil {
			return nil, err
		}
		revs = append(revs, rev)
	}
	return revs, nil
}

// applyPurged applies a change whose blob is missing (HD-5a): allowed only below the item's last revision in the
// chain when that one is a tombstone, else ErrMissing. The triple must be the item's next revision; the flat hash
// of the head authenticates it (finish).
func (s *VaultState) applyPurged(c Triple, changed map[ID]bool, purged map[ID]Triple) error {
	last := purged[c.Item] // absent: rev 0, which no change is below
	if c.Rev >= last.Rev {
		return ErrMissing
	}
	if changed[c.Item] {
		return ErrIntegrity
	}
	changed[c.Item] = true
	if c.Rev != s.nextRev(c.Item) {
		return ErrIntegrity
	}
	s.set(c)
	return nil
}

// checkChange checks that a changed revision belongs to head h and that its item has not changed yet in h.
func checkChange(hd *Header, h *Head, changed map[ID]bool) error {
	if hd.VaultLog != h.VaultLog {
		return ErrIntegrity
	}
	if hd.Author != h.Author {
		return ErrIntegrity
	}
	if changed[hd.Item] {
		return ErrIntegrity
	}
	changed[hd.Item] = true
	return nil
}

// finish checks the item count and the flat hash (HD-7) and makes sh the accepted head.
func (s *VaultState) finish(sh *SignedHead) error {
	if len(s.triples) > MaxItems {
		return ErrIntegrity
	}
	s.sort()
	if hashSorted(s.sorted) != sh.Head.Items {
		return ErrIntegrity
	}
	s.advance(sh)
	return nil
}

// advance makes sh the last head.
func (s *VaultState) advance(sh *SignedHead) {
	s.head = &sh.Head
	s.headHash = sh.HeadHash
	s.noteAuthor(sh.Head.Author)
}

// AcceptSnapshot accepts a head without a predecessor, for a client that has no accepted head of this vault yet
// (fresh device; 07 §8 limits apply: the head may be old). Changes must list the blob hash of every triple. A head
// signed by a superseded identity cannot be anchored without the chain and is ErrAnchorPending (AN-1); blobs of
// earlier heads are not checked for staleness (their heads are not visible). It checks HD-1, HD-3, IT-1…IT-6 for every blob, that no blob was written against a later vault-log position than
// the head, that items and ik_kids are unique, and the flat hash (HD-7). A state that already holds a head is
// ErrInvalid. The barriers count for the head itself (HD-11); whether a head after a named one follows it cannot be
// seen without the chain. On error the state is unchanged.
func (s *VaultState) AcceptSnapshot(r *Reader, st Step, blobs BlobSource) ([]*Revision, error) {
	if s.head != nil {
		return nil, ErrInvalid
	}
	w := s.clone()
	checks := checkChain(r, s.vault, []Step{st}, blobs)
	head := checks.heads[0]
	if err := w.ownHead(head); err != nil {
		return nil, err
	}
	if head.err != nil {
		return nil, head.err
	}
	sh := head.head
	if err := w.checkSnapshot(r.Authority, sh); err != nil {
		return nil, err
	}
	if head.identity.Superseded {
		return nil, ErrAnchorPending
	}
	if len(st.Changes) > MaxItems {
		return nil, ErrIntegrity
	}
	revs := make([]*Revision, 0, len(st.Changes))
	for _, c := range st.Changes {
		rev, err := checks.revision(c.Blob)
		if err != nil {
			return nil, err
		}
		if rev.Triple() != c {
			return nil, ErrIntegrity
		}
		if err := w.checkSnapshotBlob(&rev.Header, &sh.Head); err != nil {
			return nil, err
		}
		if err := w.record(rev); err != nil {
			return nil, err
		}
		revs = append(revs, rev)
	}
	if err := w.finish(sh); err != nil {
		return nil, err
	}
	*s = *w
	return revs, nil
}

// checkSnapshot checks the barriers (HD-11) for the head of a snapshot, which is the end of the chain.
func (s *VaultState) checkSnapshot(a WriteAuthority, sh *SignedHead) error {
	barriers, err := a.Barriers(s.vault)
	if err != nil {
		return err
	}
	if err := checkBarriers(barriers, sh.ref(), sh.Head.VaultLog.Seq, false); err != nil {
		return err
	}
	return checkComplete(barriers, sh.ref(), true, false)
}

// checkSnapshotBlob checks that a snapshot blob is not newer than its head and names a new item.
func (s *VaultState) checkSnapshotBlob(hd *Header, h *Head) error {
	if hd.VaultLog.Seq > h.VaultLog.Seq {
		return ErrIntegrity
	}
	if _, dup := s.triples[hd.Item]; dup {
		return ErrIntegrity
	}
	return nil
}

// CheckBlobs verifies HD-7 against a local blob store: every triple of the accepted head has a blob (else
// ErrMissing) whose hash matches (else ErrIntegrity).
func (s *VaultState) CheckBlobs(blobs BlobSource) error { return s.CheckUnchanged(blobs, nil) }

// CheckUnchanged is CheckBlobs for the triples whose items steps do not change. A triple that the chain changes is
// verified through the chain instead (AcceptChain fetches and opens every change, or applies a purged one by
// HD-5a), so a revision the server dropped after a purge (TR-5) does not stop a client that accepted the older head
// and holds no blobs after a restart. A forged change in steps fails AcceptChain.
func (s *VaultState) CheckUnchanged(blobs BlobSource, steps []Step) error {
	changed := map[ID]bool{}
	for i := range steps {
		for _, t := range steps[i].Changes {
			changed[t.Item] = true
		}
	}
	for _, t := range s.Triples() {
		if changed[t.Item] {
			continue
		}
		b, ok := blobs.Blob(t.Blob)
		if !ok {
			return ErrMissing
		}
		if hash(b) != t.Blob {
			return ErrIntegrity
		}
	}
	return nil
}

// NextHead builds the signed head that commits changes on top of the accepted head (writer side). Every change
// must belong to this vault, carry vaultLog and author (HD-5), and be rev 0 of a new item or the next revision of
// an existing one with prev = the accepted blob hash (HI-1); vaultLog must not be older than the accepted head's (HD-4). The state is not modified: upload
// the blobs and the head, then pass the returned step to AcceptChain.
func (s *VaultState) NextHead(identity *crypto.AuthorityKeys, vaultLog LogRef, author Author, changes []*Sealed) (*Step, error) {
	if vaultLog.Seq < s.logSeq() {
		return nil, ErrInvalid
	}
	w := s.clone()
	triples := make([]Triple, 0, len(changes))
	changed := make(map[ID]bool, len(changes))
	for _, c := range changes {
		if err := w.addOwn(c, vaultLog, author, changed); err != nil {
			return nil, err
		}
		triples = append(triples, c.Triple())
	}
	if len(w.triples) > MaxItems {
		return nil, ErrInvalid
	}
	w.sort()
	head := Head{V: formatVersion, Vault: s.vault, VaultLog: vaultLog, Author: author, Items: hashSorted(w.sorted)}
	if s.head != nil {
		prev := s.headHash
		head.Seq = s.head.Seq + 1
		head.Prev = &prev
	}
	sig := must(identity.Sign(labelHead, must(cbor.Marshal(head))))
	return &Step{Head: must(cbor.Marshal(signedHeadWire{Head: head, Sig: toSigWire(sig)})), Changes: triples}, nil
}

// addOwn applies one of the writer's own sealed revisions to the working state.
func (s *VaultState) addOwn(c *Sealed, vaultLog LogRef, author Author, changed map[ID]bool) error {
	hd := &c.Header
	if hd.Vault != s.vault {
		return ErrInvalid
	}
	if changed[hd.Item] {
		return ErrInvalid
	}
	changed[hd.Item] = true
	if hd.VaultLog != vaultLog {
		return ErrInvalid
	}
	if hd.Author != author {
		return ErrInvalid
	}
	if hd.Rev != s.nextRev(hd.Item) {
		return ErrInvalid
	}
	if !s.prevOK(hd) {
		return ErrInvalid
	}
	s.set(c.Triple())
	return nil
}
