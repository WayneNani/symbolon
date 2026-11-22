package items

import (
	"bytes"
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

// Step is one head of a chain as served by the server: the signed head and the blob hashes of the triples that are
// new or changed relative to its predecessor. For a snapshot (AcceptSnapshot) Changes lists every triple.
type Step struct {
	Head    []byte
	Changes []Hash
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
	ikKids    map[ID]bool
	authorSeq map[ID]uint64
}

// NewVaultState returns the empty state of vault (no head accepted).
func NewVaultState(vault ID) *VaultState {
	return &VaultState{vault: vault, triples: map[ID]Triple{}, ikKids: map[ID]bool{}, authorSeq: map[ID]uint64{}}
}

func (s *VaultState) clone() *VaultState {
	return &VaultState{vault: s.vault, head: s.head, headHash: s.headHash, triples: maps.Clone(s.triples),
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
func (s *VaultState) Triples() []Triple {
	out := slices.Collect(maps.Values(s.triples))
	slices.SortFunc(out, func(a, b Triple) int { return bytes.Compare(a.Item[:], b.Item[:]) })
	return out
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

// AcceptChain accepts a chain of heads that extends the last accepted head (HD-2…HD-7). Without an accepted head
// the chain must start at the vault's first head (seq 0). A head signed by a superseded identity must be anchored by
// a later head of the same account in the same chain whose account-log position is at or after the rotation (AN-1),
// else ErrAnchorPending. It returns every revision of the chain's changes, opened and verified. On error the state
// is unchanged.
func (s *VaultState) AcceptChain(r *Reader, steps []Step, blobs BlobSource) ([]*Revision, error) {
	w := s.clone()
	var out []*Revision
	pending := map[ID]uint64{}
	for i := range steps {
		revs, err := w.step(r, &steps[i], blobs, pending)
		if err != nil {
			return nil, err
		}
		out = append(out, revs...)
	}
	if len(pending) > 0 {
		return nil, ErrAnchorPending
	}
	*s = *w
	return out, nil
}

// step verifies one head against the working state and applies it.
func (s *VaultState) step(r *Reader, st *Step, blobs BlobSource, pending map[ID]uint64) ([]*Revision, error) {
	sh, err := s.decodeHead(st.Head)
	if err != nil {
		return nil, err
	}
	h := &sh.Head
	if err := s.checkLink(sh); err != nil {
		return nil, err
	}
	if err := s.checkOrder(h); err != nil {
		return nil, err
	}
	identity, err := sh.verify(r.Authority)
	if err != nil {
		return nil, err
	}
	anchor(pending, h.Author, identity)
	revs, err := s.applyChanges(r, h, st.Changes, blobs)
	if err != nil {
		return nil, err
	}
	if err := s.finish(sh); err != nil {
		return nil, err
	}
	return revs, nil
}

// anchor applies AN-1 along a chain: a head by an account clears that account's obligation if its account-log
// position is at or after the rotation; a head by a superseded identity opens (or raises) an obligation.
func anchor(pending map[ID]uint64, a Author, id Identity) {
	need, open := pending[a.Account]
	if open {
		clearIfAnchored(pending, a, need)
	}
	if id.Superseded {
		pending[a.Account] = max(pending[a.Account], id.RotatedAt)
	}
}

// clearIfAnchored removes the obligation of a.Account if a.Ref.Seq reaches need.
func clearIfAnchored(pending map[ID]uint64, a Author, need uint64) {
	if a.Ref.Seq >= need {
		delete(pending, a.Account)
	}
}

// decodeHead decodes a signed head and checks that it belongs to this vault.
func (s *VaultState) decodeHead(b []byte) (*SignedHead, error) {
	sh, err := DecodeSignedHead(b)
	if err != nil {
		return nil, err
	}
	if sh.Head.Vault != s.vault {
		return nil, ErrIntegrity
	}
	return sh, nil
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

// fetch returns the blob for hash c, re-hashes it and opens it.
func (s *VaultState) fetch(r *Reader, c Hash, blobs BlobSource) (*Revision, error) {
	b, ok := blobs.Blob(c)
	if !ok {
		return nil, ErrMissing
	}
	if hash(b) != c {
		return nil, ErrIntegrity
	}
	return r.Open(s.vault, b)
}

// record enforces IT-5 (ik_kid never reused within the vault) and stores the revision's triple.
func (s *VaultState) record(rev *Revision) error {
	if s.ikKids[rev.Header.IKKid] {
		return ErrIntegrity
	}
	s.ikKids[rev.Header.IKKid] = true
	s.triples[rev.Header.Item] = rev.Triple()
	s.noteAuthor(rev.Header.Author)
	return nil
}

// noteAuthor raises the recorded account-log position of an author.
func (s *VaultState) noteAuthor(a Author) {
	if a.Ref.Seq > s.authorSeq[a.Account] {
		s.authorSeq[a.Account] = a.Ref.Seq
	}
}

// applyChanges enforces HD-5 for the changes of head h: each blob opens (IT-1…IT-6), was written with the head's
// vault-log position and author, is a new item at rev 0 or the next revision of an existing item, and each item
// changes at most once.
func (s *VaultState) applyChanges(r *Reader, h *Head, changes []Hash, blobs BlobSource) ([]*Revision, error) {
	if len(changes) > MaxItems {
		return nil, ErrIntegrity
	}
	changed := make(map[ID]bool, len(changes))
	revs := make([]*Revision, 0, len(changes))
	for _, c := range changes {
		rev, err := s.fetch(r, c, blobs)
		if err != nil {
			return nil, err
		}
		if err := checkChange(&rev.Header, h, changed); err != nil {
			return nil, err
		}
		if rev.Header.Rev != s.nextRev(rev.Header.Item) {
			return nil, ErrIntegrity
		}
		if err := s.record(rev); err != nil {
			return nil, err
		}
		revs = append(revs, rev)
	}
	return revs, nil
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
	if ItemsHash(s.Triples()) != sh.Head.Items {
		return ErrIntegrity
	}
	s.head = &sh.Head
	s.headHash = sh.HeadHash
	s.noteAuthor(sh.Head.Author)
	return nil
}

// AcceptSnapshot accepts a head without a predecessor, for a client that has no accepted head of this vault yet
// (fresh device; 07 §8 limits apply: the head may be old). Changes must list the blob hash of every triple. A head
// signed by a superseded identity cannot be anchored without the chain and is ErrAnchorPending (AN-1); blobs of
// earlier heads are not checked for staleness (their heads are not visible). It checks HD-1, HD-3, IT-1…IT-6 for every blob, that no blob was written against a later vault-log position than
// the head, that items and ik_kids are unique, and the flat hash (HD-7). A state that already holds a head is
// ErrInvalid. On error the state is unchanged.
func (s *VaultState) AcceptSnapshot(r *Reader, st Step, blobs BlobSource) ([]*Revision, error) {
	if s.head != nil {
		return nil, ErrInvalid
	}
	w := s.clone()
	sh, err := w.decodeHead(st.Head)
	if err != nil {
		return nil, err
	}
	identity, err := sh.verify(r.Authority)
	if err != nil {
		return nil, err
	}
	if identity.Superseded {
		return nil, ErrAnchorPending
	}
	if len(st.Changes) > MaxItems {
		return nil, ErrIntegrity
	}
	revs := make([]*Revision, 0, len(st.Changes))
	for _, c := range st.Changes {
		rev, err := w.fetch(r, c, blobs)
		if err != nil {
			return nil, err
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
func (s *VaultState) CheckBlobs(blobs BlobSource) error {
	for _, t := range s.Triples() {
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
// an existing one; vaultLog must not be older than the accepted head's (HD-4). The state is not modified: upload
// the blobs and the head, then pass the returned step to AcceptChain.
func (s *VaultState) NextHead(identity *crypto.AuthorityKeys, vaultLog LogRef, author Author, changes []*Sealed) (*Step, error) {
	if vaultLog.Seq < s.logSeq() {
		return nil, ErrInvalid
	}
	w := s.clone()
	hashes := make([]Hash, 0, len(changes))
	changed := make(map[ID]bool, len(changes))
	for _, c := range changes {
		if err := w.addOwn(c, vaultLog, author, changed); err != nil {
			return nil, err
		}
		hashes = append(hashes, c.Hash)
	}
	if len(w.triples) > MaxItems {
		return nil, ErrInvalid
	}
	head := Head{V: formatVersion, Vault: s.vault, VaultLog: vaultLog, Author: author, Items: ItemsHash(w.Triples())}
	if s.head != nil {
		prev := s.headHash
		head.Seq = s.head.Seq + 1
		head.Prev = &prev
	}
	sig := must(identity.Sign(labelHead, must(cbor.Marshal(head))))
	return &Step{Head: must(cbor.Marshal(signedHeadWire{Head: head, Sig: toSigWire(sig)})), Changes: hashes}, nil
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
	s.triples[hd.Item] = c.Triple()
	return nil
}
