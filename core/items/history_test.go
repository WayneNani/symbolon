package items

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// historyFixture is an item with revisions 0…3 by A (revision 3 at log2), all opened.
type historyFixture struct {
	*fixture
	item  ID
	seals []*Sealed
	revs  []*Revision
	blobs BlobMap
}

func newHistory(t *testing.T) *historyFixture {
	t.Helper()
	f := newFixture(t)
	h := &historyFixture{fixture: f, item: ID{0x31}, blobs: BlobMap{}}
	for i := range uint64(4) {
		log := f.log1
		if i == 3 {
			log = f.log2
		}
		s := f.sealAs(t, h.item, i, login("v"+string(rune('0'+i))), f.idA, f.authorA, log, 0)
		r, err := openBlob(f.reader, f.vault, s.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		h.seals, h.revs = append(h.seals, s), append(h.revs, r)
		h.blobs[s.Hash] = s.Bytes
	}
	return h
}

func TestHistory(t *testing.T) { // HI-2, HI-3
	h := newHistory(t)
	cur := h.revs[3]
	for _, tc := range []struct {
		depth int
		want  []uint64
	}{{0, nil}, {1, []uint64{2}}, {2, []uint64{2, 1}}, {3, []uint64{2, 1, 0}}, {10, []uint64{2, 1, 0}}} {
		got, err := h.reader.History(cur, tc.depth, h.blobs)
		if err != nil {
			t.Fatalf("depth %d: %v", tc.depth, err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("depth %d: %d revisions", tc.depth, len(got))
		}
		for i, r := range got {
			if r.Header.Rev != tc.want[i] || r.Hash != h.seals[tc.want[i]].Hash {
				t.Fatalf("depth %d: revision %d is %d", tc.depth, i, r.Header.Rev)
			}
		}
	}
	// A negative depth is no history.
	if got, err := h.reader.History(cur, -1, h.blobs); err != nil || len(got) != 0 {
		t.Fatalf("negative depth: %d, %v", len(got), err)
	}
	// Revision 0 has no history.
	if got, err := h.reader.History(h.revs[0], HistoryDepth, h.blobs); err != nil || len(got) != 0 {
		t.Fatalf("rev 0: %d, %v", len(got), err)
	}
}

func TestHistoryEndsAtTombstone(t *testing.T) { // HI-2, IT-7
	h := newHistory(t)
	// A writer that ignores IT-7: revision 4 is a tombstone, revision 5 is live again. The server still has everything.
	var next *Revision
	for i, p := range []*Plain{{Type: TypeTombstone}, login("again")} {
		prev := h.revs[3].Hash
		if next != nil {
			prev = next.Hash
		}
		s, err := Seal(NewRevisionKey(h.vault, h.item, 4+uint64(i), &prev), h.keys[0], h.idA,
			SealParams{VaultLog: h.log2, Author: h.authorA}, p)
		if err != nil {
			t.Fatal(err)
		}
		h.blobs[s.Hash] = s.Bytes
		if next, err = openBlob(h.reader, h.vault, s.Bytes); err != nil {
			t.Fatal(err)
		}
	}
	got, err := h.reader.History(next, HistoryDepth, h.blobs)
	if err != nil || len(got) != 1 || !got[0].IsTombstone() {
		t.Fatalf("live again: %d revisions, %v", len(got), err)
	}
	if got, err := h.reader.History(got[0], HistoryDepth, h.blobs); err != nil || len(got) != 0 {
		t.Fatalf("tombstone: %d revisions, %v", len(got), err)
	}
	first, err := openBlob(h.reader, h.vault, h.seal(t, ID{0x35}, 0, &Plain{Type: TypeTombstone}).Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := first.Predecessor(); ok {
		t.Fatal("a tombstone at revision 0 has a predecessor")
	}
}

func TestOpenNamedRevision(t *testing.T) { // a reader opens only what a head or a successor names
	h := newHistory(t)
	good := h.seals[1].Triple()
	if r, err := h.reader.Open(h.vault, good, h.seals[1].Bytes); err != nil || r.Triple() != good {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Triple){
		"item": func(t *Triple) { t.Item = ID{0x32} },
		"rev":  func(t *Triple) { t.Rev = 2 },
		"blob": func(t *Triple) { t.Blob = h.seals[2].Hash },
	} {
		named := good
		mod(&named)
		if r, err := h.reader.Open(h.vault, named, h.seals[1].Bytes); r != nil || !errors.Is(err, ErrIntegrity) {
			t.Errorf("another %s: %v", name, err)
		}
	}
	garbage := []byte{0xff} // a writer can name any bytes
	if r, err := h.reader.Open(h.vault, Triple{Item: good.Item, Rev: good.Rev, Blob: hash(garbage)}, garbage); r != nil || !errors.Is(err, ErrIntegrity) {
		t.Errorf("named garbage: %v", err)
	}
}

func TestHistoryAttacks(t *testing.T) { // HI-2, HI-4, 04 §7 T1, T6
	// Each case serves a manipulated predecessor of revision 3 (the blob under its prev hash) and expects the error
	// and the number of revisions verified before it.
	for name, tc := range map[string]struct {
		setup func(t *testing.T, h *historyFixture) (*Revision, BlobSource)
		want  []error
		n     int
	}{
		"T1/withheld": {func(t *testing.T, h *historyFixture) (*Revision, BlobSource) {
			delete(h.blobs, h.seals[1].Hash)
			return h.revs[3], h.blobs
		}, []error{ErrMissing}, 1},
		"T6/other-bytes-under-hash": {func(t *testing.T, h *historyFixture) (*Revision, BlobSource) {
			h.blobs[h.seals[2].Hash] = h.seals[1].Bytes
			return h.revs[3], h.blobs
		}, []error{ErrIntegrity}, 0},
		"T6/race-loser": {func(t *testing.T, h *historyFixture) (*Revision, BlobSource) {
			// A validly signed revision 2 on the same revision 1, served in place of the one revision 3 names.
			loser := h.sealAs(t, h.item, 2, login("loser"), h.idA, h.authorA, h.log1, 0)
			return h.revs[3], lying{h.blobs, h.seals[2].Hash, loser.Bytes}
		}, []error{ErrIntegrity}, 0},
		"does-not-open": {func(t *testing.T, h *historyFixture) (*Revision, BlobSource) {
			bad := mutateBlob(t, h.seals[2].Bytes, func(w *blobWire) { w.Body[90] ^= 1 })
			h.blobs[hash(bad)] = bad
			return h.withPrev(t, hash(bad)), h.blobs
		}, []error{ErrIntegrity, crypto.ErrSignature}, 0},
		"T6/other-item": {func(t *testing.T, h *historyFixture) (*Revision, BlobSource) {
			// A revision whose prev names a revision 2 of another item.
			other := h.sealAs(t, ID{0x77}, 2, login("x"), h.idA, h.authorA, h.log1, 0)
			h.blobs[other.Hash] = other.Bytes
			return h.withPrev(t, other.Hash), h.blobs
		}, []error{ErrIntegrity}, 0},
		"T6/reordered": {func(t *testing.T, h *historyFixture) (*Revision, BlobSource) {
			// Revision 1 served as the predecessor of revision 3.
			return h.revs[3], lying{h.blobs, h.seals[2].Hash, h.seals[1].Bytes}
		}, []error{ErrIntegrity}, 0},
		"HD-4/later-log": {func(t *testing.T, h *historyFixture) (*Revision, BlobSource) {
			// A revision 4 at log1 whose predecessor (revision 3) was written at the later log2.
			s := h.sealAs(t, h.item, 4, login("v4"), h.idA, h.authorA, h.log1, 0)
			r, err := openBlob(h.reader, h.vault, s.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			return r, h.blobs
		}, []error{ErrIntegrity}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHistory(t)
			cur, blobs := tc.setup(t, h)
			got, err := h.reader.History(cur, HistoryDepth, blobs)
			if !errorsIs(err, tc.want...) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if len(got) != tc.n {
				t.Fatalf("%d revisions before the failure, want %d", len(got), tc.n)
			}
		})
	}
}

// withPrev seals and opens a revision 3 of the item at log2 whose prev is p.
func (h *historyFixture) withPrev(t *testing.T, p Hash) *Revision {
	t.Helper()
	s, err := Seal(NewRevisionKey(h.vault, h.item, 3, &p), h.keys[0], h.idA,
		SealParams{VaultLog: h.log2, Author: h.authorA}, login("v3"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := openBlob(h.reader, h.vault, s.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// lying serves other under hash h and everything else from m.
type lying struct {
	m     BlobMap
	h     Hash
	other []byte
}

func (l lying) Blob(h Hash) ([]byte, bool) {
	if h == l.h {
		return l.other, true
	}
	return l.m.Blob(h)
}

func TestHistoryRevisionNumber(t *testing.T) { // HI-2: the predecessor must be revision rev − 1
	h := newHistory(t)
	// Revision 3 whose prev names revision 1 (a writer that skipped a number; the head chain would refuse it).
	k := NewRevisionKey(h.vault, h.item, 3, &h.seals[1].Hash)
	s, err := Seal(k, h.keys[0], h.idA, SealParams{VaultLog: h.log2, Author: h.authorA}, login("skip"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := openBlob(h.reader, h.vault, s.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.reader.History(r, HistoryDepth, h.blobs); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("skipped number: %v", err)
	}
	// The same log position as the successor is fine (HD-4 allows equality).
	if got, err := h.reader.History(h.revs[2], 1, h.blobs); err != nil || len(got) != 1 {
		t.Fatalf("equal log: %v", err)
	}
}

func TestPrevChain(t *testing.T) { // HI-1
	f := newFixture(t)
	item := ID{0x41}
	for name, k := range map[string]*RevisionKey{
		"rev0-with-prev":    NewRevisionKey(f.vault, item, 0, &Hash{1}),
		"rev1-without-prev": NewRevisionKey(f.vault, item, 1, nil),
	} {
		if _, err := Seal(k, f.keys[0], f.idA, SealParams{VaultLog: f.log1, Author: f.authorA}, login("x")); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if k.used {
			t.Errorf("%s: key consumed", name)
		}
	}
	// NewRevisionKey copies prev.
	p := Hash{2}
	k := NewRevisionKey(f.vault, item, 1, &p)
	p[0] = 3
	if *k.prev != (Hash{2}) || k.Rev() != 1 || k.Item() != item {
		t.Fatal("prev not copied")
	}
	// DecodeHeader checks the prev shape.
	s := f.seal(t, item, 0, login("x"))
	w := decodeWire(t, s.Bytes)
	w.Header.Rev = 1
	if _, err := DecodeHeader(encode(t, w.Header)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("header rev 1 without prev: %v", err)
	}
}

func TestNextRevisionKey(t *testing.T) { // HI-1 (writer side)
	c := newChain(t)
	k := c.state.NextRevisionKey(c.item)
	if k.rev != 1 || k.prev == nil || *k.prev != c.g.Hash || k.vault != c.vault || k.item != c.item {
		t.Fatalf("existing item: %+v", k)
	}
	n := c.state.NextRevisionKey(ID{0x55})
	if n.rev != 0 || n.prev != nil || n.item != (ID{0x55}) {
		t.Fatalf("new item: %+v", n)
	}
	s, err := Seal(k, c.keys[0], c.idA, SealParams{VaultLog: c.log1, Author: c.authorA}, login("v1"))
	if err != nil {
		t.Fatal(err)
	}
	c.accept(t, c.next(t, c.idA, c.log1, c.authorA, s))
	if tr, _ := c.state.Lookup(c.item); tr.Rev != 1 {
		t.Fatal("not accepted")
	}
}

func TestPrevRules(t *testing.T) { // HI-1 in HD-5 (reader) and NextHead (writer)
	c := newChain(t)
	// A revision 1 linked to another blob than the accepted revision 0 (a fork of the item).
	k := NewRevisionKey(c.vault, c.item, 1, &Hash{0x99})
	s, err := Seal(k, c.keys[0], c.idA, SealParams{VaultLog: c.log1, Author: c.authorA}, login("fork"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.state.NextHead(c.idA, c.log1, c.authorA, []*Sealed{s}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("writer: %v", err)
	}
	st := c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
	if _, err := c.state.AcceptChain(c.reader, []Step{st}, c.blobs); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("reader: %v", err)
	}
	// The record's triple must name the blob's item and revision.
	good := c.seal(t, c.item, 1, login("v1"))
	st = c.next(t, c.idA, c.log1, c.authorA, good)
	st.Changes[0].Rev = 7
	if _, err := c.state.AcceptChain(c.reader, []Step{st}, c.blobs); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("wrong triple: %v", err)
	}
}

// purgeChain returns a chain fixture whose item has revision 1 (trashed) and revision 2 (tombstone) on top of the
// accepted genesis, as two steps, with the blob of revision 1 dropped (TR-5).
func purgeChain(t *testing.T) (*chainFixture, []Step, *Sealed, *Sealed) {
	t.Helper()
	c := newChain(t)
	trashed := login("v0")
	trashed.Trashed = 1000
	r1 := c.seal(t, c.item, 1, trashed)
	s1 := c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{r1}, r1)
	tomb := c.seal(t, c.item, 2, &Plain{Type: TypeTombstone})
	m := map[ID]Triple{c.item: tomb.Triple()}
	h := c.successor()
	h.Seq, h.Items = h.Seq+1, ItemsHash([]Triple{m[c.item]})
	w1 := decodeHeadWire(t, s1.Head)
	prev := w1.Head.Hash()
	h.Prev = &prev
	c.blobs[tomb.Hash] = tomb.Bytes
	s2 := Step{Head: signHead(t, c.idA, h), Changes: []Triple{tomb.Triple()}}
	delete(c.blobs, r1.Hash)
	return c, []Step{s1, s2}, r1, tomb
}

func TestPurgedChain(t *testing.T) { // HD-5a
	c, steps, _, tomb := purgeChain(t)
	revs, err := c.state.AcceptChain(c.reader, steps, c.blobs)
	if err != nil {
		t.Fatal(err)
	}
	if len(revs) != 1 || revs[0].Hash != tomb.Hash {
		t.Fatalf("revisions %d", len(revs))
	}
	if tr, _ := c.state.Lookup(c.item); tr != tomb.Triple() {
		t.Fatal("tombstone not accepted")
	}
}

func TestPurgedChainRules(t *testing.T) { // HD-5a: every other missing blob stays ErrMissing
	for name, tc := range map[string]struct {
		mod  func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step
		want error
	}{
		"last-not-tombstone": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			// Revision 2 is live: the dropped revision 1 is withheld, not purged.
			live := c.sealAs(t, c.item, 2, login("v2"), c.idA, c.authorA, c.log1, 0)
			return twoSteps(t, c, steps[0], live)
		}, ErrMissing},
		"tombstone-missing": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			delete(c.blobs, tomb.Hash)
			return steps
		}, ErrMissing},
		"tombstone-does-not-open": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			bad := mutateBlob(t, tomb.Bytes, func(w *blobWire) { w.Body[90] ^= 1 })
			c.blobs[tomb.Hash] = bad
			return steps
		}, ErrMissing},
		"tombstone-unsupported": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			// The last revision opens but its plaintext is outside the schema (a tombstone with a title).
			odd := c.sealPlainBytes(t, c.item, 2, encode(t, map[string]any{"type": TypeTombstone, "title": "x"}))
			return twoSteps(t, c, steps[0], odd)
		}, ErrMissing},
		"missing-same-number": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			// The first record names a missing revision with the tombstone's number.
			steps[0].Changes[0] = Triple{Item: c.item, Rev: 2, Blob: Hash{0x42}}
			return steps
		}, ErrMissing},
		"wrong-number": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			steps[0].Changes[0].Rev = 0
			return steps
		}, ErrIntegrity},
		"item-twice": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			steps[0].Changes = append(steps[0].Changes, steps[0].Changes[0])
			return steps
		}, ErrIntegrity},
		"forged-triple": {func(t *testing.T, c *chainFixture, steps []Step, r1, tomb *Sealed) []Step {
			// The missing revision's triple is authenticated by the flat hash of its head (HD-7).
			steps[0].Changes[0].Blob = Hash{0x43}
			return steps
		}, ErrIntegrity},
	} {
		t.Run(name, func(t *testing.T) {
			c, steps, r1, tomb := purgeChain(t)
			before := c.state.Triples()
			_, err := c.state.AcceptChain(c.reader, tc.mod(t, c, steps, r1, tomb), c.blobs)
			if !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if after := c.state.Triples(); len(after) != len(before) || after[0] != before[0] {
				t.Fatal("state changed")
			}
		})
	}
}

// twoSteps returns s1 and a correctly linked second step that changes the item to last.
func twoSteps(t *testing.T, c *chainFixture, s1 Step, last *Sealed) []Step {
	t.Helper()
	h := c.successor()
	h.Seq, h.Items = h.Seq+1, ItemsHash([]Triple{last.Triple()})
	w1 := decodeHeadWire(t, s1.Head)
	prev := w1.Head.Hash()
	h.Prev = &prev
	c.blobs[last.Hash] = last.Bytes
	return []Step{s1, {Head: signHead(t, c.idA, h), Changes: []Triple{last.Triple()}}}
}

// sealPlainBytes seals an arbitrary padded plaintext as revision rev of item by A at log1 (a writer outside the
// schema).
func (f *fixture) sealPlainBytes(t testing.TB, item ID, rev uint64, plain []byte) *Sealed {
	t.Helper()
	padded, err := Pad(plain)
	if err != nil {
		t.Fatal(err)
	}
	k := NewRevisionKey(f.vault, item, rev, f.prev(item, rev))
	h := Header{V: 1, Vault: f.vault, Item: item, Rev: rev, Prev: k.prev, IKKid: k.kid, VaultLog: f.log1, Author: f.authorA}
	wrapped, err := crypto.Wrap(f.keys[0], labelIK, h.ikAD(), k.ik)
	if err != nil {
		t.Fatal(err)
	}
	body, err := crypto.CAEADSeal(k.ik, labelItem, encode(t, h), padded)
	if err != nil {
		t.Fatal(err)
	}
	b := &Blob{Header: h, wrappedIK: wrapped, body: body}
	sig, err := f.idA.Sign(labelItem, b.signedMessage())
	if err != nil {
		t.Fatal(err)
	}
	out := encode(t, blobWire{Header: h, WrappedIK: wrapped, Body: body, Sig: toSigWire(sig)})
	return &Sealed{Header: h, Hash: hash(out), Bytes: out}
}

func TestOpenAttachment(t *testing.T) { // AT-10
	f := newFixture(t)
	data := bytes.Repeat([]byte{7}, ChunkSize+10)
	rev, ref, chunks := f.attachment(t, data)
	fetch := func(i uint64) ([]byte, error) { return chunks[i], nil }
	var out bytes.Buffer
	if err := rev.OpenAttachment(ref, fetch, &out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("round trip: %v", err)
	}
	errServer := errors.New("not served")
	for name, tc := range map[string]struct {
		fetch func(uint64) ([]byte, error)
		w     *failingWriter
		want  error
		wrote int
	}{
		"T1/second-withheld": {func(i uint64) ([]byte, error) {
			if i == 1 {
				return nil, errServer
			}
			return chunks[i], nil
		}, &failingWriter{}, errServer, ChunkSize},
		"T3/reordered": {func(i uint64) ([]byte, error) { return chunks[1-i], nil }, &failingWriter{}, ErrIntegrity, 0},
		"writer":       {fetch, &failingWriter{fail: true}, errWrite, 0},
	} {
		err := rev.OpenAttachment(ref, tc.fetch, tc.w)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if tc.w.n != tc.wrote {
			t.Errorf("%s: wrote %d", name, tc.w.n)
		}
	}
}

var errWrite = errors.New("disk full")

type failingWriter struct {
	fail bool
	n    int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.fail {
		return 0, errWrite
	}
	w.n += len(p)
	return len(p), nil
}

func TestCarryAttachments(t *testing.T) { // AT-4
	f := newFixture(t)
	rev0, ref0, chunks := f.attachment(t, []byte("hello"))
	k := NewRevisionKey(f.vault, rev0.Header.Item, 1, &rev0.Hash)
	refs, err := k.CarryAttachments(rev0, []AttachmentRef{*ref0})
	if err != nil || len(refs) != 1 {
		t.Fatal(err)
	}
	s, err := Seal(k, f.keys[0], f.idA, SealParams{VaultLog: f.log1, Author: f.authorA},
		&Plain{Type: TypeFile, Attachments: refs})
	if err != nil {
		t.Fatal(err)
	}
	rev1, err := openBlob(f.reader, f.vault, s.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := rev1.OpenAttachment(&refs[0], func(i uint64) ([]byte, error) { return chunks[i], nil }, &out); err != nil || out.String() != "hello" {
		t.Fatalf("carried: %v", err)
	}
	if got, err := k.CarryAttachments(rev0, []AttachmentRef{*ref0}); !errors.Is(err, ErrInvalid) || got != nil {
		t.Fatal("used key carries")
	}
	_, ref2, _ := f.attachment(t, []byte("x"))
	k2 := NewRevisionKey(f.vault, rev0.Header.Item, 1, &rev0.Hash)
	if got, err := k2.CarryAttachments(rev0, []AttachmentRef{*ref0, *ref2}); !errors.Is(err, ErrInvalid) || got != nil {
		t.Fatalf("foreign ref: %v", err)
	}
}

func TestCheckUnchanged(t *testing.T) { // HD-7 with HD-5a after a restart
	c := newChain(t)
	r1 := c.seal(t, c.item, 1, login("v1"))
	st := c.next(t, c.idA, c.log1, c.authorA, r1)
	held := BlobMap{r1.Hash: r1.Bytes} // revision 0 was dropped after a purge
	if err := c.state.CheckBlobs(held); !errors.Is(err, ErrMissing) {
		t.Fatalf("CheckBlobs: %v", err)
	}
	if err := c.state.CheckUnchanged(held, []Step{st}); err != nil {
		t.Fatalf("superseded triple: %v", err)
	}
	if err := c.state.CheckUnchanged(held, []Step{{Head: st.Head}}); !errors.Is(err, ErrMissing) {
		t.Fatalf("unchanged triple: %v", err)
	}
	if err := c.state.CheckUnchanged(BlobMap{c.g.Hash: r1.Bytes}, nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("substituted blob: %v", err)
	}
}

// signedChain builds steps over the accepted state of c whose heads commit exactly the given change triples (a
// writer that commits what it likes), linked to the accepted head.
func signedChain(t *testing.T, c *chainFixture, changes ...[]Triple) []Step {
	t.Helper()
	m := maps.Clone(c.state.triples)
	ref, _ := c.state.Head()
	prev, seq := ref.Hash, ref.Seq
	out := make([]Step, 0, len(changes))
	for _, ch := range changes {
		for _, tr := range ch {
			m[tr.Item] = tr
		}
		p := prev
		h := Head{V: 1, Vault: c.vault, Seq: seq + 1, Prev: &p, VaultLog: c.log1, Author: c.authorA,
			Items: ItemsHash(slices.Collect(maps.Values(m)))}
		out = append(out, Step{Head: signHead(t, c.idA, h), Changes: ch})
		prev, seq = h.Hash(), seq+1
	}
	return out
}

// sealWithPrev seals revision rev of the chain's item with an explicit prev and registers its blob.
func (c *chainFixture) sealWithPrev(t *testing.T, rev uint64, prev Hash, p *Plain) *Sealed {
	t.Helper()
	s, err := Seal(NewRevisionKey(c.vault, c.item, rev, &prev), c.keys[0], c.idA,
		SealParams{VaultLog: c.log1, Author: c.authorA}, p)
	if err != nil {
		t.Fatal(err)
	}
	c.blobs[s.Hash] = s.Bytes
	return s
}

// TestChainCheckOrder: each check of applyChanges and applyPurged is the only one that catches its attack; the
// heads commit the manipulated triples, so the flat hash does not help (HD-5, HD-5a, HI-1).
func TestChainCheckOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		steps func(t *testing.T, c *chainFixture) []Step
		want  error
	}{
		"HD-5/skipped-number-linked": {func(t *testing.T, c *chainFixture) []Step {
			// Revision 2 directly on revision 0, prev correct.
			s := c.sealWithPrev(t, 2, c.g.Hash, login("v2"))
			return signedChain(t, c, []Triple{s.Triple()})
		}, ErrIntegrity},
		"SY-5/triple-of-another-number": {func(t *testing.T, c *chainFixture) []Step {
			// The head commits no change, the record lists a real blob under another revision number.
			s := c.seal(t, c.item, 1, login("v1"))
			c.blobs[s.Hash] = s.Bytes
			st := signedChain(t, c, nil)
			st[0].Changes = []Triple{{Item: c.item, Rev: 7, Blob: s.Hash}}
			return st
		}, ErrIntegrity},
		"HI-1/wrong-prev-uncommitted": {func(t *testing.T, c *chainFixture) []Step {
			s := c.sealWithPrev(t, 1, Hash{0x77}, login("v1"))
			st := signedChain(t, c, nil)
			st[0].Changes = []Triple{s.Triple()}
			return st
		}, ErrIntegrity},
		"HD-5a/purged-number-too-low": {func(t *testing.T, c *chainFixture) []Step {
			// Missing revisions numbered 0 and 1 before a tombstone 2: the first repeats the accepted number.
			r1 := Hash{0x51}
			tomb := c.sealWithPrev(t, 2, r1, &Plain{Type: TypeTombstone})
			return signedChain(t, c, []Triple{{Item: c.item, Rev: 0, Blob: Hash{0x50}}},
				[]Triple{{Item: c.item, Rev: 1, Blob: r1}}, []Triple{tomb.Triple()})
		}, ErrIntegrity},
		"HD-5a/purged-number-too-high": {func(t *testing.T, c *chainFixture) []Step {
			// A missing revision 2 directly after the accepted revision 0, then a tombstone 3 linked to it.
			r2 := Hash{0x52}
			tomb := c.sealWithPrev(t, 3, r2, &Plain{Type: TypeTombstone})
			return signedChain(t, c, []Triple{{Item: c.item, Rev: 2, Blob: r2}}, []Triple{tomb.Triple()})
		}, ErrIntegrity},
		"HD-5a/purged-above-the-tombstone": {func(t *testing.T, c *chainFixture) []Step {
			tomb := c.sealWithPrev(t, 2, Hash{0x53}, &Plain{Type: TypeTombstone})
			return signedChain(t, c, []Triple{{Item: c.item, Rev: 3, Blob: Hash{0x54}}}, []Triple{tomb.Triple()})
		}, ErrMissing},
		"HD-5a/purged-wrong-number-uncommitted": {func(t *testing.T, c *chainFixture) []Step {
			// The first head commits no change but lists a missing revision 0 again; the rest is a valid purge.
			r1 := Hash{0x57}
			tomb := c.sealWithPrev(t, 2, r1, &Plain{Type: TypeTombstone})
			st := signedChain(t, c, nil, []Triple{{Item: c.item, Rev: 1, Blob: r1}}, []Triple{tomb.Triple()})
			st[0].Changes = []Triple{{Item: c.item, Rev: 0, Blob: Hash{0x58}}}
			return st
		}, ErrIntegrity},
		"HD-5a/purged-item-twice-in-a-head": {func(t *testing.T, c *chainFixture) []Step {
			tomb := c.sealWithPrev(t, 3, Hash{0x56}, &Plain{Type: TypeTombstone})
			return signedChain(t, c, []Triple{{Item: c.item, Rev: 1, Blob: Hash{0x55}}, {Item: c.item, Rev: 2, Blob: Hash{0x56}}},
				[]Triple{tomb.Triple()})
		}, ErrIntegrity},
	} {
		t.Run(name, func(t *testing.T) {
			c := newChain(t)
			_, err := c.state.AcceptChain(c.reader, tc.steps(t, c), c.blobs)
			if !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
		})
	}
	// Writer side: revision 2 linked to revision 0.
	c := newChain(t)
	s := c.sealWithPrev(t, 2, c.g.Hash, login("v2"))
	if _, err := c.state.NextHead(c.idA, c.log1, c.authorA, []*Sealed{s}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("writer: %v", err)
	}
}

func TestHistoryHigherPredecessor(t *testing.T) { // HI-2: a predecessor with a higher number than its successor
	h := newHistory(t)
	s, err := Seal(NewRevisionKey(h.vault, h.item, 2, &h.seals[3].Hash), h.keys[0], h.idA,
		SealParams{VaultLog: h.log2, Author: h.authorA}, login("x"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := openBlob(h.reader, h.vault, s.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.reader.History(r, HistoryDepth, h.blobs); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("higher predecessor: %v", err)
	}
}

func TestDecodeBlobPrevShape(t *testing.T) { // HI-1: a re-signed blob with a wrong prev shape is refused at decoding
	f := newFixture(t)
	s := f.seal(t, ID{0x61}, 0, login("x"))
	for name, mod := range map[string]func(w *blobWire){
		"rev1-without-prev": func(w *blobWire) { w.Header.Rev = 1 },
		"rev0-with-prev":    func(w *blobWire) { w.Header.Prev = &Hash{1} },
	} {
		w := decodeWire(t, s.Bytes)
		mod(&w)
		resignBlob(t, &w, f.idA)
		if _, err := DecodeBlob(encode(t, w)); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
