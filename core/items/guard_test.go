package items

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
)

// Guard tests: every check that rejects input must be the only thing standing between a crafted input and its
// acceptance, so that removing or weakening the check fails a test (mutation testing, mutonce categories
// "bypassable checks" and "untested error handling"). Attack heads therefore commit to the items hash that
// the attack would produce, so the flat hash check (HD-7) does not catch the attack as a side effect.

// headOver returns the successor head at log by author, signed by id, whose items hash commits the current
// triples updated by commit, listing changes (whose blobs are registered).
func (c *chainFixture) headOver(t testing.TB, id *crypto.AuthorityKeys, log LogRef, author Author, commit []*Sealed,
	changes ...*Sealed) Step {
	t.Helper()
	m := maps.Clone(c.state.triples)
	for _, s := range commit {
		m[s.Header.Item] = s.Triple()
	}
	h := c.successor()
	h.VaultLog, h.Author, h.Items = log, author, ItemsHash(slices.Collect(maps.Values(m)))
	hashes := make([]Triple, 0, len(changes))
	for _, s := range changes {
		c.blobs[s.Hash] = s.Bytes
		hashes = append(hashes, s.Triple())
	}
	return Step{Head: signHead(t, id, h), Changes: hashes}
}

// snapshotHead returns a first head (seq 0) at log by author, signed by id, committing exactly the triples of
// commit, listing changes (whose blobs are registered).
func (c *chainFixture) snapshotHead(t testing.TB, id *crypto.AuthorityKeys, log LogRef, author Author,
	commit []*Sealed, changes ...*Sealed) Step {
	t.Helper()
	m := map[ID]Triple{}
	for _, s := range commit {
		m[s.Header.Item] = s.Triple()
	}
	h := Head{V: 1, Vault: c.vault, VaultLog: log, Author: author, Items: ItemsHash(slices.Collect(maps.Values(m)))}
	hashes := make([]Triple, 0, len(changes))
	for _, s := range changes {
		c.blobs[s.Hash] = s.Bytes
		hashes = append(hashes, s.Triple())
	}
	return Step{Head: signHead(t, id, h), Changes: hashes}
}

// sharedIK seals two new items (0x20, 0x21) by A at log1 that reuse one ik_kid (IT-5).
func (c *chainFixture) sharedIK(t testing.TB) (*Sealed, *Sealed) {
	t.Helper()
	k := NewRevisionKey(c.vault, ID{0x20}, 0, nil)
	p := SealParams{VaultLog: c.log1, Author: c.authorA}
	s1, err := Seal(k, c.keys[0], c.idA, p, login("a"))
	if err != nil {
		t.Fatal(err)
	}
	k.used, k.item = false, ID{0x21}
	s2, err := Seal(k, c.keys[0], c.idA, p, login("b"))
	if err != nil {
		t.Fatal(err)
	}
	return s1, s2
}

// TestCommittedChainAttacks runs HD-5 and IT-5 attacks whose head commits to the resulting items, so that only
// the targeted check rejects them.
func TestCommittedChainAttacks(t *testing.T) {
	cases := map[string]func(t *testing.T, c *chainFixture) Step{
		"HD-5/blob-other-log": func(t *testing.T, c *chainFixture) Step {
			s := c.sealAs(t, c.item, 1, login("v1"), c.idA, c.authorA, c.log2, 0)
			return c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
		},
		"HD-5/blob-other-author": func(t *testing.T, c *chainFixture) Step {
			s := c.sealAs(t, c.item, 1, login("v1"), c.idB, c.authorB, c.log1, 0)
			return c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
		},
		"HD-5/item-twice": func(t *testing.T, c *chainFixture) Step {
			s1, s2 := c.seal(t, c.item, 1, login("v1")), c.seal(t, c.item, 2, login("v2"))
			return c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s1, s2}, s1, s2)
		},
		"HD-5/rewritten-rev0": func(t *testing.T, c *chainFixture) Step {
			s := c.seal(t, c.item, 0, login("again"))
			return c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
		},
		"HD-5/skipped-rev": func(t *testing.T, c *chainFixture) Step {
			s := c.seal(t, c.item, 2, login("v2"))
			return c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
		},
		"IT-5/ik-kid-reuse": func(t *testing.T, c *chainFixture) Step {
			s1, s2 := c.sharedIK(t)
			return c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s1}, s1, s2)
		},
		"HD-7/vault-too-large": func(t *testing.T, c *chainFixture) Step {
			fill(c.state, MaxItems-1)
			s := c.seal(t, ID{0x30}, 0, login("new"))
			return c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			c := newChain(t)
			st := build(t, c)
			before, _ := c.state.Head()
			if _, err := c.state.AcceptChain(c.reader, []Step{st}, c.blobs); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("got %v, want ErrIntegrity", err)
			}
			if after, _ := c.state.Head(); after != before {
				t.Fatal("state changed on error")
			}
		})
	}
	t.Run("control", func(t *testing.T) {
		c := newChain(t)
		s := c.seal(t, c.item, 1, login("v1"))
		if _, err := c.state.AcceptChain(c.reader, []Step{c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)}, c.blobs); err != nil {
			t.Fatal("committed head of a valid change", err)
		}
	})
	t.Run("exactly-MaxItems", func(t *testing.T) {
		c := newChain(t)
		fill(c.state, MaxItems-2)
		s := c.seal(t, ID{0x30}, 0, login("new"))
		if _, err := c.state.AcceptChain(c.reader, []Step{c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)}, c.blobs); err != nil {
			t.Fatal("vault of exactly MaxItems items", err)
		}
	})
}

// TestBlobHashCheckedBeforeOpen checks that a blob that does not match its hash is rejected before it is parsed
// or opened: a substituted blob that Open would reject differently still yields ErrIntegrity.
func TestBlobHashCheckedBeforeOpen(t *testing.T) {
	c := newChain(t)
	s := c.seal(t, c.item, 1, login("v1"))
	st := c.headOver(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
	noWrite := c.sealAs(t, c.item, 1, login("x"), c.idB, c.authorB, c.log3, 1)
	if _, err := c.reader.Open(c.vault, noWrite.Bytes); !errors.Is(err, errFakeNoWrite) {
		t.Fatal("test bug: substitute must fail Open with errFakeNoWrite", err)
	}
	c.blobs[s.Hash] = noWrite.Bytes
	_, err := c.state.AcceptChain(c.reader, []Step{st}, c.blobs)
	if !errors.Is(err, ErrIntegrity) || errors.Is(err, errFakeNoWrite) {
		t.Fatalf("got %v, want ErrIntegrity before opening", err)
	}
}

// TestChangeCountLimitExact checks that exactly MaxItems changes pass the count limit (they then fail on the first
// missing blob) in AcceptChain and AcceptSnapshot.
func TestChangeCountLimitExact(t *testing.T) {
	c := newChain(t)
	st := c.next(t, c.idA, c.log1, c.authorA)
	st.Changes = make([]Triple, MaxItems)
	if _, err := c.state.AcceptChain(c.reader, []Step{st}, c.blobs); !errors.Is(err, ErrMissing) {
		t.Fatal("AcceptChain with MaxItems changes", err)
	}
	snap := c.genesisStep(t)
	snap.Changes = make([]Triple, MaxItems)
	if _, err := NewVaultState(c.vault).AcceptSnapshot(c.reader, snap, c.blobs); !errors.Is(err, ErrMissing) {
		t.Fatal("AcceptSnapshot with MaxItems changes", err)
	}
}

// TestEmptyHeadRecordsAuthor checks HD-6 after a head without changes: its author's position is recorded.
func TestEmptyHeadRecordsAuthor(t *testing.T) {
	c := newChain(t)
	c.accept(t, c.next(t, c.idB, c.log2, c.authorB))
	back := Author{Account: c.acctB, Ref: ref(6, 0xb6)}
	h := c.successor()
	h.VaultLog, h.Author = c.log2, back
	if _, err := c.state.AcceptChain(c.reader, []Step{{Head: signHead(t, c.idB, h)}}, c.blobs); !errors.Is(err, ErrRollback) {
		t.Fatalf("author position going back after an empty head: %v", err)
	}
}

// TestNextHeadGuards checks the writer-side rules that NextHead alone enforces.
func TestNextHeadGuards(t *testing.T) {
	c := newChain(t)
	s1, s2 := c.seal(t, c.item, 1, login("v1")), c.seal(t, c.item, 2, login("v2"))
	if _, err := c.state.NextHead(c.idA, c.log1, c.authorA, []*Sealed{s1, s2}); !errors.Is(err, ErrInvalid) {
		t.Fatal("item twice", err)
	}
	old := c.seal(t, c.item, 0, login("again"))
	if _, err := c.state.NextHead(c.idA, c.log1, c.authorA, []*Sealed{old}); !errors.Is(err, ErrInvalid) {
		t.Fatal("revision below the next one", err)
	}
	fill(c.state, MaxItems-2)
	n := c.seal(t, ID{0x30}, 0, login("new"))
	if _, err := c.state.NextHead(c.idA, c.log1, c.authorA, []*Sealed{n}); err != nil {
		t.Fatal("vault of exactly MaxItems items", err)
	}
}

// TestCommittedSnapshotAttacks runs snapshot attacks whose head commits to the resulting items.
func TestCommittedSnapshotAttacks(t *testing.T) {
	cases := map[string]func(t *testing.T, c *chainFixture) Step{
		"HD-4/blob-newer": func(t *testing.T, c *chainFixture) Step {
			s := c.sealAs(t, ID{0x06}, 0, login("x"), c.idA, c.authorA, c.log2, 0)
			return c.snapshotHead(t, c.idA, c.log1, c.authorA, []*Sealed{s}, s)
		},
		"duplicate-item": func(t *testing.T, c *chainFixture) Step {
			r0, r1 := c.seal(t, ID{0x07}, 0, login("a")), c.seal(t, ID{0x07}, 1, login("b"))
			return c.snapshotHead(t, c.idA, c.log1, c.authorA, []*Sealed{r1}, r0, r1)
		},
		"IT-5/ik-kid-reuse": func(t *testing.T, c *chainFixture) Step {
			s1, s2 := c.sharedIK(t)
			return c.snapshotHead(t, c.idA, c.log1, c.authorA, []*Sealed{s1}, s1, s2)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			c := newChain(t)
			s := NewVaultState(c.vault)
			if _, err := s.AcceptSnapshot(c.reader, build(t, c), c.blobs); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("got %v, want ErrIntegrity", err)
			}
			if _, ok := s.Head(); ok {
				t.Fatal("state changed on error")
			}
		})
	}
	t.Run("blob-older-than-head", func(t *testing.T) {
		c := newChain(t)
		s := c.sealAs(t, ID{0x06}, 0, login("x"), c.idA, c.authorA, c.log1, 0)
		if _, err := NewVaultState(c.vault).AcceptSnapshot(c.reader, c.snapshotHead(t, c.idA, c.log2, c.authorA, []*Sealed{s}, s), c.blobs); err != nil {
			t.Fatal(err)
		}
	})
}

// TestSnapshotRecordsBlobAuthors checks HD-6 after a snapshot: the highest position of every blob author is
// recorded, also when a later-listed blob of the same author carries a lower position.
func TestSnapshotRecordsBlobAuthors(t *testing.T) {
	c := newChain(t)
	b6 := Author{Account: c.acctB, Ref: ref(6, 0xb6)}
	hi := c.sealAs(t, ID{0x08}, 0, login("hi"), c.idB, c.authorB, c.log2, 0)
	lo := c.sealAs(t, ID{0x09}, 0, login("lo"), c.idB, b6, c.log2, 0)
	fresh := NewVaultState(c.vault)
	if _, err := fresh.AcceptSnapshot(c.reader, c.snapshotHead(t, c.idA, c.log2, c.authorA, []*Sealed{hi, lo}, hi, lo), c.blobs); err != nil {
		t.Fatal(err)
	}
	prev := fresh.headHash
	h := Head{V: 1, Vault: c.vault, Seq: 1, Prev: &prev, VaultLog: c.log2, Author: b6, Items: fresh.head.Items}
	if _, err := fresh.AcceptChain(c.reader, []Step{{Head: signHead(t, c.idB, h)}}, c.blobs); !errors.Is(err, ErrRollback) {
		t.Fatalf("author position below a snapshot blob: %v", err)
	}
}

// overrideAuth is a WriteAuthority that reports the identity at one position as current although the account
// rotated after it (an inconsistent authority).
type overrideAuth struct {
	*fakeAuth
	fresh LogRef
}

func (a overrideAuth) Writer(v ID, p LogRef, author Author) (Identity, error) {
	id, err := a.fakeAuth.Writer(v, p, author)
	if author.Ref == a.fresh {
		id.Superseded = false
	}
	return id, err
}

// TestAnchoringPositions checks AN-1 by position: a later head above the rotation anchors, a later head below it
// does not, even if the authority does not report it as superseded.
func TestAnchoringPositions(t *testing.T) {
	headsBy := func(t *testing.T, c *chainFixture, authors ...Author) []Step {
		var steps []Step
		prev, _ := c.state.Head()
		for i, a := range authors {
			p := prev.Hash
			h := Head{V: 1, Vault: c.vault, Seq: prev.Seq + 1 + uint64(i), Prev: &p, VaultLog: c.log2, Author: a,
				Items: ItemsHash(c.state.Triples())}
			raw := signHead(t, c.idB, h)
			sh, err := DecodeSignedHead(raw)
			if err != nil {
				t.Fatal(err)
			}
			prev.Hash = sh.HeadHash
			steps = append(steps, Step{Head: raw})
		}
		return steps
	}
	c := newChain(t)
	g := c.auth.grants[c.acctB]
	g.rotatedAt = 8
	c.auth.grants[c.acctB] = g
	above := Author{Account: c.acctB, Ref: ref(9, 0xb9)}
	if _, err := c.state.clone().AcceptChain(c.reader, headsBy(t, c, c.authorB, above), c.blobs); err != nil {
		t.Fatal("anchored above the rotation", err)
	}
	sameSeq := Author{Account: c.acctB, Ref: ref(7, 0xbb)}
	r := &Reader{Authority: overrideAuth{fakeAuth: c.auth, fresh: sameSeq.Ref}, Keys: c.keys}
	if _, err := c.state.AcceptChain(r, headsBy(t, c, c.authorB, sameSeq), c.blobs); !errors.Is(err, ErrAnchorPending) {
		t.Fatal("head below the rotation must not anchor", err)
	}
}

// TestRestoreVaultStateGuards checks the RestoreVaultState rules with snapshots that are otherwise consistent.
func TestRestoreVaultStateGuards(t *testing.T) {
	c := newChain(t)
	good, _ := c.state.Snapshot()
	withTriples := func(ts []Triple) Snapshot {
		s := good
		s.Triples = ts
		s.Head.Items = ItemsHash(ts)
		return s
	}
	many := func(n int) []Triple {
		ts := make([]Triple, n)
		for i := range ts {
			ts[i] = Triple{Item: ID{0xf0, byte(i >> 16), byte(i >> 8), byte(i)}}
		}
		return ts
	}
	if _, err := RestoreVaultState(withTriples(many(MaxItems))); err != nil {
		t.Fatal("MaxItems triples", err)
	}
	if _, err := RestoreVaultState(withTriples(many(MaxItems + 1))); !errors.Is(err, ErrIntegrity) {
		t.Fatal("more than MaxItems triples", err)
	}
	dup := append(slices.Clone(good.Triples), good.Triples[0])
	if _, err := RestoreVaultState(withTriples(dup)); !errors.Is(err, ErrIntegrity) {
		t.Fatal("duplicate item", err)
	}
	ahead := good
	ahead.Authors = slices.Clone(good.Authors)
	for i := range ahead.Authors {
		ahead.Authors[i].Seq += 3
	}
	if _, err := RestoreVaultState(ahead); err != nil {
		t.Fatal("author position above the head's", err)
	}
}

// TestSnapshotSorted checks that Snapshot lists ik_kids and authors in a deterministic (sorted) order.
func TestSnapshotSorted(t *testing.T) {
	c := newChain(t)
	s := c.state.clone()
	for i := range 64 {
		s.ikKids[ID{byte(i * 37), byte(i)}] = true
		s.authorSeq[ID{byte(i * 53), byte(i)}] = uint64(i)
	}
	snap, _ := s.Snapshot()
	if !slices.IsSortedFunc(snap.IKKids, func(a, b ID) int { return bytes.Compare(a[:], b[:]) }) {
		t.Fatal("ik_kids not sorted")
	}
	if !slices.IsSortedFunc(snap.Authors, func(a, b AuthorSeq) int { return bytes.Compare(a.Account[:], b.Account[:]) }) {
		t.Fatal("authors not sorted")
	}
}

// TestDecodeLimitsBeforeDecoding checks that oversized heads, headers, blobs and plaintexts are rejected with the
// typed error before any decoding (no allocation), and that input of exactly the limit is decoded.
func TestDecodeLimitsBeforeDecoding(t *testing.T) {
	for _, d := range []struct {
		name   string
		limit  int
		decode func([]byte) error
		want   error
	}{
		{"DecodeSignedHead", MaxHeadSize, func(b []byte) error { _, err := DecodeSignedHead(b); return err }, ErrIntegrity},
		{"DecodeHeader", MaxHeaderSize, func(b []byte) error { _, err := DecodeHeader(b); return err }, ErrIntegrity},
		{"DecodeBlob", MaxBlobSize, func(b []byte) error { _, err := DecodeBlob(b); return err }, ErrIntegrity},
		{"ParsePlain", MaxPlain, func(b []byte) error { _, err := ParsePlain(b); return err }, ErrUnknownFormat},
	} {
		t.Run(d.name, func(t *testing.T) {
			over := make([]byte, d.limit+1)
			if err := d.decode(over); !errors.Is(err, d.want) {
				t.Fatalf("oversized: %v, want %v", err, d.want)
			}
			if n := testing.AllocsPerRun(10, func() { _ = d.decode(over) }); n != 0 {
				t.Fatalf("oversized input: %v allocations, want 0 (decoded despite the limit)", n)
			}
			exact := make([]byte, d.limit)
			if err := d.decode(exact); !errors.Is(err, d.want) {
				t.Fatalf("exact: %v, want %v", err, d.want)
			}
			if n := testing.AllocsPerRun(10, func() { _ = d.decode(exact) }); n == 0 {
				t.Fatal("input of exactly the limit was not decoded")
			}
		})
	}
}

// TestErrorMessage checks that the sentinel errors carry their message.
func TestErrorMessage(t *testing.T) {
	if ErrIntegrity.Error() != "items: integrity check failed" {
		t.Fatal(ErrIntegrity.Error())
	}
}

// TestIKWrapAD checks the IK wrap AD against its specification (spec 02 §11, wrap/ik): a blob whose IK is wrapped
// under CBOR{vault, item, rev, epoch, ik_kid} of its header opens, one wrapped under another revision's AD fails.
func TestIKWrapAD(t *testing.T) {
	f := newFixture(t)
	item := randomID()
	k := NewRevisionKey(f.vault, item, 0, nil)
	h := Header{V: 1, Vault: f.vault, Item: item, IKKid: k.kid, VaultLog: f.log1, Author: f.authorA}
	padded, err := Pad(must(cbor.Marshal(login("x"))))
	if err != nil {
		t.Fatal(err)
	}
	build := func(rev uint64) []byte {
		ad := encode(t, ikAD{Vault: f.vault, Item: item, Rev: rev, Epoch: 0, IKKid: k.kid})
		wrapped, err := crypto.Wrap(f.keys[0], labelIK, ad, k.ik)
		if err != nil {
			t.Fatal(err)
		}
		body, err := crypto.CAEADSeal(k.ik, labelItem, encode(t, h), padded)
		if err != nil {
			t.Fatal(err)
		}
		w := blobWire{Header: h, WrappedIK: wrapped, Body: body}
		resignBlob(t, &w, f.idA)
		return encode(t, w)
	}
	if _, err := f.reader.Open(f.vault, build(0)); err != nil {
		t.Fatal("IK wrapped under the specified AD", err)
	}
	if _, err := f.reader.Open(f.vault, build(1)); !errors.Is(err, ErrIntegrity) {
		t.Fatal("IK wrapped under another revision's AD", err)
	}
}

// TestPlainKeyGuards checks that an optional key that the type does not allow is rejected, and the generic limits
// of an unsupported type.
func TestPlainKeyGuards(t *testing.T) {
	pk := &Passkey{CredentialID: []byte{1}, RPID: "example.org", UserHandle: []byte{2}, PrivateKey: []byte{3}}
	note := &Plain{Type: TypeNote, Notes: "n"}
	if !note.validate() {
		t.Fatal("test bug: base note invalid")
	}
	withPasskey := &Plain{Type: TypeLogin, Passkey: pk}
	if !withPasskey.validate() {
		t.Fatal("test bug: passkey invalid")
	}
	for name, p := range map[string]*Plain{
		"tombstone with notes": {Type: TypeTombstone, Notes: "n"},
		"tombstone with tags":  {Type: TypeTombstone, Tags: []string{"t"}},
		"note with passkey":    {Type: TypeNote, Notes: "n", Passkey: pk},
		"unknown, empty kind":  {Type: "x-future", Fields: []Field{{Kind: "", Value: "v"}}},
		"unknown, long kind":   {Type: "x-future", Fields: []Field{{Kind: strings.Repeat("k", MaxName+1), Value: "v"}}},
	} {
		if p.validate() {
			t.Errorf("%s: accepted", name)
		}
	}
	unknown := &Plain{Type: "x-future", URLs: []string{"https://example.org"}}
	if unknown.NetworkURLs() != nil {
		t.Fatal("unsupported item returned URLs")
	}
}

// failingReader counts reads and fails each.
type failingReader struct{ reads int }

func (r *failingReader) Read([]byte) (int, error) {
	r.reads++
	return 0, io.ErrUnexpectedEOF
}

// TestAttachmentGuards checks the attachment limits and the chunk checks with authentic but uncommitted or
// malformed chunks (a writer that knows K_att).
func TestAttachmentGuards(t *testing.T) {
	f := newFixture(t)
	k := NewRevisionKey(f.vault, randomID(), 0, nil)
	emit := func(ID, uint64, []byte) error { return nil }
	r := &failingReader{}
	if _, err := k.SealAttachment("a", "b", MaxChunks*ChunkSize, r, emit); !errors.Is(err, ErrInvalid) || r.reads != 0 {
		t.Fatalf("more than MaxChunks chunks: %v after %d reads", err, r.reads)
	}
	if _, err := k.SealAttachment("a", "b", MaxChunks*ChunkSize-1, r, emit); !errors.Is(err, ErrInvalid) || r.reads == 0 {
		t.Fatalf("MaxChunks chunks must be read: %v after %d reads", err, r.reads)
	}

	data := []byte("attachment")
	rev, ref, chunks := f.attachment(t, data)
	c := rev.context()
	katt, err := crypto.Unwrap(c.ik, labelAtt, c.keyAD(ref.ID), ref.Key)
	if err != nil {
		t.Fatal(err)
	}
	last := func(pt []byte) []byte {
		return must(crypto.CAEADSeal(katt, labelAttachment, c.chunkAD(ref.ID, 0, true), pt))
	}
	committed := func(length uint64, ct []byte) *AttachmentRef {
		r := *ref
		r.Length, r.Hashes = length, []Hash{hash(ct)}
		return &r
	}
	if _, err := rev.OpenChunk(ref, 2, chunks[0]); !errors.Is(err, ErrInvalid) {
		t.Fatal("index beyond the chunks", err)
	}
	forged := last(padTo([]byte("ATTACHMENT"), minAttachmentClass))
	if _, err := rev.OpenChunk(ref, 0, forged); !errors.Is(err, ErrIntegrity) {
		t.Fatal("authentic chunk not committed by ref", err)
	}
	for name, tc := range map[string]struct {
		length uint64
		pt     []byte
	}{
		"not a size class": {uint64(len(data)), padTo(data, minAttachmentClass+1)},
		"no padding":       {0, make([]byte, minAttachmentClass)},
		"short data":       {uint64(len(data)), padTo(data[:5], minAttachmentClass)},
	} {
		ct := last(tc.pt)
		if _, err := rev.OpenChunk(committed(tc.length, ct), 0, ct); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s: %v", name, err)
		}
	}
	ct := last(padTo(data, minAttachmentClass))
	if got, err := rev.OpenChunk(committed(uint64(len(data)), ct), 0, ct); err != nil || !bytes.Equal(got, data) {
		t.Fatal("control: well-formed committed chunk", err)
	}

	valid := AttachmentRef{ID: randomID(), Name: "a", MediaType: "text/plain", Length: ChunkSize, Chunks: 2,
		Hashes: make([]Hash, 2), Key: make([]byte, wrappedKeySize)}
	if !valid.ok() {
		t.Fatal("test bug: valid ref rejected")
	}
	for name, mod := range map[string]func(*AttachmentRef){
		"chunks below length": func(a *AttachmentRef) { a.Chunks, a.Hashes = 1, make([]Hash, 1) },
		"chunks above length": func(a *AttachmentRef) { a.Chunks, a.Hashes = 3, make([]Hash, 3) },
		"too many hashes":     func(a *AttachmentRef) { a.Hashes = make([]Hash, 3) },
		"too few hashes":      func(a *AttachmentRef) { a.Hashes = make([]Hash, 1) },
	} {
		a := valid
		mod(&a)
		if a.ok() {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestOpenChunkLimitBeforeHashing checks that an oversized chunk is rejected before it is hashed or decrypted (no
// allocation), even when a forged ref commits to its hash; a chunk of exactly the limit reaches the decryption.
func TestOpenChunkLimitBeforeHashing(t *testing.T) {
	f := newFixture(t)
	rev, ref, _ := f.attachment(t, []byte("x"))
	committed := func(ct []byte) *AttachmentRef {
		r := *ref
		r.Hashes = []Hash{hash(ct)}
		return &r
	}
	over := make([]byte, MaxChunkCiphertext+1)
	forged := committed(over)
	for _, r := range []*AttachmentRef{ref, forged} {
		if _, err := rev.OpenChunk(r, 0, over); !errors.Is(err, ErrIntegrity) {
			t.Fatal(err)
		}
		if n := testing.AllocsPerRun(10, func() { _, _ = rev.OpenChunk(r, 0, over) }); n != 0 {
			t.Fatalf("oversized chunk: %v allocations, want 0 (hashed or decrypted despite the limit)", n)
		}
	}
	exact := make([]byte, MaxChunkCiphertext)
	limit := committed(exact)
	if _, err := rev.OpenChunk(limit, 0, exact); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(10, func() { _, _ = rev.OpenChunk(limit, 0, exact) }); n == 0 {
		t.Fatal("a chunk of exactly the limit must reach the decryption")
	}
}

// TestCheckShapeNonCanonical checks that checkShape reports non-canonical input as ErrIntegrity, not as a foreign
// format.
func TestCheckShapeNonCanonical(t *testing.T) {
	// {"v": 1} with the integer in a non-minimal two-byte form.
	if err := checkShape([]byte{0xa1, 0x61, 'v', 0x18, 0x01}, []string{"v"}, ""); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
	if err := checkShape([]byte{0xa1, 0x61, 'v', 0x01}, []string{"v"}, ""); err != nil {
		t.Fatal("control", err)
	}
}
