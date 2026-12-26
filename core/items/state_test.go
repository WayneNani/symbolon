package items

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// chainFixture is a vault with an accepted genesis head (seq 0) holding one item written by A at log1.
type chainFixture struct {
	*fixture
	state *VaultState
	item  ID
	blobs BlobMap
	g     *Sealed
}

func newChain(t testing.TB) *chainFixture {
	t.Helper()
	f := newFixture(t)
	c := &chainFixture{fixture: f, state: NewVaultState(f.vault), item: ID{0x10}, blobs: BlobMap{}}
	c.g = c.seal(t, c.item, 0, login("v0"))
	c.accept(t, c.next(t, f.idA, f.log1, f.authorA, c.g))
	return c
}

// next builds the next head over the current state from sealed changes and registers their blobs.
func (c *chainFixture) next(t testing.TB, id *crypto.AuthorityKeys, log LogRef, author Author, changes ...*Sealed) Step {
	t.Helper()
	for _, s := range changes {
		c.blobs[s.Hash] = s.Bytes
	}
	st, err := c.state.NextHead(id, log, author, changes)
	if err != nil {
		t.Fatalf("NextHead: %v", err)
	}
	return *st
}

func (c *chainFixture) accept(t testing.TB, steps ...Step) []*Revision {
	t.Helper()
	revs, err := c.state.AcceptChain(c.reader, steps, c.blobs)
	if err != nil {
		t.Fatalf("AcceptChain: %v", err)
	}
	return revs
}

// rawHead signs an arbitrary head as A.
func (c *chainFixture) rawHead(t testing.TB, h Head) Step {
	t.Helper()
	return Step{Head: signHead(t, c.idA, h)}
}

// successor returns a correctly linked empty head over the current state.
func (c *chainFixture) successor() Head {
	ref, _ := c.state.Head()
	prev := ref.Hash
	return Head{V: 1, Vault: c.vault, Seq: ref.Seq + 1, Prev: &prev, VaultLog: c.log1, Author: c.authorA,
		Items: ItemsHash(c.state.Triples())}
}

func TestChainHappyPath(t *testing.T) { // HD-1…HD-8
	c := newChain(t)
	h0, ok := c.state.Head()
	if !ok || h0.Seq != 0 {
		t.Fatal("genesis head not accepted")
	}
	if tr, ok := c.state.Lookup(c.item); !ok || tr != c.g.Triple() {
		t.Fatal("lookup")
	}
	if _, ok := c.state.Lookup(ID{0x99}); ok {
		t.Fatal("lookup of unknown item")
	}
	if c.state.Vault() != c.vault {
		t.Fatal("vault")
	}
	// B edits the item and adds one; A writes an empty head at a later log position (HD-8); A tombstones (IT-7).
	r1 := c.sealAs(t, c.item, 1, login("v1"), c.idB, c.authorB, c.log2, 0)
	n0 := c.sealAs(t, ID{0x05}, 0, &Plain{Type: TypeNote, Notes: "n"}, c.idB, c.authorB, c.log2, 0)
	s1 := c.next(t, c.idB, c.log2, c.authorB, r1, n0)
	revs := c.accept(t, s1)
	if len(revs) != 2 {
		t.Fatalf("%d revisions", len(revs))
	}
	authorA2 := Author{Account: c.acctA, Ref: ref(6, 0xa6)}
	s2 := c.next(t, c.idA, c.log3, authorA2)
	tomb := c.sealAs(t, c.item, 2, &Plain{Type: TypeTombstone}, c.idA, authorA2, c.log3, 1)
	c.accept(t, s2)
	s3 := c.next(t, c.idA, c.log3, authorA2, tomb)
	c.accept(t, s3)
	tr := c.state.Triples()
	if len(tr) != 2 || tr[0].Item != (ID{0x05}) || tr[1].Rev != 2 {
		t.Fatalf("triples %v", tr)
	}
	h, _ := c.state.Head()
	if h.Seq != 3 {
		t.Fatalf("seq %d", h.Seq)
	}
	if err := c.state.CheckBlobs(c.blobs); err != nil {
		t.Fatal(err)
	}
	// A second client follows the whole chain from genesis in one call.
	other := NewVaultState(c.vault)
	g := c.genesisStep(t)
	if _, err := other.AcceptChain(c.reader, []Step{g, s1, s2, s3}, c.blobs); err != nil {
		t.Fatal(err)
	}
	if oh, _ := other.Head(); oh != h {
		t.Fatal("second client disagrees")
	}
	if _, err := other.AcceptChain(c.reader, nil, c.blobs); err != nil {
		t.Fatal("empty chain must be a no-op")
	}
}

// genesisStep rebuilds the genesis step of the chain fixture for another client.
func (c *chainFixture) genesisStep(t testing.TB) Step {
	t.Helper()
	st, err := NewVaultState(c.vault).NextHead(c.idA, c.log1, c.authorA, []*Sealed{c.g})
	if err != nil {
		t.Fatal(err)
	}
	return *st
}

func TestEmptyVaultHash(t *testing.T) {
	if ItemsHash(nil) != ItemsHash([]Triple{}) {
		t.Fatal("nil and empty triple lists differ")
	}
	want := hash([]byte("symbolon/v1/vault-items"), []byte{0x80})
	if ItemsHash(nil) != want {
		t.Fatal("empty vault must hash CBOR([])")
	}
	a := Triple{Item: ID{2}, Rev: 1, Blob: Hash{1}}
	b := Triple{Item: ID{1}, Rev: 0, Blob: Hash{2}}
	if ItemsHash([]Triple{a, b}) != ItemsHash([]Triple{b, a}) {
		t.Fatal("flat hash depends on input order")
	}
}

func TestDecodeSignedHead(t *testing.T) {
	c := newChain(t)
	good := c.successor()
	enc := c.rawHead(t, good).Head
	sh, err := DecodeSignedHead(enc)
	if err != nil || sh.Head.Seq != 1 || sh.HeadHash != good.Hash() {
		t.Fatalf("decode: %v", err)
	}
	h0 := good
	h0.Seq = 0
	h1 := good
	h1.Prev = nil
	h2 := good
	h2.V = 2
	sig := decodeHeadWire(t, enc).Sig
	for name, tc := range map[string]struct {
		b    []byte
		want error
	}{
		"too-large":         {make([]byte, MaxHeadSize+1), ErrIntegrity},
		"not-cbor":          {[]byte{0xff}, ErrIntegrity},
		"not-map":           {encode(t, uint64(1)), ErrUnknownFormat},
		"extra-key":         {encode(t, map[string]any{"head": good, "sig": sig, "x": uint64(1)}), ErrUnknownFormat},
		"G5/version":        {c.rawHead(t, h2).Head, ErrUnknownFormat},
		"items-as-text":     {encode(t, map[string]any{"head": map[string]any{"v": uint64(1), "items": "x"}, "sig": sig}), ErrIntegrity},
		"HD-1/seq0-prev":    {c.rawHead(t, h0).Head, ErrIntegrity},
		"HD-1/seq1-no-prev": {c.rawHead(t, h1).Head, ErrIntegrity},
		"SG-1/sig-size":     {encode(t, signedHeadWire{Head: good, Sig: sigWire{G: 1, Ed: sig.Ed, ML: sig.ML[2:]}}), crypto.ErrSignature},
		"SG-1/generation":   {encode(t, signedHeadWire{Head: good, Sig: sigWire{G: 2, Ed: sig.Ed, ML: sig.ML}}), crypto.ErrGeneration},
	} {
		if _, err := DecodeSignedHead(tc.b); !errorsIs(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func decodeHeadWire(t testing.TB, b []byte) signedHeadWire {
	t.Helper()
	var w signedHeadWire
	if err := unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestChainRules(t *testing.T) { // HD-2…HD-7, IT-5
	type build func(t *testing.T, c *chainFixture) []Step
	edit := func(t *testing.T, c *chainFixture, s *Sealed) []Step {
		return []Step{c.next(t, c.idA, c.log1, c.authorA, s)}
	}
	cases := map[string]struct {
		build build
		want  []error
	}{
		"HD-2/older-seq": {func(t *testing.T, c *chainFixture) []Step {
			c.accept(t, c.next(t, c.idA, c.log1, c.authorA))
			return []Step{c.genesisStep(t)}
		}, []error{ErrRollback}},
		"HD-2/same-head": {func(t *testing.T, c *chainFixture) []Step {
			return []Step{c.genesisStep(t)}
		}, []error{ErrRollback}},
		"HD-2/same-seq-other-head": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			h.Seq, h.Prev, h.VaultLog = 0, nil, c.log2
			return []Step{c.rawHead(t, h)}
		}, []error{ErrFork}},
		"HD-2/gap": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			h.Seq = 2
			return []Step{c.rawHead(t, h)}
		}, []error{ErrMissing}},
		"HD-2/wrong-prev": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			h.Prev = &Hash{1}
			return []Step{c.rawHead(t, h)}
		}, []error{ErrFork}},
		"HD-2/other-vault": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			h.Vault = ID{0xee}
			return []Step{c.rawHead(t, h)}
		}, []error{ErrIntegrity}},
		"HD-2/decode": {func(*testing.T, *chainFixture) []Step {
			return []Step{{Head: []byte{0xff}}}
		}, []error{ErrIntegrity}},
		"HD-4/log-backwards": {func(t *testing.T, c *chainFixture) []Step {
			c.accept(t, c.next(t, c.idA, c.log2, c.authorA))
			h := c.successor()
			h.VaultLog = c.log1
			return []Step{c.rawHead(t, h)}
		}, []error{ErrRollback}},
		"HD-6/author-backwards": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			h.Author.Ref = ref(4, 0xa4)
			return []Step{c.rawHead(t, h)}
		}, []error{ErrRollback}},
		"HD-3/no-write": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			h.VaultLog, h.Author = c.log3, c.authorB
			return []Step{{Head: signHead(t, c.idB, h)}}
		}, []error{errFakeNoWrite}},
		"HD-3/bad-signature": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			return []Step{{Head: signHead(t, c.idB, h)}}
		}, []error{ErrIntegrity, crypto.ErrSignature}},
		"HD-5/too-many-changes": {func(t *testing.T, c *chainFixture) []Step {
			st := c.next(t, c.idA, c.log1, c.authorA)
			st.Changes = make([]Triple, MaxItems+1)
			return []Step{st}
		}, []error{ErrIntegrity}},
		"HD-7/missing-blob": {func(t *testing.T, c *chainFixture) []Step {
			st := edit(t, c, c.seal(t, c.item, 1, login("v1")))
			delete(c.blobs, st[0].Changes[0].Blob)
			return st
		}, []error{ErrMissing}},
		"HD-7/substituted-blob": {func(t *testing.T, c *chainFixture) []Step {
			st := edit(t, c, c.seal(t, c.item, 1, login("v1")))
			c.blobs[st[0].Changes[0].Blob] = c.g.Bytes
			return st
		}, []error{ErrIntegrity}},
		"HD-5/blob-fails-IT": {func(t *testing.T, c *chainFixture) []Step {
			s := c.seal(t, c.item, 1, login("v1"))
			st := edit(t, c, s)
			bad := mutateBlob(t, s.Bytes, func(w *blobWire) { w.Body[80] ^= 1 })
			st[0].Changes[0].Blob = hash(bad)
			c.blobs[hash(bad)] = bad
			return st
		}, []error{ErrIntegrity, crypto.ErrSignature}},
		"HD-5/blob-other-log": {func(t *testing.T, c *chainFixture) []Step {
			s := c.sealAs(t, c.item, 1, login("v1"), c.idA, c.authorA, c.log2, 0)
			c.blobs[s.Hash] = s.Bytes
			st := c.next(t, c.idA, c.log1, c.authorA)
			st.Changes = []Triple{s.Triple()}
			return []Step{st}
		}, []error{ErrIntegrity}},
		"HD-5/blob-other-author": {func(t *testing.T, c *chainFixture) []Step {
			s := c.sealAs(t, c.item, 1, login("v1"), c.idB, c.authorB, c.log1, 0)
			c.blobs[s.Hash] = s.Bytes
			st := c.next(t, c.idA, c.log1, c.authorA)
			st.Changes = []Triple{s.Triple()}
			return []Step{st}
		}, []error{ErrIntegrity}},
		"HD-5/item-twice": {func(t *testing.T, c *chainFixture) []Step {
			s := c.seal(t, c.item, 1, login("v1"))
			st := edit(t, c, s)
			st[0].Changes = append(st[0].Changes, s.Triple())
			return st
		}, []error{ErrIntegrity}},
		"HD-5/replayed-old-rev": {func(t *testing.T, c *chainFixture) []Step {
			st := c.next(t, c.idA, c.log1, c.authorA)
			st.Changes = []Triple{c.g.Triple()}
			return []Step{st}
		}, []error{ErrIntegrity}},
		"HD-5/skipped-rev": {func(t *testing.T, c *chainFixture) []Step {
			s := c.seal(t, c.item, 2, login("v2"))
			c.blobs[s.Hash] = s.Bytes
			st := c.next(t, c.idA, c.log1, c.authorA)
			st.Changes = []Triple{s.Triple()}
			return []Step{st}
		}, []error{ErrIntegrity}},
		"IT-5/ik-kid-reuse": {func(t *testing.T, c *chainFixture) []Step {
			k := NewRevisionKey(c.vault, ID{0x20}, 0, nil)
			p := SealParams{VaultLog: c.log1, Author: c.authorA}
			s1, _ := Seal(k, c.keys[0], c.idA, p, login("a"))
			k.used, k.item = false, ID{0x21}
			s2, _ := Seal(k, c.keys[0], c.idA, p, login("b"))
			return []Step{c.next(t, c.idA, c.log1, c.authorA, s1, s2)}
		}, []error{ErrIntegrity}},
		"HD-7/items-mismatch": {func(t *testing.T, c *chainFixture) []Step {
			h := c.successor()
			h.Items = Hash{1}
			return []Step{c.rawHead(t, h)}
		}, []error{ErrIntegrity}},
		"HD-7/dropped-change": {func(t *testing.T, c *chainFixture) []Step {
			st := edit(t, c, c.seal(t, c.item, 1, login("v1")))
			st[0].Changes = nil
			return st
		}, []error{ErrIntegrity}},
		"vault-too-large": {func(t *testing.T, c *chainFixture) []Step {
			st := edit(t, c, c.seal(t, ID{0x30}, 0, login("new")))
			fill(c.state, MaxItems)
			return st
		}, []error{ErrIntegrity}},
		"atomic/second-step-fails": {func(t *testing.T, c *chainFixture) []Step {
			s1 := c.next(t, c.idA, c.log1, c.authorA)
			return []Step{s1, {Head: []byte{0xff}}}
		}, []error{ErrIntegrity}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newChain(t)
			steps := tc.build(t, c)
			before, _ := c.state.Head()
			n := len(c.state.triples)
			_, err := c.state.AcceptChain(c.reader, steps, c.blobs)
			if !errorsIs(err, tc.want...) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if after, _ := c.state.Head(); after != before || len(c.state.triples) != n {
				t.Fatal("state changed on error")
			}
		})
	}
	t.Run("HD-1/first-head-not-genesis", func(t *testing.T) {
		c := newChain(t)
		st := c.next(t, c.idA, c.log1, c.authorA)
		if _, err := NewVaultState(c.vault).AcceptChain(c.reader, []Step{st}, c.blobs); !errors.Is(err, ErrMissing) {
			t.Fatalf("got %v", err)
		}
	})
}

// fill adds n fake triples to a state (only for limit tests).
func fill(s *VaultState, n int) {
	for i := range n {
		s.set(Triple{Item: ID{0xf0, byte(i >> 16), byte(i >> 8), byte(i)}})
	}
	s.sort()
}

func TestSnapshot(t *testing.T) { // fresh client, HD-7
	c := newChain(t)
	r1 := c.sealAs(t, c.item, 1, login("v1"), c.idB, c.authorB, c.log2, 0)
	n0 := c.sealAs(t, ID{0x05}, 0, &Plain{Type: TypeNote, Notes: "n"}, c.idB, c.authorB, c.log2, 0)
	s1 := c.next(t, c.idB, c.log2, c.authorB, r1, n0)
	c.accept(t, s1)
	snap := Step{Head: s1.Head, Changes: []Triple{n0.Triple(), r1.Triple()}}

	fresh := NewVaultState(c.vault)
	revs, err := fresh.AcceptSnapshot(c.reader, snap, c.blobs)
	if err != nil || len(revs) != 2 {
		t.Fatalf("snapshot: %v", err)
	}
	if fh, _ := fresh.Head(); fh.Seq != 1 {
		t.Fatal("snapshot head")
	}
	if _, err := fresh.AcceptSnapshot(c.reader, snap, c.blobs); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second snapshot: %v", err)
	}
	// The fresh client continues with the chain; HD-6 uses the authors recorded from the snapshot.
	authorB2 := Author{Account: c.acctB, Ref: ref(6, 0xb6)}
	h := c.successor()
	h.VaultLog, h.Author = c.log2, authorB2
	if _, err := fresh.AcceptChain(c.reader, []Step{{Head: signHead(t, c.idB, h)}}, c.blobs); !errors.Is(err, ErrRollback) {
		t.Fatalf("HD-6 after snapshot: %v", err)
	}

	newer := c.sealAs(t, ID{0x06}, 0, login("x"), c.idA, c.authorA, c.log2, 0)
	c.blobs[newer.Hash] = newer.Bytes
	gStep := c.genesisStep(t)
	r1b := c.sealAs(t, c.item, 1, login("v1b"), c.idA, c.authorA, c.log1, 0)
	c.blobs[r1b.Hash] = r1b.Bytes
	for name, tc := range map[string]struct {
		step Step
		want []error
	}{
		"decode":            {Step{Head: []byte{0xff}}, []error{ErrIntegrity}},
		"HD-3/signature":    {Step{Head: signHead(t, c.idA, decodeHeadWire(t, s1.Head).Head)}, []error{ErrIntegrity, crypto.ErrSignature}},
		"too-many":          {Step{Head: s1.Head, Changes: make([]Triple, MaxItems+1)}, []error{ErrIntegrity}},
		"HD-7/missing":      {Step{Head: s1.Head, Changes: []Triple{{Blob: Hash{9}}}}, []error{ErrMissing}},
		"HD-4/blob-newer":   {Step{Head: gStep.Head, Changes: []Triple{newer.Triple()}}, []error{ErrIntegrity}},
		"duplicate-item":    {Step{Head: s1.Head, Changes: []Triple{r1b.Triple(), r1.Triple()}}, []error{ErrIntegrity}},
		"HD-7/dropped-item": {Step{Head: s1.Head, Changes: []Triple{r1.Triple()}}, []error{ErrIntegrity}},
	} {
		s := NewVaultState(c.vault)
		if _, err := s.AcceptSnapshot(c.reader, tc.step, c.blobs); !errorsIs(err, tc.want...) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if _, ok := s.Head(); ok {
			t.Errorf("%s: state changed", name)
		}
	}
	k := NewRevisionKey(c.vault, ID{0x40}, 0, nil)
	p := SealParams{VaultLog: c.log1, Author: c.authorA}
	a, _ := Seal(k, c.keys[0], c.idA, p, login("a"))
	k.used, k.item = false, ID{0x41}
	b, _ := Seal(k, c.keys[0], c.idA, p, login("b"))
	c.blobs[a.Hash], c.blobs[b.Hash] = a.Bytes, b.Bytes
	if _, err := NewVaultState(c.vault).AcceptSnapshot(c.reader, Step{Head: s1.Head, Changes: []Triple{a.Triple(), b.Triple()}}, c.blobs); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("IT-5 in snapshot: %v", err)
	}
}

func TestCheckBlobs(t *testing.T) { // HD-7
	c := newChain(t)
	if err := c.state.CheckBlobs(BlobMap{}); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing: %v", err)
	}
	if err := c.state.CheckBlobs(BlobMap{c.g.Hash: []byte("x")}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("mismatch: %v", err)
	}
}

// TestVerifyOwnHead (HD-3): the check before an upload refuses what a reader refuses: a signature by another identity than
// the author's, and an author without the right to write at the head's position.
func TestVerifyOwnHead(t *testing.T) {
	c := newChain(t)
	good := c.successor()
	stranger := good
	stranger.Author.Account = ID{0xee}
	otherKey := good
	otherKey.Author = c.authorB // signed by A
	verify := func(h Head) error {
		sh, err := DecodeSignedHead(c.rawHead(t, h).Head)
		if err != nil {
			t.Fatal(err)
		}
		return sh.Verify(c.reader.Authority)
	}
	if err := verify(good); err != nil {
		t.Fatalf("own head: %v", err)
	}
	if err := verify(otherKey); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("other identity: %v", err)
	}
	if err := verify(stranger); !errors.Is(err, errFakeNoWrite) {
		t.Fatalf("no writer: %v", err)
	}
}

func TestNextHeadErrors(t *testing.T) {
	c := newChain(t)
	c.accept(t, c.next(t, c.idA, c.log2, c.authorA))
	ok := c.sealAs(t, c.item, 1, login("v1"), c.idA, c.authorA, c.log2, 0)
	otherVault := *ok
	otherVault.Header.Vault = ID{0xee}
	for name, tc := range map[string]struct {
		log     LogRef
		author  Author
		changes []*Sealed
	}{
		"HD-4/older-log": {c.log1, c.authorA, nil},
		"other-vault":    {c.log2, c.authorA, []*Sealed{&otherVault}},
		"item-twice":     {c.log2, c.authorA, []*Sealed{ok, ok}},
		"other-log":      {c.log3, c.authorA, []*Sealed{ok}},
		"other-author":   {c.log2, c.authorB, []*Sealed{ok}},
		"wrong-rev":      {c.log2, c.authorA, []*Sealed{c.sealAs(t, c.item, 3, login("v3"), c.idA, c.authorA, c.log2, 0)}},
	} {
		if _, err := c.state.NextHead(c.idA, tc.log, tc.author, tc.changes); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	fill(c.state, MaxItems)
	if _, err := c.state.NextHead(c.idA, c.log2, c.authorA, []*Sealed{c.sealAs(t, ID{0x31}, 0, login("x"), c.idA, c.authorA, c.log2, 0)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too many items: %v", err)
	}
}

// rotatedAgain reports the identity at one account-log position as superseded by a second rotation at seq 10.
type rotatedAgain struct {
	*fakeAuth
	at LogRef
}

func (a rotatedAgain) Writer(v ID, p LogRef, author Author) (Identity, error) {
	id, err := a.fakeAuth.Writer(v, p, author)
	if author.Ref == a.at {
		id.Superseded, id.RotatedAt = true, 10
	}
	return id, err
}

func TestAnchoring(t *testing.T) { // AN-1 along the head chain
	staleB := func(c *chainFixture) {
		g := c.auth.grants[c.acctB]
		g.rotatedAt = 8 // B rotated at account-log seq 8; authorB writes at ref 7
		c.auth.grants[c.acctB] = g
	}
	anchored := Author{Account: ID{0xb}, Ref: ref(8, 0xb8)}
	headBy := func(t *testing.T, c *chainFixture, prev *Step, author Author, id *crypto.AuthorityKeys) Step {
		h := c.successor()
		if prev != nil {
			sh, err := DecodeSignedHead(prev.Head)
			if err != nil {
				t.Fatal(err)
			}
			p := sh.HeadHash
			h.Seq, h.Prev = sh.Head.Seq+1, &p
		}
		h.VaultLog, h.Author = c.log2, author
		return Step{Head: signHead(t, id, h)}
	}
	t.Run("unanchored", func(t *testing.T) {
		c := newChain(t)
		staleB(c)
		s1 := headBy(t, c, nil, c.authorB, c.idB)
		s2 := headBy(t, c, &s1, c.authorA, c.idA)
		for name, steps := range map[string][]Step{"alone": {s1}, "other-author-after": {s1, s2}} {
			if _, err := c.state.AcceptChain(c.reader, steps, c.blobs); !errors.Is(err, ErrAnchorPending) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if h, _ := c.state.Head(); h.Seq != 0 {
			t.Fatal("state moved")
		}
	})
	t.Run("anchored-later", func(t *testing.T) {
		c := newChain(t)
		staleB(c)
		s1 := headBy(t, c, nil, c.authorB, c.idB)
		s2 := headBy(t, c, &s1, c.authorB, c.idB) // still stale: obligation stays open
		s3 := headBy(t, c, &s2, anchored, c.idB)
		if _, err := c.state.AcceptChain(c.reader, []Step{s1, s2}, c.blobs); !errors.Is(err, ErrAnchorPending) {
			t.Fatalf("two stale heads: %v", err)
		}
		if _, err := c.state.AcceptChain(c.reader, []Step{s1, s2, s3}, c.blobs); err != nil {
			t.Fatalf("anchored chain: %v", err)
		}
	})
	t.Run("waiting", func(t *testing.T) { // the heads a release would accept (03 AN-4)
		c := newChain(t)
		staleB(c)
		g := c.auth.grants[c.acctA]
		g.rotatedAt = 6 // A rotated at account-log seq 6; authorA writes at ref 5
		c.auth.grants[c.acctA] = g
		s1 := headBy(t, c, nil, c.authorB, c.idB)
		s2 := headBy(t, c, &s1, c.authorA, c.idA)
		s3 := headBy(t, c, &s2, anchored, c.idB)
		again := Author{Account: c.acctB, Ref: ref(9, 0xb9)} // superseded by a second rotation at 10
		s4 := headBy(t, c, &s3, again, c.idB)                // reopens B's obligation at seq 4
		reread := &Reader{Authority: rotatedAgain{fakeAuth: c.auth, at: again.Ref}, Keys: c.keys}
		for range 8 { // sorted by seq, not by account or map order
			got, err := c.state.Waiting(c.reader, []Step{s1, s2}, c.blobs)
			if err != nil || !slices.Equal(got, []Waiting{{Account: c.acctB, Seq: 1}, {Account: c.acctA, Seq: 2}}) {
				t.Fatalf("two authors: %v %v", got, err)
			}
		}
		got, err := c.state.Waiting(reread, []Step{s1, s2, s3, s4}, c.blobs)
		if err != nil || !slices.Equal(got, []Waiting{{Account: c.acctA, Seq: 2}, {Account: c.acctB, Seq: 4}}) {
			t.Fatalf("reopened: %v %v", got, err)
		}
		got, err = c.state.Waiting(c.reader, []Step{s1, headBy(t, c, &s1, c.authorB, c.idB)}, c.blobs)
		if err != nil || !slices.Equal(got, []Waiting{{Account: c.acctB, Seq: 1}, {Account: c.acctB, Seq: 2}}) {
			t.Fatalf("every head of an author: %v %v", got, err)
		}
		got, err = c.state.Waiting(c.reader, []Step{s1, headBy(t, c, &s1, anchored, c.idB)}, c.blobs)
		if err != nil || len(got) != 0 {
			t.Fatalf("anchored: %v %v", got, err)
		}
		if got, err := c.state.Waiting(c.reader, []Step{s2}, c.blobs); err == nil || got != nil {
			t.Fatalf("broken chain: %v %v", got, err)
		}
		if h, _ := c.state.Head(); h.Seq != 0 {
			t.Fatal("state moved")
		}
	})
	t.Run("snapshot", func(t *testing.T) {
		c := newChain(t)
		s1 := headBy(t, c, nil, c.authorB, c.idB)
		c.accept(t, s1)
		staleB(c)
		snap := Step{Head: s1.Head, Changes: []Triple{c.g.Triple()}}
		if _, err := NewVaultState(c.vault).AcceptSnapshot(c.reader, snap, c.blobs); !errors.Is(err, ErrAnchorPending) {
			t.Fatalf("snapshot: %v", err)
		}
	})
}
