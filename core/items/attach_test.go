package items

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

// attachment seals data as an attachment of a revision of item and returns the opened revision, ref and chunks.
func (f *fixture) attachment(t testing.TB, data []byte) (*Revision, *AttachmentRef, [][]byte) {
	t.Helper()
	item := randomID()
	k := NewRevisionKey(f.vault, item, 0)
	var chunks [][]byte
	ref, err := k.SealAttachment("file.bin", "application/octet-stream", uint64(len(data)), bytes.NewReader(data),
		func(i uint64, ct []byte) error {
			if i != uint64(len(chunks)) {
				t.Fatalf("chunk %d out of order", i)
			}
			chunks = append(chunks, ct)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	s, err := Seal(k, f.keys[0], f.idA, SealParams{VaultLog: f.log1, Author: f.authorA},
		&Plain{Type: TypeFile, Attachments: []AttachmentRef{*ref}})
	if err != nil {
		t.Fatal(err)
	}
	rev, err := f.reader.Open(f.vault, s.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	p, err := rev.Plain()
	if err != nil {
		t.Fatal(err)
	}
	return rev, &p.Attachments[0], chunks
}

func TestAttachmentRoundTrip(t *testing.T) { // AT-1, AT-2
	f := newFixture(t)
	for _, n := range []int{0, 1, 4095, 4096, 70000, ChunkSize - 1, ChunkSize, ChunkSize + 5} {
		data := bytes.Repeat([]byte{0x80, 0}, n/2+1)[:n]
		rev, ref, chunks := f.attachment(t, data)
		if uint64(len(chunks)) != chunkCount(uint64(n)) || ref.Length != uint64(n) {
			t.Fatalf("%d: %d chunks", n, len(chunks))
		}
		var got []byte
		for i, ct := range chunks {
			pt, err := rev.OpenChunk(ref, uint64(i), ct)
			if err != nil {
				t.Fatalf("%d: chunk %d: %v", n, i, err)
			}
			got = append(got, pt...)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("%d: data differs", n)
		}
		last := chunks[len(chunks)-1]
		if !isAttachmentClass(len(last) - crypto.Overhead) {
			t.Fatalf("%d: last chunk size %d", n, len(last))
		}
	}
}

func TestSealAttachmentErrors(t *testing.T) {
	f := newFixture(t)
	nop := func(uint64, []byte) error { return nil }
	k := NewRevisionKey(f.vault, ID{1}, 0)
	errEmit := errors.New("upload failed")
	for name, tc := range map[string]struct {
		name, media string
		length      uint64
		data        []byte
		emit        func(uint64, []byte) error
		want        error
	}{
		"name-empty":    {"", "text/plain", 1, []byte{1}, nop, ErrInvalid},
		"media-empty":   {"a", "", 1, []byte{1}, nop, ErrInvalid},
		"AT-2/too-long": {"a", "text/plain", MaxChunks * ChunkSize, nil, nop, ErrInvalid},
		"short-reader":  {"a", "text/plain", 10, []byte{1}, nop, ErrInvalid},
		"emit-error":    {"a", "text/plain", 1, []byte{1}, func(uint64, []byte) error { return errEmit }, errEmit},
	} {
		if _, err := k.SealAttachment(tc.name, tc.media, tc.length, bytes.NewReader(tc.data), tc.emit); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := k.SealAttachment("a", "text/plain", uint64(MaxChunks*ChunkSize-1), bytes.NewReader(nil), nop); !errors.Is(err, ErrInvalid) {
		t.Fatalf("max length with empty reader: %v", err)
	}
	if _, err := Seal(k, f.keys[0], f.idA, SealParams{VaultLog: f.log1, Author: f.authorA}, login("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := k.SealAttachment("a", "text/plain", 1, bytes.NewReader([]byte{1}), nop); !errors.Is(err, ErrInvalid) {
		t.Fatalf("used key: %v", err)
	}
}

// craftChunk encrypts pt as chunk index of ref with the attachment key (a writer that ignores AT-2).
func craftChunk(t testing.TB, rev *Revision, ref *AttachmentRef, index uint64, last bool, pt []byte) []byte {
	t.Helper()
	c := rev.context()
	katt, err := crypto.Unwrap(c.ik, labelAtt, c.keyAD(ref.ID), ref.Key)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := crypto.CAEADSeal(katt, labelAttachment, c.chunkAD(ref.ID, index, last), pt)
	if err != nil {
		t.Fatal(err)
	}
	ref.Hashes[index] = hash(ct)
	return ct
}

func TestOpenChunkRules(t *testing.T) { // AT-1…AT-3, AT-K1
	f := newFixture(t)
	rev, ref, chunks := f.attachment(t, bytes.Repeat([]byte{7}, ChunkSize+10))
	rev2, ref2, chunks2 := f.attachment(t, []byte("other"))
	clone := func() *AttachmentRef { c := *ref; c.Hashes = append([]Hash(nil), ref.Hashes...); return &c }

	if _, err := rev.OpenChunk(ref, 2, chunks[0]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("index out of range: %v", err)
	}
	if _, err := rev.OpenChunk(ref, 0, make([]byte, MaxChunkCiphertext+1)); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("oversized chunk: %v", err)
	}
	if _, err := rev.OpenChunk(ref, 0, chunks[1]); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("AT-3/reordered: %v", err)
	}
	if _, err := rev2.OpenChunk(ref, 1, chunks[1]); !errorsIs(err, ErrIntegrity, crypto.ErrAuth) {
		t.Fatalf("AT-K1/other-revision: %v", err)
	}
	r := clone()
	r.Hashes[1] = hash(chunks2[0])
	if _, err := rev.OpenChunk(r, 1, chunks2[0]); !errorsIs(err, ErrIntegrity, crypto.ErrAuth) {
		t.Fatalf("AT-1/substituted: %v", err)
	}
	_ = ref2

	r = clone()
	ct := craftChunk(t, rev, r, 0, false, make([]byte, 100))
	if _, err := rev.OpenChunk(r, 0, ct); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("AT-2/short-full-chunk: %v", err)
	}
	r = clone()
	ct = craftChunk(t, rev, r, 0, true, make([]byte, ChunkSize))
	if _, err := rev.OpenChunk(r, 0, ct); !errorsIs(err, ErrIntegrity, crypto.ErrAuth) {
		t.Fatalf("AT-2/last-flag-on-first: %v", err)
	}
	for name, pt := range map[string][]byte{
		"AT-2/no-class":    padTo([]byte{1}, 5000),
		"AT-2/bad-padding": make([]byte, 4096),
		"AT-2/length":      padTo(make([]byte, 11), 4096),
	} {
		r = clone()
		ct = craftChunk(t, rev, r, 1, true, pt)
		if _, err := rev.OpenChunk(r, 1, ct); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r = clone()
	ct = craftChunk(t, rev, r, 1, true, padTo(make([]byte, 10), 8192))
	if _, err := rev.OpenChunk(r, 1, ct); err != nil {
		t.Fatalf("larger power-of-two class must be accepted: %v", err)
	}
}
