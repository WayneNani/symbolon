package harness_test

// Attacks on attachments, trash and history (spec/04 §4–§7, AP 2.6). Each subtest violates exactly one rule.

import (
	"bytes"
	"context"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestRule_HI_History: the server serves manipulated previous revisions of an item; the reader follows only the
// revision chain of its accepted revision (HI-1, HI-2, HI-4; 04 §7 T1, T6).
func TestRule_HI_History(t *testing.T) {
	w := newItemsWorld(t)
	item := itemsRandomID()
	r0 := w.seal(t, item, 0, itemsLogin("v0", "https://a.example.org"))
	r1 := w.seal(t, item, 1, itemsLogin("v1", "https://a.example.org"))
	r2 := w.seal(t, item, 2, itemsLogin("v2", "https://a.example.org"))
	cur, err := w.reader.Open(w.vault, r2.Bytes)
	noErr(t, err)
	honest := items.BlobMap{r0.Hash: r0.Bytes, r1.Hash: r1.Bytes}
	if got, err := w.reader.History(cur, items.HistoryDepth, honest); err != nil || len(got) != 2 {
		t.Fatalf("honest history: %d, %v", len(got), err)
	}
	// A validly signed revision 1 that lost the race for the position (same number, same prev, other content).
	loser := w.seal(t, item, 1, itemsLogin("loser", "https://a.example.org"))
	other := w.seal(t, itemsRandomID(), 1, itemsLogin("x", "https://a.example.org"))
	for name, tc := range map[string]struct {
		blobs items.BlobSource
		want  error
	}{
		"T1/withheld":            {items.BlobMap{r0.Hash: r0.Bytes}, items.ErrMissing},
		"T6/race-loser-swapped":  {items.BlobMap{r1.Hash: loser.Bytes, r0.Hash: r0.Bytes}, items.ErrIntegrity},
		"T6/reordered":           {items.BlobMap{r1.Hash: r0.Bytes, r0.Hash: r1.Bytes}, items.ErrIntegrity},
		"T6/other-item":          {items.BlobMap{r1.Hash: other.Bytes, r0.Hash: r0.Bytes}, items.ErrIntegrity},
		"T6/older-withheld-only": {items.BlobMap{r1.Hash: r1.Bytes}, items.ErrMissing},
	} {
		_, err := w.reader.History(cur, items.HistoryDepth, tc.blobs)
		itemsWant(t, name, err, tc.want)
	}
}

// chunkServer serves fixed chunk ciphertexts by index (a server that answers what it likes).
type chunkServer struct{ chunks map[uint64][]byte }

func (c chunkServer) PutChunk(context.Context, logs.ID, logs.ID, logs.ID, uint64, []byte) error {
	return nil
}
func (c chunkServer) CommitAttachment(context.Context, logs.ID, logs.ID, uint64) error { return nil }
func (c chunkServer) PurgeItem(context.Context, logs.ID, logs.ID, uint64) error        { return nil }
func (c chunkServer) GetChunk(_ context.Context, _, _ logs.ID, i uint64) ([]byte, error) {
	b, ok := c.chunks[i]
	if !ok {
		return nil, sync.ErrNotFound
	}
	return b, nil
}

// sealFile seals data as an attachment of a new revision of item and returns the opened revision, its ref and
// the chunks.
func (w *itemsWorld) sealFile(t *testing.T, item items.ID, rev uint64, data []byte) (*items.Revision, *items.AttachmentRef, [][]byte) {
	t.Helper()
	k := items.NewRevisionKey(w.vault, item, rev, w.prev(item, rev))
	var chunks [][]byte
	ref, err := k.SealAttachment("f.bin", "application/octet-stream", uint64(len(data)), bytes.NewReader(data),
		func(_ items.ID, _ uint64, c []byte) error {
			chunks = append(chunks, c)
			return nil
		})
	noErr(t, err)
	s, err := items.Seal(k, w.keys[0], w.a, items.SealParams{VaultLog: w.log1, Author: w.authorA},
		&items.Plain{Type: items.TypeFile, Attachments: []items.AttachmentRef{*ref}})
	noErr(t, err)
	w.sealed[item] = map[uint64]items.Hash{rev: s.Hash}
	r, err := w.reader.Open(w.vault, s.Bytes)
	noErr(t, err)
	p, err := r.Plain()
	noErr(t, err)
	return r, &p.Attachments[0], chunks
}

// TestRule_AT_Chunks: the server manipulates the chunks of an attachment; the reader checks every chunk against
// the hash list of the authenticated reference and the AD (AT-1…AT-3, AT-10; 04 §7 T1–T5).
func TestRule_AT_Chunks(t *testing.T) {
	w := newItemsWorld(t)
	item := itemsRandomID()
	data := bytes.Repeat([]byte{0x5a}, 2*items.ChunkSize+100)
	_, _, oldChunks := w.sealFile(t, item, 0, bytes.Repeat([]byte{0x11}, 2*items.ChunkSize+100))
	rev, ref, chunks := w.sealFile(t, item, 1, data)
	_, _, foreign := w.sealFile(t, itemsRandomID(), 0, bytes.Repeat([]byte{0x22}, 2*items.ChunkSize+100))
	serve := func(cs ...[]byte) chunkServer {
		m := map[uint64][]byte{}
		for i, c := range cs {
			if c != nil {
				m[uint64(i)] = c
			}
		}
		return chunkServer{m}
	}
	var out bytes.Buffer
	noErr(t, sync.DownloadAttachment(context.Background(), serve(chunks...), logs.ID(w.vault), rev, ref, &out))
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("honest download differs")
	}
	flipped := bytes.Clone(chunks[1])
	flipped[100] ^= 1
	for name, tc := range map[string]struct {
		srv  chunkServer
		want error
	}{
		"T1/withheld":         {serve(chunks[0], nil, chunks[2]), sync.ErrMissing},
		"T2/older-attachment": {serve(oldChunks...), items.ErrIntegrity},
		"T3/reordered":        {serve(chunks[1], chunks[0], chunks[2]), items.ErrIntegrity},
		"T4/truncated":        {serve(chunks[0], chunks[1]), sync.ErrMissing},
		"T4/early-last-chunk": {serve(chunks[0], chunks[1], chunks[1]), items.ErrIntegrity},
		"T5/other-item":       {serve(chunks[0], foreign[1], chunks[2]), items.ErrIntegrity},
		"LP05/flipped-bit":    {serve(chunks[0], flipped, chunks[2]), items.ErrIntegrity},
		"oversized-chunk":     {serve(chunks[0], append(bytes.Clone(chunks[1]), 0), chunks[2]), items.ErrIntegrity},
		"chunk-above-the-max": {serve(chunks[0], make([]byte, items.MaxChunkCiphertext+1), chunks[2]), items.ErrIntegrity},
	} {
		err := sync.DownloadAttachment(context.Background(), tc.srv, logs.ID(w.vault), rev, ref, &bytes.Buffer{})
		itemsWant(t, name, err, tc.want)
	}
	if len(chunks[2]) >= len(chunks[0]) || len(chunks[2])-crypto.Overhead != 4096 {
		t.Fatalf("last chunk %d bytes: not padded to the smallest class", len(chunks[2]))
	}
}

// TestRule_TR_Trash: the trash state is part of the authenticated plaintext; a server cannot undo a move to the
// trash by serving the earlier revision or the earlier head (TR-1, HD-2, HD-7; 04 §7 T7, T9).
func TestRule_TR_Trash(t *testing.T) {
	w := newItemsWorld(t)
	item := itemsRandomID()
	r0 := w.seal(t, item, 0, itemsLogin("mail", "https://mail.example.org"))
	g := w.commit(t, w.a, w.authorA, w.log1, r0)
	trashed := itemsLogin("mail", "https://mail.example.org")
	trashed.Trashed = 1_700_000_000
	r1 := w.seal(t, item, 1, trashed)
	s1 := w.commit(t, w.a, w.authorA, w.log1, r1)

	// The pre-trash bytes under the trashed revision's hash.
	fresh := items.NewVaultState(w.vault)
	_, err := fresh.AcceptChain(w.reader, []items.Step{g, s1}, items.BlobMap{r0.Hash: r0.Bytes, r1.Hash: r0.Bytes})
	itemsWant(t, "T9/pre-trash-bytes", err, items.ErrIntegrity)
	// The head before the move, served again as the newest.
	_, err = w.state.AcceptChain(w.reader, []items.Step{g}, w.blobs)
	itemsWant(t, "T7/head-before-trash", err, items.ErrRollback)
	// A reader of the honest chain sees the item in the trash.
	revs, err := items.NewVaultState(w.vault).AcceptChain(w.reader, []items.Step{g, s1}, w.blobs)
	noErr(t, err)
	p, err := revs[1].Plain()
	noErr(t, err)
	if !p.InTrash() {
		t.Fatal("trash state lost")
	}
}

// TestRule_HD5a_PurgedItems: a device that missed a purge accepts the dropped revisions only for an item whose
// newest revision in the chain is a tombstone; a server that drops the older revisions of a live item (or a
// malicious writer's PurgeItem) is detected (HD-5a, TR-5; 04 §7 T8).
func TestRule_HD5a_PurgedItems(t *testing.T) {
	n := newNet(t)
	alice := n.create("alice")
	phone := alice.pair("phone")
	live, gone := logs.NewID(), logs.NewID()
	alice.write(live, itemsLogin("live", "https://l.example.org"))
	alice.write(gone, itemsLogin("gone", "https://g.example.org"))
	_, err := phone.e.SyncVault(n.ctx, phone.vault)
	noErr(t, err)

	trashed := itemsLogin("gone", "https://g.example.org")
	trashed.Trashed = n.clock
	alice.write(gone, trashed)
	alice.write(gone, &items.Plain{Type: items.TypeTombstone})
	srv := n.back.Session(n.acct(alice.d))
	noErr(t, srv.PurgeItem(n.ctx, alice.vault, gone, 2))
	// The phone restarts (it holds no blobs; revision 0 of the purged item is gone at the server) and syncs.
	phone.reopen()
	_, err = phone.e.LoadKeyring(n.ctx, phone.d)
	noErr(t, err)
	if _, err := phone.e.SyncVault(n.ctx, phone.vault); err != nil {
		t.Fatalf("purged item: %v", err)
	}

	// The server drops the older revisions of a live item.
	alice.write(live, itemsLogin("live 2", "https://l.example.org"))
	alice.write(live, itemsLogin("live 3", "https://l.example.org"))
	noErr(t, srv.PurgeItem(n.ctx, alice.vault, live, 2))
	before := phone.e.State()
	_, err = phone.e.SyncVault(n.ctx, phone.vault)
	wantAny(t, "T8/live-item-purged", err, sync.ErrMissing)
	unchanged(t, "T8/live-item-purged", before, phone.e.State())
}
