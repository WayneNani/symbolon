package e2e_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestAttachmentsTrashHistory: over TLS and Postgres a device uploads an attachment in chunks, downloads and
// verifies it, keeps it across an edit, reads the verified history, moves the item to the trash, restores it,
// purges it for good; a fresh device then follows the chain with the purged revisions dropped (spec/04 §4–§6,
// HD-5a), and a history the server drops is reported as withheld (HI-4).
func TestAttachmentsTrashHistory(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice := w.newAccount("alice")
	data := make([]byte, items.ChunkSize+12345)
	_, _ = rand.Read(data)

	// Upload in chunks (AT-6) under the key of the revision that carries the reference.
	item := logs.NewID()
	k := alice.e.VaultState(alice.vault).NextRevisionKey(items.ID(item))
	ref, err := sync.UploadAttachment(ctx, alice.s, alice.vault, k, "scan.pdf", "application/pdf", uint64(len(data)),
		bytes.NewReader(data))
	ok(t, err)
	pos, epoch := alice.e.Position(alice.vault)
	tk, err := alice.e.Keys().TK(items.ID(alice.vault), epoch)
	ok(t, err)
	file := &items.Plain{Type: items.TypeFile, Title: "Passport", Attachments: []items.AttachmentRef{*ref}}
	s, err := items.Seal(k, tk, alice.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: alice.e.Author()}, file)
	ok(t, err)
	step, err := alice.e.NextHead(alice.vault, alice.d.Identity(), []*items.Sealed{s})
	ok(t, err)
	_, err = alice.e.WriteHead(ctx, alice.vault, step, []*items.Sealed{s})
	ok(t, err)

	download := func() []byte {
		t.Helper()
		rev, err := alice.e.Open(alice.vault, item)
		ok(t, err)
		p, err := rev.Plain()
		ok(t, err)
		var out bytes.Buffer
		ok(t, sync.DownloadAttachment(ctx, alice.s, alice.vault, rev, &p.Attachments[0], &out))
		return out.Bytes()
	}
	if !bytes.Equal(download(), data) {
		t.Fatal("downloaded data differs")
	}

	// An edit and a move to the trash carry the attachment over (AT-4), a restore brings the item back (TR-1, TR-2).
	carry := func(mod func(p *items.Plain)) {
		t.Helper()
		cur, err := alice.e.Open(alice.vault, item)
		ok(t, err)
		p, err := cur.Plain()
		ok(t, err)
		k := alice.e.VaultState(alice.vault).NextRevisionKey(items.ID(item))
		refs, err := k.CarryAttachments(cur, p.Attachments)
		ok(t, err)
		q := *p
		q.Attachments = refs
		mod(&q)
		pos, epoch := alice.e.Position(alice.vault)
		s, err := items.Seal(k, tk, alice.d.Identity(), items.SealParams{Epoch: epoch, VaultLog: pos, Author: alice.e.Author()}, &q)
		ok(t, err)
		step, err := alice.e.NextHead(alice.vault, alice.d.Identity(), []*items.Sealed{s})
		ok(t, err)
		_, err = alice.e.WriteHead(ctx, alice.vault, step, []*items.Sealed{s})
		ok(t, err)
	}
	carry(func(p *items.Plain) { p.Notes = "renewed 2026" })
	carry(func(p *items.Plain) { p.Trashed = 1_800_000_000 })
	carry(func(p *items.Plain) { p.Trashed = 0 })
	if !bytes.Equal(download(), data) {
		t.Fatal("attachment lost across revisions")
	}
	cur, hist, err := alice.e.History(ctx, alice.vault, item, items.HistoryDepth)
	ok(t, err)
	if cur.Header.Rev != 3 || len(hist) != 3 {
		t.Fatalf("history: rev %d, %d previous", cur.Header.Rev, len(hist))
	}
	a, err := hist[2].Plain()
	ok(t, err)
	b, err := cur.Plain()
	ok(t, err)
	if d := items.Diff(a, b); len(d) != 1 || d[0].Path != "notes" || !d[0].Secret {
		t.Fatalf("diff: %+v", d)
	}

	// A history the server drops (or a malicious writer's PurgeItem on a live item) is reported as withheld.
	other := logs.NewID()
	alice.write(other, "v0")
	alice.write(other, "v1")
	alice.write(other, "v2")
	ok(t, alice.s.PurgeItem(ctx, alice.vault, other, 2))
	if _, hist, err := alice.e.History(ctx, alice.vault, other, items.HistoryDepth); !errors.Is(err, sync.ErrMissing) || len(hist) != 0 {
		t.Fatalf("withheld history: %d, %v", len(hist), err)
	}

	// Purge for good (TR-4, TR-5): tombstone through a head, then the server drops the rest and the chunks.
	alice.writeIn(alice.vault, item, &items.Plain{Type: items.TypeTombstone})
	ok(t, alice.s.PurgeItem(ctx, alice.vault, item, 4))
	if _, err := alice.s.GetChunk(ctx, alice.vault, logs.ID(ref.ID), 0); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("chunk after purge: %v", err)
	}

	// A fresh device of the account follows the whole chain: the purged revisions of the tombstoned item are
	// accepted from their triples (HD-5a); the live item whose history the server dropped is not.
	fresh := w.device(alice.d, alice.s, sync.JoinedGenesis, sync.StatusConfirmed)
	_, err = fresh.e.LoadKeyring(ctx, alice.d)
	ok(t, err)
	if _, err := fresh.e.SyncVault(ctx, fresh.vault); !errors.Is(err, sync.ErrMissing) {
		t.Fatalf("fresh device with a dropped live history: %v", err)
	}
}

// TestPurgeFollowedByFreshDevice: without a dropped live history a fresh device follows a chain whose purged item
// lost its older revisions and attachments (HD-5a).
func TestPurgeFollowedByFreshDevice(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice := w.newAccount("alice")
	item, keep := logs.NewID(), logs.NewID()
	alice.write(item, "secret v0")
	alice.write(item, "secret v1")
	alice.write(keep, "kept")
	alice.writeIn(alice.vault, item, &items.Plain{Type: items.TypeTombstone})
	ok(t, alice.s.PurgeItem(ctx, alice.vault, item, 2))
	fresh := w.device(alice.d, alice.s, sync.JoinedGenesis, sync.StatusConfirmed)
	_, err := fresh.e.LoadKeyring(ctx, alice.d)
	ok(t, err)
	_, err = fresh.e.SyncVault(ctx, fresh.vault)
	ok(t, err)
	rev, err := fresh.e.Open(fresh.vault, item)
	ok(t, err)
	if !rev.IsTombstone() {
		t.Fatal("purged item is not a tombstone")
	}
	if fresh.read(keep) != "kept" {
		t.Fatal("other item lost")
	}
}

// TestRaceLoserEndToEnd is OI-77 against Postgres: a writer loses the head race after its blob of (item, rev) was
// stored. The loser stays at the server as a candidate no head references (SY-6); the item stays writable for the
// loser and the winner, a fresh device fetches the accepted revisions by hash and the history skips the loser.
func TestRaceLoserEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice := w.newAccount("alice")
	other := w.device(alice.d, alice.s, sync.JoinedGenesis, sync.StatusConfirmed)
	_, err := other.e.LoadKeyring(ctx, alice.d)
	ok(t, err)
	item := logs.NewID()
	alice.write(item, "v0")
	_, err = other.e.SyncVault(ctx, other.vault)
	ok(t, err)

	// other seals revision 1 on the current head; alice moves the head first.
	vs := other.e.VaultState(other.vault)
	pos, epoch := other.e.Position(other.vault)
	tk, err := other.e.Keys().TK(items.ID(other.vault), epoch)
	ok(t, err)
	loser, err := items.Seal(vs.NextRevisionKey(items.ID(item)), tk, alice.d.Identity(),
		items.SealParams{Epoch: epoch, VaultLog: pos, Author: other.e.Author()},
		&items.Plain{Type: items.TypeLogin, Title: "loser"})
	ok(t, err)
	step, err := other.e.NextHead(other.vault, alice.d.Identity(), []*items.Sealed{loser})
	ok(t, err)
	alice.write(logs.NewID(), "moves the head")
	if _, err := other.e.WriteHead(ctx, other.vault, step, []*items.Sealed{loser}); !errors.Is(err, sync.ErrConflict) {
		t.Fatalf("lost race: %v", err)
	}
	lost := sync.BlobRef{Item: item, Rev: 1, Hash: logs.Hash(loser.Triple().Blob)}
	got, err := alice.s.GetBlobs(ctx, alice.vault, []sync.BlobRef{lost})
	ok(t, err)
	if len(got) != 0 {
		t.Fatal("the blob was stored without its head (SY-12)")
	}
	ok(t, other.s.PutBlobs(ctx, other.vault, sync.BlobData{Item: item, Rev: 1, Bytes: loser.Bytes})) // it went alone

	// Both writers keep writing the item.
	_, err = other.e.SyncVault(ctx, other.vault)
	ok(t, err)
	other.write(item, "v1")
	if alice.read(item) != "v1" {
		t.Fatal("alice does not see v1")
	}
	alice.write(item, "v2")
	if other.read(item) != "v2" {
		t.Fatal("other does not see v2")
	}

	// The loser is stored and served by its hash; a fresh device and the history see only accepted revisions.
	got, err = alice.s.GetBlobs(ctx, alice.vault, []sync.BlobRef{lost})
	ok(t, err)
	if len(got) != 1 || !bytes.Equal(got[0].Bytes, loser.Bytes) {
		t.Fatalf("loser not served by hash: %d blobs", len(got))
	}
	fresh := w.device(alice.d, alice.s, sync.JoinedGenesis, sync.StatusConfirmed)
	_, err = fresh.e.LoadKeyring(ctx, alice.d)
	ok(t, err)
	if fresh.read(item) != "v2" {
		t.Fatal("fresh device does not see v2")
	}
	_, hist, err := fresh.e.History(ctx, fresh.vault, item, 10)
	ok(t, err)
	if len(hist) != 2 {
		t.Fatalf("history: %d revisions", len(hist))
	}
	for i, want := range []string{"v1", "v0"} {
		p, err := hist[i].Plain()
		ok(t, err)
		if p.Title != want {
			t.Fatalf("history %d: %q", i, p.Title)
		}
	}
}
