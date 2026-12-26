package store_test

import (
	"testing"

	"github.com/WayneNani/symbolon/server/internal/store"
)

const (
	fullChunk  = 1<<20 + 73
	smallChunk = 4<<10 + 73
)

var bigQuota = store.Quota{Vault: 1 << 40, Account: 1 << 40}

var itemQuota = store.Quota{Vault: store.DefaultItemVaultQuota, Account: store.DefaultItemAccountQuota}

// TestAttachments covers spec/04 AT-7, AT-8 and TR-5 at the store: order, ownership, commit, audited reads, quota,
// cleanup of open uploads and the purge.
func TestAttachments(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.signUp("alice"), w.signUp("bob")
	vault, item, att := rid(), rid(), rid()
	is(t, "vault", w.st.CreateVault(w.ctx, alice.full, vault), nil)
	put := func(m *member, a store.ID, i, size int, q store.Quota) error {
		return w.st.PutAttachmentChunk(w.ctx, m.full, vault, item, a, i, rnd(size), q)
	}
	is(t, "no write right", put(bob, att, 0, smallChunk, bigQuota), store.ErrForbidden)
	is(t, "read privilege only", w.st.PutAttachmentChunk(w.ctx, alice.with(store.VaultRead), vault, item, att, 0,
		rnd(smallChunk), bigQuota), store.ErrForbidden)
	is(t, "first", put(alice, att, 0, fullChunk, bigQuota), nil)
	is(t, "again", put(alice, att, 0, fullChunk, bigQuota), store.ErrConflict)
	is(t, "gap", put(alice, att, 2, smallChunk, bigQuota), store.ErrSequence)
	is(t, "size", put(alice, att, 1, 5000, bigQuota), store.ErrInvalid)
	is(t, "vault quota", put(alice, att, 1, smallChunk, store.Quota{Vault: fullChunk, Account: 1 << 40}), store.ErrRateLimited)
	is(t, "account quota", put(alice, att, 1, smallChunk, store.Quota{Vault: 1 << 40, Account: fullChunk}), store.ErrRateLimited)
	is(t, "exactly the quota", put(alice, att, 1, smallChunk, store.Quota{Vault: fullChunk + smallChunk,
		Account: fullChunk + smallChunk}), nil)
	_, err := w.st.GetAttachmentChunk(w.ctx, alice.full, vault, att, 0)
	is(t, "uncommitted", err, store.ErrNotFound)
	is(t, "commit without write", w.st.CommitAttachment(w.ctx, bob.full, vault, att, 2), store.ErrForbidden)
	is(t, "commit incomplete", w.st.CommitAttachment(w.ctx, alice.full, vault, att, 3), store.ErrSequence)
	is(t, "commit", w.st.CommitAttachment(w.ctx, alice.full, vault, att, 2), nil)
	is(t, "commit again", w.st.CommitAttachment(w.ctx, alice.full, vault, att, 2), nil)
	is(t, "commit other count", w.st.CommitAttachment(w.ctx, alice.full, vault, att, 1), store.ErrConflict)
	c, err := w.st.GetAttachmentChunk(w.ctx, alice.full, vault, att, 1)
	if err != nil || len(c) != smallChunk {
		t.Fatalf("read: %d, %v", len(c), err)
	}
	_, err = w.st.GetAttachmentChunk(w.ctx, bob.full, vault, att, 1)
	is(t, "stranger reads", err, store.ErrNotFound)
	if n := w.count("select count(*) from app.audit_log where table_name = 'attachments'"); n < 3 {
		t.Fatalf("attachment audit rows: %d", n)
	}

	// Uploads not committed within 24 hours are deleted.
	open := rid()
	is(t, "open upload", put(alice, open, 0, smallChunk, bigQuota), nil)
	if n, err := w.st.PurgeAttachments(w.ctx); err != nil || n != 0 {
		t.Fatalf("fresh upload purged: %d, %v", n, err)
	}
	if _, err := w.db.Admin.Exec(w.ctx, "update app.attachments set created_at = now() - interval '25 hours' where id = $1",
		open); err != nil {
		t.Fatal(err)
	}
	if n, err := w.st.PurgeAttachments(w.ctx); err != nil || n != 1 {
		t.Fatalf("old upload: %d, %v", n, err)
	}
	if n := w.count("select count(*) from app.attachment_chunks where attachment_id = $1", open); n != 0 {
		t.Fatalf("chunks of the purged upload: %d", n)
	}

	// Purge of an item (TR-5).
	for rev := range int64(2) {
		is(t, "blob", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: rev},
			Blob: []byte{byte(rev)}}), nil)
	}
	// Race losers (spec/04 SY-6) below the tombstone's revision go with the purge, those at its revision stay.
	for rev := range int64(2) {
		is(t, "loser", w.st.PutItemBlobs(w.ctx, alice.full, vault, itemQuota, store.ItemBlob{ItemRef: store.ItemRef{Item: item, Rev: rev},
			Blob: []byte{byte(rev + 10)}}), nil)
	}
	is(t, "purge without write", w.st.PurgeItem(w.ctx, bob.full, vault, item, 1), store.ErrForbidden)
	is(t, "purge unknown item", w.st.PurgeItem(w.ctx, alice.full, vault, rid(), 1), store.ErrNotFound)
	is(t, "purge rev 0", w.st.PurgeItem(w.ctx, alice.full, vault, item, 0), store.ErrSequence)
	is(t, "purge older", w.st.PurgeItem(w.ctx, alice.full, vault, item, 0), store.ErrSequence)
	is(t, "purge", w.st.PurgeItem(w.ctx, alice.full, vault, item, 1), nil)
	if n := w.count("select count(*) from app.item_blobs where item_id = $1 and rev = 1", item); n != 2 {
		t.Fatalf("revisions after purge: %d", n)
	}
	if n := w.count("select count(*) from app.item_blobs where item_id = $1", item); n != 2 {
		t.Fatalf("revisions after purge: %d", n)
	}
	if n := w.count("select count(*) from app.attachments where item_id = $1", item); n != 0 {
		t.Fatalf("attachments after purge: %d", n)
	}
}

// TestDeleteAccountAttachments: deleting an account deletes the attachments of the vaults only it was a member of
// (spec/05 AD-3), chunks included.
func TestDeleteAccountAttachments(t *testing.T) {
	w := newWorld(t)
	alice := w.signUp("alice")
	vault, item, att := rid(), rid(), rid()
	is(t, "vault", w.st.CreateVault(w.ctx, alice.full, vault), nil)
	is(t, "chunk", w.st.PutAttachmentChunk(w.ctx, alice.full, vault, item, att, 0, rnd(smallChunk), bigQuota), nil)
	is(t, "commit", w.st.CommitAttachment(w.ctx, alice.full, vault, att, 1), nil)
	is(t, "delete", w.st.DeleteAccount(w.ctx, alice.full, alice.authority), nil)
	if n := w.count("select count(*) from app.attachments where vault_id = $1", vault); n != 0 {
		t.Fatalf("attachments left: %d", n)
	}
	if n := w.count("select count(*) from app.attachment_chunks where vault_id = $1", vault); n != 0 {
		t.Fatalf("chunks left: %d", n)
	}
}
