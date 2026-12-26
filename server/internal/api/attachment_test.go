package api_test

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// Chunk ciphertext sizes (spec/04 AT-7): a full chunk and the smallest padded last chunk.
const (
	fullChunk  = 1<<20 + 73
	smallChunk = 4<<10 + 73
)

func putChunk(c *client, vault, item, att store.ID, index uint32, size int) error {
	_, err := c.attach.PutAttachmentChunk(context.Background(), req(&symbolonv1.PutAttachmentChunkRequest{
		VaultId: vault[:], ItemId: item[:], AttachmentId: att[:], Index: index, Chunk: randBytes(size)}))
	return err
}

func commit(c *client, vault, att store.ID, chunks uint32) error {
	_, err := c.attach.CommitAttachment(context.Background(), req(&symbolonv1.CommitAttachmentRequest{
		VaultId: vault[:], AttachmentId: att[:], Chunks: chunks}))
	return err
}

func getChunk(c *client, vault, att store.ID, index uint32) ([]byte, error) {
	res, err := c.attach.GetAttachmentChunk(context.Background(), req(&symbolonv1.GetAttachmentChunkRequest{
		VaultId: vault[:], AttachmentId: att[:], Index: index}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetChunk(), nil
}

func purge(c *client, vault, item store.ID, rev uint64) error {
	_, err := c.vault.PurgeItem(context.Background(), req(&symbolonv1.PurgeItemRequest{VaultId: vault[:],
		ItemId: item[:], Rev: rev}))
	return err
}

// attachmentCalls are the access-matrix rows of AttachmentService and PurgeItem (server/README.md).
func attachmentCalls(t *testing.T, owner *client, vault, item store.ID) map[string]call {
	t.Helper()
	// The attachments belong to another item than the one the purge row purges (it would drop them).
	upload, done, attItem := randID(), randID(), randID()
	must(0, putChunk(owner, vault, attItem, upload, 0, smallChunk))
	must(0, putChunk(owner, vault, attItem, done, 0, smallChunk))
	must(0, commit(owner, vault, done, 1))
	must(owner.vault.PutItemBlobs(context.Background(), req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:],
		Blobs: []*symbolonv1.ItemBlob{{ItemId: item[:], Rev: 1, Blob: []byte("tomb")}}})))
	return map[string]call{
		"PurgeItem of an item of the owner's vault": {"symbolon.v1.VaultService.PurgeItem", func(ctx context.Context, p *client) error {
			return purge(p, vault, item, 1)
		}},
		"PutAttachmentChunk of a new attachment in the owner's vault": {"symbolon.v1.AttachmentService.PutAttachmentChunk", func(ctx context.Context, p *client) error {
			return putChunk(p, vault, attItem, randID(), 0, smallChunk)
		}},
		"CommitAttachment of the owner's upload": {"symbolon.v1.AttachmentService.CommitAttachment", func(ctx context.Context, p *client) error {
			return commit(p, vault, upload, 1)
		}},
		"GetAttachmentChunk of a committed attachment of the owner's vault": {"symbolon.v1.AttachmentService.GetAttachmentChunk", func(ctx context.Context, p *client) error {
			_, err := getChunk(p, vault, done, 0)
			return err
		}},
	}
}

// newVault creates a vault of c and returns its id.
func newVault(t *testing.T, c *client) store.ID {
	t.Helper()
	v := randID()
	must(c.vault.CreateVault(context.Background(), req(&symbolonv1.CreateVaultRequest{VaultId: v[:]})))
	return v
}

// TestAttachmentFlow: upload in order, commit, download; every rule of AT-7 refused with its code.
func TestAttachmentFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice, bob := e.signUp("alice"), e.signUp("bob")
	vault, item, att := newVault(t, alice), randID(), randID()
	if _, err := e.db.Admin.Exec(ctx, "insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'write')",
		vault, bob.account); err != nil {
		t.Fatal(err)
	}

	expect(t, "first chunk", putChunk(alice, vault, item, att, 0, fullChunk), 0)
	expect(t, "same index again", putChunk(alice, vault, item, att, 0, fullChunk), connect.CodeAborted)
	expect(t, "gap", putChunk(alice, vault, item, att, 2, smallChunk), connect.CodeFailedPrecondition)
	expect(t, "index without upload", putChunk(alice, vault, item, randID(), 1, smallChunk), connect.CodeFailedPrecondition)
	expect(t, "other item", putChunk(alice, vault, randID(), att, 1, smallChunk), connect.CodeInvalidArgument)
	expect(t, "other uploader", putChunk(bob, vault, item, att, 1, smallChunk), connect.CodePermissionDenied)
	expect(t, "not a padded class", putChunk(alice, vault, item, att, 1, smallChunk+1), connect.CodeInvalidArgument)
	expect(t, "below the smallest class", putChunk(alice, vault, item, att, 1, smallChunk-1), connect.CodeInvalidArgument)
	_, err := getChunk(alice, vault, att, 0)
	expect(t, "uncommitted read", err, connect.CodeNotFound)
	expect(t, "commit too early", commit(alice, vault, att, 2), connect.CodeFailedPrecondition)
	expect(t, "last chunk", putChunk(alice, vault, item, att, 1, smallChunk), 0)
	expect(t, "commit by another writer", commit(bob, vault, att, 2), connect.CodeNotFound)
	expect(t, "commit with fewer chunks", commit(alice, vault, att, 1), connect.CodeFailedPrecondition)
	expect(t, "commit", commit(alice, vault, att, 2), 0)
	expect(t, "commit again", commit(alice, vault, att, 2), 0)
	expect(t, "commit again with another count", commit(alice, vault, att, 3), connect.CodeAborted)
	expect(t, "chunk after commit", putChunk(alice, vault, item, att, 2, smallChunk), connect.CodeInvalidArgument)
	for i, size := range []int{fullChunk, smallChunk} {
		got, err := getChunk(bob, vault, att, uint32(i))
		if err != nil || len(got) != size {
			t.Fatalf("chunk %d: %d bytes, %v", i, len(got), err)
		}
	}
	_, err = getChunk(alice, vault, att, 2)
	expect(t, "missing chunk", err, connect.CodeNotFound)
	_, err = getChunk(e.signUp("carol"), vault, att, 0)
	expect(t, "stranger", err, connect.CodePermissionDenied)

	// A short chunk before the last cannot be committed.
	short := randID()
	must(0, putChunk(alice, vault, item, short, 0, smallChunk))
	must(0, putChunk(alice, vault, item, short, 1, smallChunk))
	expect(t, "short chunk before the last", commit(alice, vault, short, 2), connect.CodeInvalidArgument)

	// Every fetch is audited.
	var n int
	if err := e.db.Admin.QueryRow(ctx, "select count(*) from app.access_log where kind = 'attachment-chunk' and vault_id = $1",
		vault).Scan(&n); err != nil || n != 2 {
		t.Fatalf("fetch audit rows: %d, %v", n, err)
	}
}

// TestAttachmentQuota: the vault quota and the account quota both bound uploads, uncommitted chunks included (AT-8).
func TestAttachmentQuota(t *testing.T) {
	e := newEnvWith(t, func(c *api.Config) { c.Attachments = store.Quota{Vault: 2 * smallChunk, Account: 3 * smallChunk} })
	alice := e.signUp("alice")
	v1, v2, item := newVault(t, alice), newVault(t, alice), randID()
	a := randID()
	expect(t, "first", putChunk(alice, v1, item, a, 0, smallChunk), 0)
	expect(t, "up to the vault quota", putChunk(alice, v1, item, randID(), 0, smallChunk), 0)
	expect(t, "over the vault quota", putChunk(alice, v1, item, randID(), 0, smallChunk), connect.CodeResourceExhausted)
	expect(t, "another vault, up to the account quota", putChunk(alice, v2, item, randID(), 0, smallChunk), 0)
	expect(t, "over the account quota", putChunk(alice, v2, item, randID(), 0, smallChunk), connect.CodeResourceExhausted)
}

// TestPurgeItem: the purge keeps only the newest revision and drops the item's attachments (TR-5).
func TestPurgeItem(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.signUp("alice")
	vault, item, other := newVault(t, alice), randID(), randID()
	for rev := range uint64(3) {
		must(alice.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: item[:], Rev: rev,
			Blob: []byte{byte(rev)}}}})))
	}
	must(alice.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: other[:], Blob: []byte("o")}}})))
	att, keep := randID(), randID()
	must(0, putChunk(alice, vault, item, att, 0, smallChunk))
	must(0, commit(alice, vault, att, 1))
	must(0, putChunk(alice, vault, other, keep, 0, smallChunk))
	must(0, commit(alice, vault, keep, 1))

	expect(t, "unknown item", purge(alice, vault, randID(), 1), connect.CodeNotFound)
	expect(t, "not the newest", purge(alice, vault, item, 1), connect.CodeFailedPrecondition)
	expect(t, "beyond the newest", purge(alice, vault, item, 3), connect.CodeFailedPrecondition)
	_, err := alice.vault.PurgeItem(ctx, req(&symbolonv1.PurgeItemRequest{VaultId: vault[:], ItemId: item[:]}))
	expect(t, "rev 0", err, connect.CodeInvalidArgument)
	expect(t, "purge", purge(alice, vault, item, 2), 0)
	expect(t, "purge again", purge(alice, vault, item, 2), 0)

	res := must(alice.vault.GetItemBlobs(ctx, req(&symbolonv1.GetItemBlobsRequest{VaultId: vault[:], Refs: []*symbolonv1.ItemRef{
		{ItemId: item[:], Rev: 0, BlobHash: blobHash("\x00")}, {ItemId: item[:], Rev: 1, BlobHash: blobHash("\x01")},
		{ItemId: item[:], Rev: 2, BlobHash: blobHash("\x02")}, {ItemId: other[:], Rev: 0, BlobHash: blobHash("o")}}})))
	if len(res.Msg.GetBlobs()) != 2 || res.Msg.GetBlobs()[0].GetRev()+res.Msg.GetBlobs()[1].GetRev() != 2 {
		t.Fatalf("after purge: %d blobs", len(res.Msg.GetBlobs()))
	}
	_, err = getChunk(alice, vault, att, 0)
	expect(t, "purged attachment", err, connect.CodeNotFound)
	if _, err := getChunk(alice, vault, keep, 0); err != nil {
		t.Fatalf("attachment of another item: %v", err)
	}
	// A purged revision number can be written again only as the next revision.
	_, err = alice.vault.PutItemBlobs(ctx, req(&symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: item[:], Rev: 3, Blob: []byte{3}}}}))
	expect(t, "next revision after the purge", err, 0)
}
