package api_test

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/server/internal/api"
	"github.com/WayneNani/symbolon/server/internal/store"
)

// wantFull checks the refusal of a full quota: ResourceExhausted with the detail that names whose quota it is.
func wantFull(t *testing.T, what string, err error, account bool) {
	t.Helper()
	expect(t, what, err, connect.CodeResourceExhausted)
	var ce *connect.Error
	if !errors.As(err, &ce) || len(ce.Details()) != 1 {
		t.Fatalf("%s: details of %v", what, err)
	}
	d, ok := must(ce.Details()[0].Value()).(*symbolonv1.StorageQuotaExceeded)
	if !ok || d.GetAccount() != account {
		t.Errorf("%s: detail %v", what, d)
	}
}

// TestRule_IQ1_FullQuota: a revision beyond the quota is ResourceExhausted with the detail that tells the vault's quota
// from the account's and both from a rate limit; reading and purging go on.
func TestRule_IQ1_FullQuota(t *testing.T) {
	ctx := context.Background()
	e := newEnvWith(t, func(c *api.Config) { c.Items = store.Quota{Vault: 16 << 10, Account: 20 << 10} })
	alice := e.signUp("alice")
	first, second := randID(), randID()
	for _, v := range []store.ID{first, second} {
		must(alice.vault.CreateVault(ctx, &symbolonv1.CreateVaultRequest{VaultId: v[:]}))
	}
	item := randBytes(16)
	put := func(vault store.ID, item []byte, rev uint64, n int) error {
		_, err := alice.vault.PutItemBlobs(ctx, &symbolonv1.PutItemBlobsRequest{VaultId: vault[:], Blobs: []*symbolonv1.ItemBlob{{ItemId: item, Rev: rev,
			Blob: randBytes(n)}}})
		return err
	}
	if err := put(first, item, 0, 14<<10); err != nil {
		t.Fatal(err)
	}
	wantFull(t, "vault", put(first, item, 1, 4<<10), false)
	wantFull(t, "account", put(second, item, 0, 8<<10), true)
	if err := put(first, item, 1, 256); err != nil {
		t.Fatalf("tombstone: %v", err)
	}
	must(alice.vault.PurgeItem(ctx, &symbolonv1.PurgeItemRequest{VaultId: first[:], ItemId: item, Rev: 1}))
	if err := put(second, item, 0, 8<<10); err != nil {
		t.Fatalf("after the purge: %v", err)
	}
}
