package harness_test

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// TestRule_SH11_ForeignVault: the server creates an account of its own, which shares a vault with the user, with a
// genuine log, grant and envelopes. The user's client does not use it and keeps nothing of it until the user accepts
// the owner; its other vaults go on.
func TestRule_SH11_ForeignVault(t *testing.T) {
	n := newNet(t)
	user, mallory := n.create("user"), n.create("mallory")
	user.ask = true
	user.reopen()
	_, err := user.e.LoadKeyring(n.ctx, user.d)
	noErr(t, err)
	user.write(logs.NewID(), loginItem("mine"))
	vault, err := mallory.e.CreateVault(n.ctx, mallory.d, logs.VaultShared, nil)
	noErr(t, err)
	n.back.SetRole(vault, acctOf(user), memserver.RoleWrite)
	noErr(t, mallory.e.Grant(n.ctx, mallory.d, vault, []sync.Share{{Account: acctOf(user), Role: logs.RoleWrite}}))

	before := user.e.State()
	if _, err := user.e.LoadVaultKeys(n.ctx, user.d, vault); !errors.Is(err, sync.ErrNotAccepted) {
		t.Fatalf("keys of a foreign vault: %v", err)
	}
	if _, err := user.e.SyncVault(n.ctx, vault); !errors.Is(err, sync.ErrNotAccepted) {
		t.Fatalf("sync of a foreign vault: %v", err)
	}
	unchanged(t, "foreign vault", before, user.e.State())
	noErr(t, user.sync())
	offer, err := user.e.VaultOffer(n.ctx, vault)
	noErr(t, err)
	_, err = user.e.AcceptOwner(n.ctx, *offer.Owner.Account)
	noErr(t, err)
	_, err = user.e.LoadVaultKeys(n.ctx, user.d, vault)
	noErr(t, err)
	_, err = user.e.SyncVault(n.ctx, vault)
	noErr(t, err)
}
