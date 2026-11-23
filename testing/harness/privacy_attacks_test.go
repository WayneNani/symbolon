package harness_test

// Account deletion is server-enforced (05 §15.1 AD-9): a server that pretends an account is deleted, or deletes it
// unasked, can only withhold its account log. Validation of the objects the account signed then fails closed.

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
)

// goneLogs is a transport that answers every account-log fetch of one account with sync.ErrNotFound, as a server
// does for a deleted account whose log it dropped.
type goneLogs struct {
	sync.Transport
	gone logs.ID
}

func (g goneLogs) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	if id.Kind == logs.KindAccount && id.ID == g.gone {
		return nil, sync.ErrNotFound
	}
	return g.Transport.GetLog(ctx, id, from)
}

// TestRule_AD9_DeletedSigner: alice shares a vault with bob; the server then claims alice is deleted and withholds
// her account log (an error, or an empty log). Bob's client cannot check the entries alice signed: the sync fails
// closed (logs.ErrUnauthorised with sync.ErrPeerLog, or a rollback of the log bob validated before) and bob's state
// does not move. Once the server serves the log again, the vault syncs.
func TestRule_AD9_DeletedSigner(t *testing.T) {
	n := newNet(t)
	alice, bob := n.create("alice"), n.create("bob")
	v := shareVault(t, n, alice, bob)
	gone := n.acct(alice.d)
	bob.reopen()
	before := bob.e.State()
	n.srv.Add(harness.Mutation{Name: "deleted signer", Sel: harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog,
		Kind: logs.KindAccount, ID: gone}, Route: func(_ harness.Call, account logs.ID) sync.Transport {
		return goneLogs{Transport: n.back.Session(account), gone: gone}
	}})
	err := bob.e.SyncVaultLog(n.ctx, v.id)
	wantAny(t, "withheld log", err, logs.ErrUnauthorised)
	if !errors.Is(err, sync.ErrPeerLog) || !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("withheld log not reported as a failed fetch: %v", err)
	}
	unchanged(t, "withheld log", before, bob.e.State())
	n.srv.Reset()
	n.srv.Add(harness.DropAll(harness.Sel{Clients: []string{"bob"}, Op: harness.OpGetLog, Kind: logs.KindAccount, ID: gone}))
	bob.reopen()
	err = bob.e.SyncVaultLog(n.ctx, v.id)
	wantAny(t, "empty log", err, logs.ErrUnauthorised, sync.ErrRollback)
	unchanged(t, "empty log", before, bob.e.State())
	n.srv.Reset()
	noErr(t, bob.e.SyncVaultLog(n.ctx, v.id))
}
