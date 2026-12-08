package e2e_test

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// appendVaultEntry appends one entry signed by x after its synced copy of a vault log.
func appendVaultEntry(t *testing.T, x *dev, vault logs.ID, typ string, body any) {
	t.Helper()
	ok(t, x.e.SyncVaultLog(x.w.ctx, vault))
	l := x.e.VaultLog(vault)
	last, _ := l.Entry(l.Len() - 1)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: logs.LogID{Kind: logs.KindVault, ID: vault}, Seq: l.Len(), Prev: &h,
		Type: typ, Body: body, Signers: []logs.Signer{{Account: x.d.Log().Account(), Ref: x.d.Log().Head()}}})
	ok(t, err)
	ok(t, x.e.AppendVault(x.w.ctx, vault, []*logs.Entry{en.Sign(x.d.Identity())}))
}

// TestVaultForkEndToEnd (03 FR-6…FR-8, 05 §5.1, OI-16) over TLS and Postgres: alice lowers carol's role in a shared
// vault; the operator then restores the vault log from a backup taken before (the rows from that position on are
// gone) and bob, an admin on the restored log, rotates the vault. Alice's device stops using the vault (FR-6),
// refuses to switch without a resolution, and resolves the fork: the server's branch gets the resolve-fork, carol's
// lowered role and a rotation. Bob and carol continue on it; alice's device switched with its resolution.
func TestVaultForkEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice, bob, carol := w.newAccount("alice"), w.newAccount("bob"), w.newAccount("carol")
	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	w.join(alice, bob, ref.Org)
	w.join(alice, carol, ref.Org)
	vault, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = alice.e.SyncVault(ctx, vault)
	ok(t, err)
	alice.writeIn(vault, logs.NewID(), note("wifi"))
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: bob.d.Log().Account(), Role: logs.RoleAdmin},
		{Account: carol.d.Log().Account(), Role: logs.RoleAdmin}}))
	for _, x := range []*dev{alice, bob, carol} {
		if got, err := x.titles(vault); err != nil || len(got) != 1 {
			t.Fatalf("before: %v %v", got, err)
		}
	}
	f := alice.e.VaultLog(vault).Len()
	appendVaultEntry(t, alice, vault, logs.TypeSetRole, logs.VaultSetRoleBody{Principal: carol.d.Log().Account(),
		Role: logs.RoleWrite})
	_, err = alice.titles(vault)
	ok(t, err)
	_, err = w.db.Admin.Exec(ctx, "delete from app.log_entries where log_kind = 'vault' and log_id = $1 and seq >= $2",
		vault, f)
	ok(t, err)
	ok(t, bob.e.RotateVault(ctx, bob.d, vault))

	id := logs.LogID{Kind: logs.KindVault, ID: vault}
	if _, err := alice.titles(vault); !errors.Is(err, sync.ErrFork) {
		t.Fatalf("alice after the restore: %v", err)
	}
	if err := alice.e.AcceptLogResolution(ctx, id, func(sync.LogFork) bool { return true }); !errors.Is(err, logs.ErrFork) {
		t.Fatalf("accepted without a resolution: %v", err)
	}
	q, err := alice.e.ResolveLogFork(ctx, alice.d, id, func(fk sync.LogFork) bool {
		return fk.Seq == f && len(fk.Carry.Roles) == 1 && fk.Carry.Roles[0].Role == string(logs.RoleWrite)
	})
	ok(t, err)
	if !q.Appended {
		t.Fatalf("outcome %+v", q)
	}
	_, err = alice.titles(vault) // the switch dropped the head state (FR-10): load the keys and accept the chain again
	ok(t, err)
	alice.writeIn(vault, logs.NewID(), note("after"))
	for _, x := range []*dev{alice, bob, carol} {
		if got, err := x.titles(vault); err != nil || len(got) != 2 {
			t.Fatalf("after: %v %v", got, err)
		}
	}
	l := bob.e.VaultLog(vault)
	if r, _ := l.RoleAt(carol.d.Log().Account(), l.Head()); r != logs.RoleWrite {
		t.Fatalf("carol is %q on the kept branch", r)
	}
}
