package e2e_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestPrivacyEndToEnd (05 §15) over TLS against the API server and Postgres: the vault admin sees the fetches of a
// member with the member's authority, the member does not; the export carries the member's own records; the
// deletion is refused while alice is the only owner of the org, succeeds after the handover with a request signed
// by her device, ends her sessions and frees her handle; bob keeps reading what alice wrote in the shared vault.
func TestPrivacyEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice, bob := w.newAccount("alice"), w.newAccount("bob")
	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	w.join(alice, bob, ref.Org)
	vault, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = alice.e.SyncVault(ctx, vault)
	ok(t, err)
	item := logs.NewID()
	alice.writeIn(vault, item, note("wifi"))
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: bob.d.Log().Account(), Role: logs.RoleAdmin}}))
	if got, err := bob.titles(vault); err != nil || len(got) != 1 {
		t.Fatalf("bob reads %v %v", got, err)
	}

	// Audit: alice (admin) sees bob's fetch of the item from his device; bob is admin too and sees the same.
	recs, err := alice.s.VaultAudit(ctx, vault, 100)
	ok(t, err)
	found := false
	for _, r := range recs {
		if r.Account == bob.d.Log().Account() && r.Authority == bob.d.Authority() && r.Kind == "item" && r.Object == item {
			found = true
		}
	}
	if !found {
		t.Fatalf("bob's fetch not in the audit: %+v", recs)
	}
	carol := w.newAccount("carol")
	if _, err := carol.s.VaultAudit(ctx, vault, 10); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("a stranger reads the audit: %v", err)
	}
	// Carol is granted and removed again, leaves the org and deletes her account. The vault log still names her in
	// its grant, so her account log stays and a fresh device of bob validates the vault (AD-5, VL-3).
	w.join(alice, carol, ref.Org)
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: carol.d.Log().Account(), Role: logs.RoleRead}}))
	_, err = alice.e.Revoke(ctx, alice.d, vault, []logs.ID{carol.d.Log().Account()})
	ok(t, err)
	ok(t, qerr(alice.e.RemoveMember(ctx, alice.d, ref.Org, carol.d.Log().Account())))
	_, err = carol.s.DeleteAccount(ctx, "carol")
	ok(t, err)
	fresh := w.device(bob.d, bob.s, sync.JoinedGenesis, sync.StatusConfirmed)
	_, err = fresh.e.LoadKeyring(ctx, bob.d)
	ok(t, err)
	_, err = fresh.e.AcceptOwner(ctx, alice.d.Log().Ref()) // this engine reads no contact records (05 SH-11)
	ok(t, err)
	if got, err := fresh.titles(vault); err != nil || len(got) != 1 {
		t.Fatalf("bob after carol's deletion: %v %v", got, err)
	}

	// Export of bob's server-side metadata.
	doc, err := bob.s.ExportServerData(ctx)
	ok(t, err)
	var export struct {
		Account struct {
			Handle string `json:"handle"`
		} `json:"account"`
		Access struct {
			Records []json.RawMessage `json:"records"`
		} `json:"access"`
	}
	ok(t, json.Unmarshal(doc, &export))
	if export.Account.Handle != "bob" || len(export.Access.Records) == 0 {
		t.Fatalf("bob's export: %s", doc)
	}

	// Deletion: blocked by the org, allowed after the handover.
	blockers, err := alice.s.DeleteAccount(ctx, "alice")
	if !errors.Is(err, client.ErrBlocked) || len(blockers) != 1 || !blockers[0].Org || blockers[0].ID != ref.Org {
		t.Fatalf("blockers %+v %v", blockers, err)
	}
	if _, err := alice.s.DeleteAccount(ctx, "bob"); !errors.Is(err, client.ErrBlocked) {
		t.Fatalf("blocked deletion with another handle: %v", err)
	}
	ok(t, qerr(alice.e.SetOrgRole(ctx, alice.d, ref.Org, bob.d.Log().Account(), logs.OrgOwner)))
	if _, err := alice.s.DeleteAccount(ctx, "bob"); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("deletion with another handle: %v", err)
	}
	_, err = alice.s.DeleteAccount(ctx, "alice")
	ok(t, err)
	if _, err := alice.s.ExportServerData(ctx); !errors.Is(err, client.ErrUnauthenticated) {
		t.Fatalf("session after the deletion: %v", err)
	}
	if _, err := w.cl.ResolveAccount(ctx, "alice"); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("handle after the deletion: %v", err)
	}
	// Bob reads alice's item and her org entries through her retained account log, also on a fresh engine that
	// validates everything again.
	if l, err := bob.s.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: alice.d.Log().Account()}, 0); err != nil || len(l) == 0 {
		t.Fatalf("alice's account log for bob: %d entries, %v", len(l), err)
	}
	_, err = bob.e.SyncOrg(ctx, ref.Org)
	ok(t, err)
	fresh = w.device(bob.d, bob.s, sync.JoinedGenesis, sync.StatusConfirmed)
	_, err = fresh.e.LoadKeyring(ctx, bob.d)
	ok(t, err)
	_, err = fresh.e.AcceptOwner(ctx, alice.d.Log().Ref())
	ok(t, err)
	if got, err := fresh.titles(vault); err != nil || len(got) != 1 || got[0] != "wifi" {
		t.Fatalf("bob after alice's deletion: %v %v", got, err)
	}
	w.newAccount("alice") // the handle is free
}
