package e2e_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// newAccount creates an account with one device over the real stack.
func (w *world) newAccount(handle string) *dev {
	w.t.Helper()
	d, out, err := account.Create(opts(handle))
	ok(w.t, err)
	s, err := w.cl.CreateAccount(w.ctx, w.invite(), handle, out.Account[0], keys(w.t, d))
	ok(w.t, err)
	x := w.device(d, s, sync.JoinedGenesis, sync.StatusConfirmed)
	ok(w.t, x.e.Publish(w.ctx, out))
	_, err = x.e.LoadKeyring(w.ctx, d)
	ok(w.t, err)
	return x
}

// titles loads the keys of a vault, syncs it and returns the titles of its items.
func (x *dev) titles(vault logs.ID) ([]string, error) {
	if _, err := x.e.LoadVaultKeys(x.w.ctx, x.d, vault); err != nil {
		return nil, err
	}
	if _, err := x.e.SyncVault(x.w.ctx, vault); err != nil {
		return nil, err
	}
	var out []string
	for _, tr := range x.e.VaultState(vault).Triples() {
		rev, err := x.e.Open(vault, logs.ID(tr.Item))
		if err != nil {
			return nil, err
		}
		p, err := rev.Plain()
		if err != nil {
			return nil, err
		}
		out = append(out, p.Title)
	}
	return out, nil
}

func note(title string) *items.Plain { return &items.Plain{Type: items.TypeNote, Title: title} }

// TestSharing (05 §8, §9) over TLS against the API server and Postgres: alice creates an org and invites bob, who
// joins with the invitation and is admitted; alice shares a vault, bob reads and writes it; alice removes bob
// (revoke and rotation) and writes a new item; bob can no longer read the vault, and even a server that kept
// serving him would give him no key for the new item (G7).
func TestSharing(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice, bob := w.newAccount("alice"), w.newAccount("bob")

	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	inv, err := alice.e.Invite(ctx, ref.Org)
	ok(t, err)
	parsed, err := sync.ParseInvitation(inv.String())
	ok(t, err)
	ok(t, bob.e.JoinOrg(ctx, parsed))
	_, err = alice.e.SyncOrg(ctx, ref.Org)
	ok(t, err)
	waiting, err := alice.e.Waiting(ctx, ref.Org)
	ok(t, err)
	if len(waiting) != 1 || waiting[0] != bob.d.Log().Account() {
		t.Fatalf("waiting %v", waiting)
	}
	sn, err := alice.e.SafetyNumber(alice.d.Log().Account())
	if err == nil || sn != "" {
		t.Fatal("safety number with the own account")
	}
	_, err = alice.e.Contact(ctx, waiting[0])
	ok(t, err)
	asn, err := alice.e.SafetyNumber(waiting[0])
	ok(t, err)
	bsn, err := bob.e.SafetyNumber(alice.d.Log().Account())
	ok(t, err)
	if asn != bsn {
		t.Fatal("safety numbers differ")
	}
	ok(t, alice.e.VerifyContact(ctx, waiting[0], bsn))
	ok(t, alice.e.AddMember(ctx, alice.d, ref.Org, waiting[0]))
	o, err := bob.e.SyncOrg(ctx, ref.Org)
	ok(t, err)
	if len(o.Members()) != 2 {
		t.Fatalf("members %d", len(o.Members()))
	}

	vault, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = alice.e.SyncVault(ctx, vault)
	ok(t, err)
	alice.writeIn(vault, logs.NewID(), note("wifi"))
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: bob.d.Log().Account(), Role: logs.RoleWrite}}))
	got, err := bob.titles(vault)
	ok(t, err)
	if len(got) != 1 || got[0] != "wifi" {
		t.Fatalf("bob reads %v", got)
	}
	bob.writeIn(vault, logs.NewID(), note("by bob"))
	got, err = alice.titles(vault)
	ok(t, err)
	if len(got) != 2 {
		t.Fatalf("alice reads %v", got)
	}

	changed, err := alice.e.Revoke(ctx, alice.d, vault, []logs.ID{bob.d.Log().Account()})
	ok(t, err)
	if len(changed) != 2 {
		t.Fatalf("items to change %d", len(changed))
	}
	alice.writeIn(vault, logs.NewID(), note("after the rotation"))
	got, err = alice.titles(vault)
	ok(t, err)
	if len(got) != 3 {
		t.Fatalf("alice after the rotation %v", got)
	}
	if _, err := bob.titles(vault); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("removed member: %v", err)
	}
	// A server that keeps serving bob (the access mirror re-added by the operator) gives him no key for the new
	// item: the rotation's envelopes did not include him.
	_, err = w.db.Admin.Exec(ctx, "insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')",
		vault, bob.d.Log().Account())
	ok(t, err)
	if _, err := bob.titles(vault); !errors.Is(err, sync.ErrNoKey) {
		t.Fatalf("removed member with a lying server: %v", err)
	}
}

// join lets x join the org of admin with an invitation; admin admits it after the safety-number comparison.
func (w *world) join(admin, x *dev, org logs.ID) {
	w.t.Helper()
	inv, err := admin.e.Invite(w.ctx, org)
	ok(w.t, err)
	ok(w.t, x.e.JoinOrg(w.ctx, inv))
	_, err = admin.e.SyncOrg(w.ctx, org)
	ok(w.t, err)
	ok(w.t, admin.e.AddMember(w.ctx, admin.d, org, x.d.Log().Account()))
}

// TestOrgRolesAndFollowups over TLS and Postgres (03 OL-6, 05 SH-1, SH-2, SH-9, SH-10; OI-43…OI-45): an invited
// account reads only the org genesis and no member's log; an admin made with set-role (quorum format) admits a
// member; a group manager appends set-group; a grant whose envelope upload failed is completed by Resume.
func TestOrgRolesAndFollowups(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice, bob, carol, dave := w.newAccount("alice"), w.newAccount("bob"), w.newAccount("carol"), w.newAccount("dave")
	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	org := ref.Org
	w.join(alice, bob, org)

	// carol redeems but is not admitted yet: genesis only, and bob's log stays hidden from her.
	inv, err := alice.e.Invite(ctx, org)
	ok(t, err)
	ok(t, carol.e.JoinOrg(ctx, inv))
	if o, _ := carol.e.Org(org); o.Len() != 1 {
		t.Fatalf("an invited account reads %d org entries", o.Len())
	}
	if _, err := carol.s.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: bob.d.Log().Account()}, 0); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("an invited account reads a member's log: %v", err)
	}

	// bob becomes an admin (quorum format) and admits carol.
	ok(t, qerr(alice.e.SetOrgRole(ctx, alice.d, org, bob.d.Log().Account(), logs.OrgAdmin)))
	_, err = bob.e.SyncOrg(ctx, org)
	ok(t, err)
	ok(t, bob.e.AddMember(ctx, bob.d, org, carol.d.Log().Account()))
	o, err := carol.e.SyncOrg(ctx, org)
	ok(t, err)
	if len(o.Members()) != 3 {
		t.Fatalf("members %d", len(o.Members()))
	}
	w.join(alice, dave, org)

	// carol manages a group and changes its members.
	g := logs.NewID()
	c, d := carol.d.Log().Account(), dave.d.Log().Account()
	ok(t, alice.e.SetGroup(ctx, alice.d, org, g, []logs.ID{c}, []logs.ID{c}))
	ok(t, carol.e.SetGroup(ctx, carol.d, org, g, []logs.ID{c, d}, []logs.ID{c}))
	o, err = alice.e.SyncOrg(ctx, org)
	ok(t, err)
	if grp, ok := o.Group(g); !ok || len(grp.Members) != 2 {
		t.Fatalf("group %+v", grp)
	}

	// A grant whose envelope upload fails is completed by Resume.
	vault, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = alice.e.SyncVault(ctx, vault)
	ok(t, err)
	alice.writeIn(vault, logs.NewID(), note("wifi"))
	ft := &envFail{Session: alice.s}
	fe, err := sync.Open(sync.Config{Transport: ft, Store: sync.NewMemStore(), StateKey: bytes.Repeat([]byte{0x17}, 32),
		Account: alice.d, Holder: alice.d.Authority(), Server: w.url, Joined: sync.JoinedGenesis,
		Status: sync.StatusConfirmed, Now: func() uint64 { return uint64(time.Now().Unix()) }})
	ok(t, err)
	ft.fail = true
	if err := fe.Grant(ctx, alice.d, vault, []sync.Share{{Account: d, Role: logs.RoleRead}}); err == nil {
		t.Fatal("grant did not fail")
	}
	if _, err := dave.titles(vault); !errors.Is(err, sync.ErrNoKey) {
		t.Fatalf("dave without envelope: %v", err)
	}
	ft.fail = false
	n, err := fe.Resume(ctx)
	ok(t, err)
	if n != 2 { // the envelope, and dave's role in the mirror (05 RV-9)
		t.Fatalf("resumed %d", n)
	}
	got, err := dave.titles(vault)
	ok(t, err)
	if len(got) != 1 {
		t.Fatalf("dave reads %v", got)
	}
}

// envFail is a session whose TK envelope uploads fail while fail is set.
type envFail struct {
	*client.Session
	fail bool
}

func (f *envFail) PutVaultEnvelope(ctx context.Context, v, account logs.ID, seq uint64, payload []byte) (uint64, error) {
	if f.fail {
		return 0, errors.New("upload failed")
	}
	return f.Session.PutVaultEnvelope(ctx, v, account, seq, payload)
}

// TestFormerMemberEndToEnd (05 SH-2a, 03 VL-3a, OI-59) over TLS and Postgres: alice shares a vault with bob,
// revokes him and removes him from the org, so the two share nothing any more; bob rotates afterwards. A fresh
// device of alice still validates the vault, whose log names bob in its grant: the server serves her the prefix of
// bob's account log up to the moment they stopped sharing, and nothing bob wrote later. A stranger reads nothing.
func TestFormerMemberEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice, bob, carol := w.newAccount("alice"), w.newAccount("bob"), w.newAccount("carol")
	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	w.join(alice, bob, ref.Org)
	vault, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = alice.e.SyncVault(ctx, vault)
	ok(t, err)
	alice.writeIn(vault, logs.NewID(), note("wifi"))
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: bob.d.Log().Account(), Role: logs.RoleRead}}))
	if got, err := bob.titles(vault); err != nil || len(got) != 1 {
		t.Fatalf("bob reads %v %v", got, err)
	}
	_, err = alice.e.Revoke(ctx, alice.d, vault, []logs.ID{bob.d.Log().Account()})
	ok(t, err)
	ok(t, qerr(alice.e.RemoveMember(ctx, alice.d, ref.Org, bob.d.Log().Account())))
	cut := bob.d.Log().Len()

	// Bob rotates after the sharing ended: alice does not learn it.
	ok(t, bob.e.SyncVaultLog(ctx, bob.vault))
	out, err := bob.d.Rotate(logs.ReasonScheduled, bob.e.VaultLog(bob.vault))
	ok(t, err)
	ok(t, bob.e.Publish(ctx, out))
	if bob.d.Log().Len() <= cut {
		t.Fatal("bob's log did not grow")
	}
	bobLog := logs.LogID{Kind: logs.KindAccount, ID: bob.d.Log().Account()}
	if l, err := alice.s.GetLog(ctx, bobLog, 0); err != nil || uint64(len(l)) != cut {
		t.Fatalf("alice reads %d entries of bob's log (%v), want the prefix of %d", len(l), err, cut)
	}
	if _, err := carol.s.GetLog(ctx, bobLog, 0); !errors.Is(err, sync.ErrNotFound) {
		t.Fatalf("a stranger reads bob's log: %v", err)
	}

	fresh := w.device(alice.d, alice.s, sync.JoinedGenesis, sync.StatusConfirmed)
	_, err = fresh.e.LoadKeyring(ctx, alice.d)
	ok(t, err)
	if got, err := fresh.titles(vault); err != nil || len(got) != 1 || got[0] != "wifi" {
		t.Fatalf("a fresh device of alice after bob left: %v %v", got, err)
	}
	if pin, found := fresh.e.Pin(bob.d.Log().Account()); !found || pin.Seen.Seq != cut-1 {
		t.Fatalf("the fresh device's copy of bob's log: %+v %v, want it to end at %d", pin, found, cut-1)
	}
}

// rotateAccount rotates x's account (05 §6) and publishes the new identity.
func rotateAccount(t *testing.T, x *dev) {
	t.Helper()
	ok(t, x.e.SyncVaultLog(x.w.ctx, x.vault))
	out, err := x.d.Rotate(logs.ReasonScheduled, x.e.VaultLog(x.vault))
	ok(t, err)
	ok(t, x.e.Publish(x.w.ctx, out))
}

// TestVaultHistoryEndToEnd (05 SH-2b, 03 VL-3a, OI-80) over TLS and Postgres: alice shares a vault with bob and
// revokes him (his vault membership ends), bob rotates, alice removes him from the org (the sharing ends) and bob
// rotates again. Carol joins the org and the vault only then. Her device validates the vault, whose log names bob
// in its grant and revoke: the server serves her the prefix of bob's log up to the end of his vault membership, and
// alice, his former co-member, the longer prefix up to the end of the sharing. A stranger and a member of another
// vault of alice read nothing of bob's log.
func TestVaultHistoryEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	alice, bob, carol, dave, erin := w.newAccount("alice"), w.newAccount("bob"), w.newAccount("carol"),
		w.newAccount("dave"), w.newAccount("erin")
	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	w.join(alice, bob, ref.Org)
	vault, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, nil)
	ok(t, err)
	_, err = alice.e.SyncVault(ctx, vault)
	ok(t, err)
	alice.writeIn(vault, logs.NewID(), note("wifi"))
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: bob.d.Log().Account(), Role: logs.RoleRead}}))
	if got, err := bob.titles(vault); err != nil || len(got) != 1 {
		t.Fatalf("bob reads %v %v", got, err)
	}
	_, err = alice.e.Revoke(ctx, alice.d, vault, []logs.ID{bob.d.Log().Account()})
	ok(t, err)
	vaultCut := bob.d.Log().Len()
	rotateAccount(t, bob) // still in the org with alice
	ok(t, qerr(alice.e.RemoveMember(ctx, alice.d, ref.Org, bob.d.Log().Account())))
	sharingCut := bob.d.Log().Len()
	rotateAccount(t, bob) // nobody learns this one
	if sharingCut <= vaultCut || bob.d.Log().Len() <= sharingCut {
		t.Fatalf("bob's log did not grow: %d, %d, %d", vaultCut, sharingCut, bob.d.Log().Len())
	}

	// Carol joins after bob left and never shared anything with him.
	w.join(alice, carol, ref.Org)
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: carol.d.Log().Account(), Role: logs.RoleRead}}))
	if got, err := carol.titles(vault); err != nil || len(got) != 1 || got[0] != "wifi" {
		t.Fatalf("carol, who joined after bob left: %v %v", got, err)
	}
	if pin, found := carol.e.Pin(bob.d.Log().Account()); !found || pin.Seen.Seq != vaultCut-1 {
		t.Fatalf("carol's copy of bob's log: %+v %v, want it to end at %d", pin, found, vaultCut-1)
	}

	bobLog := logs.LogID{Kind: logs.KindAccount, ID: bob.d.Log().Account()}
	for _, c := range []struct {
		name string
		x    *dev
		want uint64
	}{{"carol (vault history)", carol, vaultCut}, {"alice (the larger cut-off of a former co-member)", alice, sharingCut}} {
		if l, err := c.x.s.GetLog(ctx, bobLog, 0); err != nil || uint64(len(l)) != c.want {
			t.Fatalf("%s reads %d entries of bob's log (%v), want %d", c.name, len(l), err, c.want)
		}
	}
	w.join(alice, erin, ref.Org)
	other, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, nil)
	ok(t, err)
	ok(t, alice.e.Grant(ctx, alice.d, other, []sync.Share{{Account: erin.d.Log().Account(), Role: logs.RoleRead}}))
	for _, x := range []*dev{dave, erin} {
		if _, err := x.s.GetLog(ctx, bobLog, 0); !errors.Is(err, sync.ErrNotFound) {
			t.Fatalf("%s reads bob's log: %v", x.d.Log().Account(), err)
		}
	}
}
