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

// TestRule_SH2a_FormerMemberPrefix (05 SH-2a, 03 VL-3a, OI-59): alice shares a vault with bob, revokes him and
// removes him from the org; they share nothing any more and bob rotates afterwards. The honest server serves alice
// the prefix of bob's log up to the end of the sharing: bob's later rotation stays invisible and a fresh device of
// alice validates the vault. A server that serves the whole log breaches bob's privacy (the server holds the log
// anyway) but gains nothing: the client validates it as usual. A prefix that ends before the identity alice granted
// fails closed (VL-3 on a fresh device, a rollback on a device that holds the high-water mark), state unchanged.
func TestRule_SH2a_FormerMemberPrefix(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	rotateAccount(t, bob) // the identity alice grants first appears at seq 1 of bob's log
	vault := shareWith(t, alice, logs.RoleRead, bob)
	mustRead(t, bob, vault, 1)
	_, err := alice.e.Revoke(n.ctx, alice.d, vault, []logs.ID{acctOf(bob)})
	noErr(t, err)
	noErr(t, qerr(alice.e.RemoveMember(n.ctx, alice.d, f.org.Org, acctOf(bob))))
	cut := bob.d.Log().Len()
	rotateAccount(t, bob) // after the sharing ended
	fresh := func(name string) *device {
		x := n.attach(name, alice.d)
		_, err := x.e.LoadKeyring(n.ctx, alice.d)
		noErr(t, err)
		return x
	}
	seen := func(x *device) uint64 {
		pin, found := x.e.Pin(acctOf(bob))
		if !found {
			t.Fatalf("%s holds no copy of bob's log", x.name)
		}
		return pin.Seen.Seq + 1
	}
	bobLog := harness.Sel{Op: harness.OpGetLog, Kind: logs.KindAccount, ID: acctOf(bob)}

	honest := fresh("alice-honest")
	mustRead(t, honest, vault, 1)
	if got := seen(honest); got != cut {
		t.Fatalf("honest server: alice's copy of bob's log has %d entries, want the prefix of %d", got, cut)
	}

	long := bobLog
	long.Clients = []string{"alice-long"}
	n.srv.Add(harness.Mutation{Name: "whole log of a former co-member", Sel: long,
		Route: func(harness.Call, logs.ID) sync.Transport { return n.back.Session(acctOf(bob)) }})
	whole := fresh("alice-long")
	mustRead(t, whole, vault, 1)
	if got := seen(whole); got != bob.d.Log().Len() {
		t.Fatalf("longer log: alice's copy has %d entries, want all %d", got, bob.d.Log().Len())
	}

	short := bobLog
	short.Clients = []string{"alice-short", "alice-honest"}
	n.srv.Add(harness.Drop(short, func(i int, _ []byte) bool { return i >= 1 })) // only bob's genesis
	z := fresh("alice-short")
	before := z.e.State()
	_, err = readVault(z, vault)
	wantAny(t, "prefix before the granted identity", err, logs.ErrMalformed)
	unchanged(t, "prefix before the granted identity", before, z.e.State())
	honest.reopen() // its copy of bob's log comes from the server again; the high-water mark stays
	before = honest.e.State()
	_, err = readVault(honest, vault)
	wantAny(t, "prefix below the high-water mark", err, sync.ErrRollback)
	unchanged(t, "prefix below the high-water mark", before, honest.e.State())
}

// TestRule_SH2b_VaultHistoryPrefix (05 SH-2b, 03 VL-3a, OI-80): alice shares a vault with bob, revokes him and
// removes him from the org; bob rotates afterwards. Carol joins the org and the vault only then: she never shared
// anything with bob. The honest server serves her the prefix of bob's log up to the end of his vault membership, so
// her device validates the vault log, whose grant and revoke name bob, and his later rotation stays invisible. A
// stranger and a member of another of alice's vaults read nothing of bob's log. A server that serves the whole log
// breaches bob's privacy (it holds the log anyway) but gains nothing; a prefix that ends before the granted identity
// fails closed (VL-3 on a fresh device, a rollback on carol's device that holds the high-water mark), state unchanged.
func TestRule_SH2b_VaultHistoryPrefix(t *testing.T) {
	f := newFamily(t)
	n, alice := f.n, f.alice
	bob := f.join(t, "bob", alice, alice)
	rotateAccount(t, bob) // the identity alice grants first appears at seq 1 of bob's log
	vault := shareWith(t, alice, logs.RoleRead, bob)
	mustRead(t, bob, vault, 1)
	_, err := alice.e.Revoke(n.ctx, alice.d, vault, []logs.ID{acctOf(bob)})
	noErr(t, err)
	cut := bob.d.Log().Len() // the vault membership ended with the revoke's mirror follow-up
	noErr(t, qerr(alice.e.RemoveMember(n.ctx, alice.d, f.org.Org, acctOf(bob))))
	rotateAccount(t, bob) // after he left
	bobLog := logs.LogID{Kind: logs.KindAccount, ID: acctOf(bob)}

	carol := joinAfter(t, f, "carol")
	noErr(t, alice.e.Grant(n.ctx, alice.d, vault, []sync.Share{{Account: acctOf(carol), Role: logs.RoleRead}}))
	mustRead(t, carol, vault, 1)
	seen := func(x *device) uint64 {
		pin, found := x.e.Pin(acctOf(bob))
		if !found {
			t.Fatalf("%s holds no copy of bob's log", x.name)
		}
		return pin.Seen.Seq + 1
	}
	if got := seen(carol); got != cut {
		t.Fatalf("honest server: carol's copy of bob's log has %d entries, want the prefix of %d", got, cut)
	}

	// The server rule: only the members of the vault bob left read the prefix.
	dave := n.create("dave")
	erin := joinAfter(t, f, "erin")
	mustRead(t, erin, shareWith(t, alice, logs.RoleRead, erin), 1)
	for _, x := range []*device{dave, erin} {
		_, err := n.back.Session(acctOf(x)).GetLog(n.ctx, bobLog, 0)
		wantAny(t, x.name+" reads bob's log", err, sync.ErrNotFound)
	}

	fresh := func(name string) *device {
		x := n.attach(name, carol.d)
		_, err := x.e.LoadKeyring(n.ctx, carol.d)
		noErr(t, err)
		x.accepts(alice)
		return x
	}
	long := harness.Sel{Clients: []string{"carol-long"}, Op: harness.OpGetLog, Kind: logs.KindAccount, ID: acctOf(bob)}
	n.srv.Add(harness.Mutation{Name: "whole log of a former member", Sel: long,
		Route: func(harness.Call, logs.ID) sync.Transport { return n.back.Session(acctOf(bob)) }})
	whole := fresh("carol-long")
	mustRead(t, whole, vault, 1)
	if got := seen(whole); got != bob.d.Log().Len() {
		t.Fatalf("longer log: carol's copy has %d entries, want all %d", got, bob.d.Log().Len())
	}

	short := harness.Sel{Clients: []string{"carol-short", "carol"}, Op: harness.OpGetLog, Kind: logs.KindAccount,
		ID: acctOf(bob)}
	n.srv.Add(harness.Drop(short, func(i int, _ []byte) bool { return i >= 1 })) // only bob's genesis
	z := fresh("carol-short")
	before := z.e.State()
	_, err = readVault(z, vault)
	wantAny(t, "prefix before the granted identity", err, logs.ErrMalformed)
	unchanged(t, "prefix before the granted identity", before, z.e.State())
	carol.reopen() // its copy of bob's log comes from the server again; the high-water mark stays
	before = carol.e.State()
	_, err = readVault(carol, vault)
	wantAny(t, "prefix below the high-water mark", err, sync.ErrRollback)
	unchanged(t, "prefix below the high-water mark", before, carol.e.State())
}

// joinAfter creates an account that joins alice's org and is admitted by her while a removed member's redeemed
// invitation is still listed (family.join expects only the newcomer to wait).
func joinAfter(t *testing.T, f *family, name string) *device {
	t.Helper()
	x := f.n.create(name)
	inv, err := f.alice.e.Invite(f.n.ctx, f.org.Org)
	noErr(t, err)
	noErr(t, x.e.JoinOrg(f.n.ctx, inv))
	_, err = f.alice.e.SyncOrg(f.n.ctx, f.org.Org)
	noErr(t, err)
	noErr(t, f.alice.e.AddMember(f.n.ctx, f.alice.d, f.org.Org, acctOf(x)))
	return x
}
