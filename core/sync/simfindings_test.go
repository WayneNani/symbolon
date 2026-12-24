package sync_test

// Regression tests for failures that the simulation of testing/harness found.

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// TestScratchLogFetchFails: before an entry is appended, the validated log is replayed on a scratch copy, which may
// have to fetch the logs of its accounts. If that fails, the operation reports it (it used to go on with a partial
// copy and to fail with logs.ErrMalformed), appends nothing, and a repetition succeeds.
func TestScratchLogFetchFails(t *testing.T) {
	f := newFam(t)
	w, a, org := f.w, f.a, f.org.Org
	b, c := f.join(t, "bob"), f.join(t, "carol")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	ok(t, a.e.SyncVaultLog(w.ctx, v))
	_, err := a.e.SetOrgRole(w.ctx, a.d, org, acct(b), logs.OrgAdmin)
	ok(t, err)
	_, err = b.e.SyncOrg(w.ctx, org)
	ok(t, err)
	ok(t, b.e.SetGroup(w.ctx, b.d, org, logs.NewID(), nil, nil)) // an org entry signed by bob
	fl := a.withFaults(nil)
	_, err = a.e.LoadVaultKeys(w.ctx, a.d, v)
	ok(t, err)
	_, err = a.e.SyncOrg(w.ctx, org)
	ok(t, err)

	vlog, olog := logs.LogID{Kind: logs.KindVault, ID: v}, logs.LogID{Kind: logs.KindOrg, ID: org}
	for name, op := range map[string]func() error{
		"grant": func() error {
			return a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}})
		},
		"vault entry": func() error {
			return a.e.EndBreakGlass(w.ctx, a.d, v, acct(c))
		},
		"org entry": func() error {
			return a.e.SetGroup(w.ctx, a.d, org, logs.NewID(), []logs.ID{acct(c)}, nil)
		},
	} {
		vn, on := len(w.srv.Log(vlog)), len(w.srv.Log(olog))
		fl.hook = failOn("GetLog", acct(b))
		if err := op(); !errors.Is(err, errBoom) {
			t.Fatalf("%s: got %v, want %v", name, err, errBoom)
		}
		if len(w.srv.Log(vlog)) != vn || len(w.srv.Log(olog)) != on {
			t.Fatalf("%s: appended", name)
		}
	}
	fl.hook = nil
	ok(t, a.e.Grant(w.ctx, a.d, v, []sync.Share{{Account: acct(c), Role: logs.RoleRead}}))
}

// TestWriteHeadWithoutRight (04 HD-3): a client that knows of its removal uploads no head, also while the server's
// mirror still lets it write (the removal's entry is appended before the mirror changes).
func TestWriteHeadWithoutRight(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	_, err := a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	w.srv.SetRole(v, acct(b), "write")
	ok(t, b.e.SyncVaultLog(w.ctx, v))
	st, err := b.e.NextHead(v, b.d.Identity(), nil)
	ok(t, err)
	n := len(w.srv.Heads(v))
	_, err = b.e.WriteHead(w.ctx, v, st, nil)
	want(t, err, logs.ErrUnauthorised)
	if len(w.srv.Heads(v)) != n {
		t.Fatal("a head that no member accepts was uploaded")
	}
	_, err = a.e.SyncVault(w.ctx, v)
	ok(t, err)
}

// TestWriteHeadWithReplacedIdentity (04 HD-3): a device that knows of another own device's rotation from the account log,
// but did not get its keys yet, uploads no head: the head would name the new position and carry the old signature. Nor
// does it upload such a head once it has the keys.
func TestWriteHeadWithReplacedIdentity(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	b2 := b.pair("bob's second device")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	_, err := b2.e.AcceptOwner(w.ctx, a.d.Log().Ref())
	ok(t, err)
	b2.mustRead(t, v, 1)
	old := b2.d.Identity()
	ok(t, b.e.SyncVaultLog(w.ctx, b.vault))
	out, err := b.d.Rotate(logs.ReasonScheduled, b.e.VaultLog(b.vault))
	ok(t, err)
	ok(t, b.e.Publish(w.ctx, &account.Output{Account: out.Account})) // the upload stops here for now
	_, err = b2.e.SyncAccount(w.ctx)
	want(t, err, logs.ErrEnvelope)
	n := len(w.srv.Heads(v))
	_, err = b2.tryWrite(v, logs.NewID(), login("meanwhile"))
	want(t, err, account.ErrAKOutdated)
	ok(t, b.e.Publish(w.ctx, &account.Output{Envelopes: out.Envelopes, Blobs: out.Blobs, Vault: out.Vault}))
	_, err = b2.e.SyncAccount(w.ctx)
	ok(t, err)
	st, err := b2.e.NextHead(v, old, nil)
	ok(t, err)
	_, err = b2.e.WriteHead(w.ctx, v, st, nil)
	want(t, err, items.ErrIntegrity)
	if len(w.srv.Heads(v)) != n {
		t.Fatal("a head that no member accepts was uploaded")
	}
	_, err = a.e.SyncVault(w.ctx, v)
	ok(t, err)
}

// TestGossipOfLostVault (07 HO-1, XC-2): the server still serves a vault whose log says that the account was removed, as
// after a grant that lost its race for the log position. The other own device, which never held its keys, does not
// compare the heads; its log stays compared. A member without the keys names the vault.
func TestGossipOfLostVault(t *testing.T) {
	f := newFam(t)
	w, a := f.w, f.a
	b := f.join(t, "bob")
	b2 := b.pair("bob's second device")
	v := a.sharedVault(t)
	a.grant(t, v, logs.RoleWrite, b)
	b.mustRead(t, v, 1)
	_, err := b2.e.AcceptOwner(w.ctx, a.d.Log().Ref())
	ok(t, err)
	ak, ep := b.d.AK(), b.d.AKEpoch()
	_, err = b.e.PublishGossip(w.ctx, ak, ep)
	ok(t, err)
	b2.withRewriter(&rewriter{envs: func([]sync.Envelope) []sync.Envelope { return nil }})
	ok(t, b2.e.CheckGossip(w.ctx, ak, ep))
	if len(b2.e.Uncompared()) != 1 || len(b2.e.Unseen()) != 1 {
		t.Fatalf("left out %v, unseen %v", b2.e.Uncompared(), b2.e.Unseen())
	}
	_, err = a.e.Revoke(w.ctx, a.d, v, []logs.ID{acct(b)})
	ok(t, err)
	w.srv.SetRole(v, acct(b), "write")
	ok(t, b2.e.CheckGossip(w.ctx, ak, ep))
	if len(b2.e.Uncompared()) != 0 || len(b2.e.Unseen()) != 0 {
		t.Fatalf("left out %v, unseen %v", b2.e.Uncompared(), b2.e.Unseen())
	}
	if b2.e.VaultLog(v).Len() != uint64(len(w.srv.Log(logs.LogID{Kind: logs.KindVault, ID: v}))) {
		t.Fatal("the vault log is not compared")
	}
}
