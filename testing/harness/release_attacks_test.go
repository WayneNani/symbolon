package harness_test

// Release of accounts that cannot anchor (spec/03 AN-4, 05 RV-2b, OI-272): an org owner that set its own role to
// member and rotated left the org log waiting for an anchor it may not append.

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// selfDemotedFamily: alice owns the org, carol is admin, bob was made owner, set his own role to member and
// rotated. The org log waits for bob's anchor for everyone.
func selfDemotedFamily(t *testing.T) (*family, *device, *device) {
	t.Helper()
	f := newFamily(t)
	n, alice, org := f.n, f.alice, f.org.Org
	bob, carol := f.join(t, "bob", alice, alice), f.join(t, "carol", alice, alice)
	_, err := alice.e.SetOrgRole(n.ctx, alice.d, org, acctOf(bob), logs.OrgOwner)
	noErr(t, err)
	_, err = alice.e.SetOrgRole(n.ctx, alice.d, org, acctOf(carol), logs.OrgAdmin)
	noErr(t, err)
	_, err = bob.e.SyncOrg(n.ctx, org)
	noErr(t, err)
	_, err = carol.e.SyncOrg(n.ctx, org)
	noErr(t, err)
	_, err = bob.e.SetOrgRole(n.ctx, bob.d, org, acctOf(bob), logs.OrgMember)
	noErr(t, err)
	rotateAccount(t, bob)
	bob.reopen()
	return f, bob, carol
}

// appendOrgEntry appends an org-log entry as the server would: any bytes, signed by id at account position ref.
func appendOrgEntry(t *testing.T, tr sync.Transport, org logs.ID, typ string, body any, id *crypto.AuthorityKeys,
	account logs.ID, ref logs.LogRef) {
	t.Helper()
	raw, err := tr.GetLog(bgCtx, logs.LogID{Kind: logs.KindOrg, ID: org}, 0)
	noErr(t, err)
	last, err := logs.Decode(raw[len(raw)-1])
	noErr(t, err)
	h := last.Hash()
	en, err := logs.NewEntry(logs.Draft{Log: last.Log, Seq: last.Seq + 1, Prev: &h, Type: typ, Body: body,
		Signers: []logs.Signer{{Account: account, Ref: ref}}})
	noErr(t, err)
	en = en.Sign(id)
	noErr(t, tr.AppendLog(bgCtx, en.Log, sync.Append{Seq: en.Seq, Prev: en.Prev, Hash: en.Hash(), Bytes: en.Encode()}))
}

// servedOrg replays the org log the server holds against the account logs it holds (a fresh verifier).
func servedOrg(t *testing.T, n *net, org logs.ID, xs ...*device) (*logs.OrgLog, error) {
	t.Helper()
	dir := logs.NewDirectory()
	for _, x := range xs {
		var es []*logs.Entry
		for _, raw := range n.back.Log(logs.LogID{Kind: logs.KindAccount, ID: acctOf(x)}) {
			en, err := logs.Decode(raw)
			noErr(t, err)
			es = append(es, en)
		}
		l, err := logs.ReplayAccount(acctOf(x), es)
		noErr(t, err)
		noErr(t, dir.AddAccount(l))
	}
	var es []*logs.Entry
	for _, raw := range n.back.Log(logs.LogID{Kind: logs.KindOrg, ID: org}) {
		en, err := logs.Decode(raw)
		noErr(t, err)
		es = append(es, en)
	}
	return logs.ReplayOrg(org, dir, es)
}

// TestRule_AN4_Release (03 AN-4, AN-1, SR-4; 05 RV-2b): the stuck org log of OI-272 is released by an owner, and
// the release path gives nobody power: the demoted account cannot release itself (its client refuses, and an entry
// the server stores for it stops every verifier with logs.ErrUnauthorised), an owner or admin cannot be released, and
// a release that the server appends with a removed authority of an admin (its superseded identity) leaves the log
// waiting: the obligations pass to that admin, whose client refuses to anchor over the stale entry.
func TestRule_AN4_Release(t *testing.T) {
	t.Run("stuck log released", func(t *testing.T) {
		f, bob, carol := selfDemotedFamily(t)
		n, alice, org := f.n, f.alice, f.org.Org
		for _, x := range []*device{alice, bob, carol} {
			if _, err := x.e.SyncOrg(n.ctx, org); !errors.Is(err, logs.ErrAnchorPending) {
				t.Fatalf("%s before the release: %v", x.name, err)
			}
		}
		if err := bob.e.AnchorOrg(n.ctx, bob.d, org); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("bob anchors: %v", err)
		}
		r, err := carol.e.Releasable(n.ctx, org)
		noErr(t, err)
		ids, err := carol.e.ReleaseOrg(n.ctx, carol.d, org, r.Head)
		noErr(t, err)
		if len(ids) != 1 || ids[0] != acctOf(bob) {
			t.Fatalf("released %v", ids)
		}
		for _, x := range []*device{alice, bob, carol} {
			x.reopen()
			o, err := x.e.SyncOrg(n.ctx, org)
			noErr(t, err)
			if role, _ := o.RoleAt(acctOf(bob), o.Head()); role != logs.OrgMember {
				t.Fatalf("%s sees bob as %s", x.name, role)
			}
		}
		_, err = alice.e.RemoveMember(n.ctx, alice.d, org, acctOf(bob))
		noErr(t, err)
	})
	t.Run("demoted account", func(t *testing.T) {
		f, bob, _ := selfDemotedFamily(t)
		n, alice, org := f.n, f.alice, f.org.Org
		r, err := bob.e.Releasable(n.ctx, org)
		noErr(t, err)
		before := len(n.back.Log(logs.LogID{Kind: logs.KindOrg, ID: org}))
		if _, err := bob.e.ReleaseOrg(n.ctx, bob.d, org, r.Head); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("bob releases himself: %v", err)
		}
		if got := len(n.back.Log(logs.LogID{Kind: logs.KindOrg, ID: org})); got != before {
			t.Fatal("bob's client uploaded a release")
		}
		// The server stores bob's release anyway: every verifier refuses it (SR-4), nobody gains anything.
		body := logs.AnchorBody{Release: []logs.ID{acctOf(bob)}}
		appendOrgEntry(t, n.back.Session(acctOf(alice)), org, logs.TypeAnchor, body, bob.d.Identity(), acctOf(bob),
			bob.d.Log().Head())
		alice.reopen()
		if _, err := alice.e.SyncOrg(n.ctx, org); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("verifier of bob's release: %v", err)
		}
	})
	t.Run("owner not releasable", func(t *testing.T) {
		f, _, carol := selfDemotedFamily(t)
		n, alice, org := f.n, f.alice, f.org.Org
		body := logs.AnchorBody{Release: []logs.ID{acctOf(alice)}}
		appendOrgEntry(t, n.back.Session(acctOf(carol)), org, logs.TypeAnchor, body, carol.d.Identity(),
			acctOf(carol), carol.d.Log().Head())
		alice.reopen()
		if _, err := alice.e.SyncOrg(n.ctx, org); !errors.Is(err, logs.ErrUnauthorised) {
			t.Fatalf("release of an owner: %v", err)
		}
	})
	t.Run("server with a removed authority", func(t *testing.T) {
		f, bob, carol := selfDemotedFamily(t)
		n, alice, org := f.n, f.alice, f.org.Org
		oldID, oldRef := carol.d.Identity(), carol.d.Log().Head()
		rotateAccount(t, carol)
		body := logs.AnchorBody{Release: []logs.ID{acctOf(bob)}}
		appendOrgEntry(t, n.back.Session(acctOf(carol)), org, logs.TypeAnchor, body, oldID, acctOf(carol), oldRef)
		alice.reopen()
		if _, err := alice.e.SyncOrg(n.ctx, org); !errors.Is(err, logs.ErrAnchorPending) {
			t.Fatalf("verifier after the stale release: %v", err)
		}
		// bob's set-role is not usable: the usable head stays before it.
		o, err := servedOrg(t, n, org, alice, bob, carol)
		if !errors.Is(err, logs.ErrAnchorPending) {
			t.Fatalf("fresh verifier: %v", err)
		}
		if setRole, _ := o.Entry(o.Head().Seq + 1); setRole.Type != logs.TypeSetRole || setRole.Signers[0].Account != acctOf(bob) {
			t.Fatalf("usable head %d is not before bob's set-role", o.Head().Seq)
		}
		r, err := alice.e.Releasable(n.ctx, org)
		noErr(t, err)
		if len(r.Objects) != 0 {
			t.Fatalf("bob's objects now wait for carol, who can anchor: %+v", r.Objects)
		}
		if err := carol.e.AnchorOrg(n.ctx, carol.d, org); !errors.Is(err, logs.ErrStaleIdentity) {
			t.Fatalf("carol anchors over the stale release: %v", err)
		}
	})
}
