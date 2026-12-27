package sync_test

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// acFail is an AccessTransport whose calls fail by name and whose listing a test may rewrite (a malicious server).
type acFail struct {
	sync.AccessTransport
	fail map[string]bool
	list func([]sync.AccessRecord) []sync.AccessRecord
}

func (f *acFail) PutAccessRequest(ctx context.Context, v, id logs.ID, r []byte, exp uint64) error {
	if f.fail["Put"] {
		return errBoom
	}
	return f.AccessTransport.PutAccessRequest(ctx, v, id, r, exp)
}

func (f *acFail) DeleteAccessRequest(ctx context.Context, v, id logs.ID) error {
	if f.fail["Delete"] {
		return errBoom
	}
	return f.AccessTransport.DeleteAccessRequest(ctx, v, id)
}

func (f *acFail) ListAccessRequests(ctx context.Context, v logs.ID) ([]sync.AccessRecord, error) {
	if f.fail["List"] {
		return nil, errBoom
	}
	out, err := f.AccessTransport.ListAccessRequests(ctx, v)
	if f.list != nil {
		out = f.list(out)
	}
	return out, err
}

func at(x *dev) sync.AccessTransport { return x.tr.(sync.AccessTransport) }

// office: an org of alice with members bob, carol and dave, and an org-owned vault of alice with one item.
type office struct {
	*fam
	bob, carol, dave *dev
	vault            logs.ID
}

func newOffice(t testing.TB) *office {
	t.Helper()
	f := newFam(t)
	o := &office{fam: f, bob: f.join(t, "bob"), carol: f.join(t, "carol"), dave: f.join(t, "dave")}
	v, err := f.a.e.CreateVault(f.w.ctx, f.a.d, logs.VaultShared, &f.org.Org)
	ok(t, err)
	_, err = f.a.e.SyncVault(f.w.ctx, v)
	ok(t, err)
	f.a.writeIn(v, logs.NewID(), login("db root"))
	o.vault = v
	return o
}

func (o *office) request(t testing.TB, x *dev, mode string, role logs.Role, until uint64) logs.ID {
	t.Helper()
	id, err := x.e.RequestAccess(o.w.ctx, x.d, at(x), access.Params{Vault: o.vault, Mode: mode, Role: role,
		Until: until, Reason: "on call"})
	ok(t, err)
	return id
}

func (o *office) views(t testing.TB) []sync.AccessRequestView {
	t.Helper()
	vs, err := o.a.e.AccessRequests(o.w.ctx, at(o.a), o.vault)
	ok(t, err)
	return vs
}

// TestTemporaryGrant (15 TG-5, TG-6): the grantee's client stops at until by its own clock; the admin's client
// revokes and rotates afterwards.
func TestTemporaryGrant(t *testing.T) {
	o := newOffice(t)
	w, a, b := o.w, o.a, o.bob
	until := w.clock + 100
	ok(t, a.e.Grant(w.ctx, a.d, o.vault, []sync.Share{{Account: acct(b), Role: logs.RoleRead, Until: until}}))
	if n, err := b.read(o.vault); err != nil || n != 1 {
		t.Fatal("read before until", n, err)
	}
	if u, exp := b.e.OwnGrant(o.vault); u != until || exp {
		t.Fatal("own grant", u, exp)
	}
	// Nothing to expire yet: no rotation either; a non-admin expires nothing.
	ep := a.e.VaultLog(o.vault).Epoch()
	ids, err := a.e.ExpireGrants(w.ctx, a.d, o.vault)
	ok(t, err)
	if len(ids) != 0 || a.e.VaultLog(o.vault).Epoch() != ep {
		t.Fatal("expired early", ids)
	}
	_, err = b.e.LoadVaultKeys(w.ctx, b.d, o.vault)
	ok(t, err)
	w.clock = until
	ids, err = b.e.ExpireGrants(w.ctx, b.d, o.vault)
	ok(t, err)
	if len(ids) != 0 {
		t.Fatal("the grantee revoked", ids)
	}
	_, err = b.read(o.vault)
	want(t, err, sync.ErrGrantExpired)
	_, err = b.e.LoadVaultKeys(w.ctx, b.d, o.vault)
	want(t, err, sync.ErrGrantExpired)
	_, err = b.e.SyncVault(w.ctx, o.vault)
	want(t, err, sync.ErrGrantExpired)
	if _, exp := b.e.OwnGrant(o.vault); !exp {
		t.Fatal("own grant not expired")
	}
	if _, err := b.e.Keys().TK(items.ID(o.vault), 0); err == nil {
		t.Fatal("keys kept after expiry")
	}
	// The rotation fails: the error is reported, bob stays a principal.
	a.withFaults(failOn("AppendLog", o.vault))
	_, err = a.e.ExpireGrants(w.ctx, a.d, o.vault)
	want(t, err, errBoom)
	a.withFaults(nil)
	// The admin revokes and rotates; a second run finds nothing.
	ids, err = a.e.ExpireGrants(w.ctx, a.d, o.vault)
	ok(t, err)
	if len(ids) != 1 || ids[0] != acct(b) {
		t.Fatal("revoked", ids)
	}
	ids, err = a.e.ExpireGrants(w.ctx, a.d, o.vault)
	ok(t, err)
	if len(ids) != 0 {
		t.Fatal("revoked twice", ids)
	}
	if p, _ := a.e.VaultLog(o.vault).Principal(acct(b)); p.RoleAt(a.e.VaultLog(o.vault).Head().Seq) != logs.RoleNone {
		t.Fatal("bob still a principal")
	}
	if a.e.VaultLog(o.vault).Epoch() != ep+1 {
		t.Fatal("no rotation")
	}
	// A failing sync stops the follow-up.
	a.withFaults(failOn("GetLog", o.vault))
	_, err = a.e.ExpireGrants(w.ctx, a.d, o.vault)
	want(t, err, errBoom)
}

// TestTemporaryGrantNonAdmin: a member with write rights expires nothing.
func TestTemporaryGrantNonAdmin(t *testing.T) {
	o := newOffice(t)
	w, a, b, c := o.w, o.a, o.bob, o.carol
	ok(t, a.e.Grant(w.ctx, a.d, o.vault, []sync.Share{{Account: acct(b), Role: logs.RoleWrite},
		{Account: acct(c), Role: logs.RoleRead, Until: w.clock + 10}}))
	w.clock += 10
	ids, err := b.e.ExpireGrants(w.ctx, b.d, o.vault)
	ok(t, err)
	if len(ids) != 0 {
		t.Fatal("a writer revoked", ids)
	}
}

// TestAccessRequest (15 AR-2…AR-7): a member requests, the admin approves with a grant that names the request; a
// replayed request yields no second grant; a denied request is gone.
func TestAccessRequest(t *testing.T) {
	o := newOffice(t)
	w, a, b, c := o.w, o.a, o.bob, o.carol
	id := o.request(t, b, access.ModeRequest, logs.RoleWrite, w.clock+3600)
	vs := o.views(t)
	if len(vs) != 1 || vs[0].Err != nil || vs[0].Status != access.StatusOpen || vs[0].Setup != 0 ||
		vs[0].Request.Requester.Account != acct(b) || vs[0].Server.ID != id {
		t.Fatalf("views %+v", vs)
	}
	stored := vs[0].Server
	want(t, a.e.ApproveAccess(w.ctx, a.d, at(a), o.vault, logs.NewID(), logs.Hash{}, logs.RoleRead, 0), sync.ErrNotFound)
	// A request other than the one shown under this id: no grant.
	shown := vs[0].Request.Hash()
	want(t, a.e.ApproveAccess(w.ctx, a.d, at(a), o.vault, id, logs.Hash{}, logs.RoleWrite, 0), sync.ErrConflict)
	ok(t, a.e.ApproveAccess(w.ctx, a.d, at(a), o.vault, id, shown, logs.RoleWrite, w.clock+3600))
	if len(o.views(t)) != 0 {
		t.Fatal("request kept after the grant")
	}
	if n, err := b.read(o.vault); err != nil || n != 1 {
		t.Fatal("read", n, err)
	}
	vl := a.e.VaultLog(o.vault)
	if _, ok := vl.GrantedRequest(vs[0].Request.Hash()); !ok {
		t.Fatal("grant does not name the request")
	}
	// The server re-serves the request after the grant (AR-7).
	replay := &acFail{AccessTransport: at(a), list: func(l []sync.AccessRecord) []sync.AccessRecord {
		return append(l, stored)
	}}
	vs, err := a.e.AccessRequests(w.ctx, replay, o.vault)
	ok(t, err)
	if len(vs) != 1 || vs[0].Status != access.StatusGranted {
		t.Fatalf("replayed %+v", vs)
	}
	want(t, a.e.ApproveAccess(w.ctx, a.d, replay, o.vault, id, logs.Hash{}, logs.RoleRead, 0), access.ErrGranted)
	// Deny: carol's request is deleted.
	cid := o.request(t, c, access.ModeRequest, logs.RoleRead, 0)
	want(t, a.e.DenyAccess(w.ctx, &acFail{AccessTransport: at(a), fail: map[string]bool{"Delete": true}}, o.vault, cid),
		errBoom)
	ok(t, a.e.DenyAccess(w.ctx, at(a), o.vault, cid))
	if len(o.views(t)) != 0 {
		t.Fatal("denied request kept")
	}
}

// TestAccessRequestForged (15 AR-3): the server injects requests that are not what they claim.
func TestAccessRequestForged(t *testing.T) {
	o := newOffice(t)
	w, a, b := o.w, o.a, o.bob
	id := o.request(t, b, access.ModeRequest, logs.RoleRead, 0)
	good := o.views(t)[0].Server
	own, wire, err := access.NewRequest(a.d.Identity(), a.d.Log().Ref(), a.d.Log().Head(),
		access.Params{Vault: o.vault, Mode: access.ModeRequest, Role: logs.RoleRead}, w.clock)
	ok(t, err)
	eve := w.create("eve")
	er, ewire, err := access.NewRequest(eve.d.Identity(), eve.d.Log().Ref(), eve.d.Log().Head(),
		access.Params{Vault: o.vault, Mode: access.ModeRequest, Role: logs.RoleRead}, w.clock)
	ok(t, err)
	forged := []sync.AccessRecord{
		{ID: logs.NewID(), Vault: o.vault, Request: []byte{0xff}},            // malformed
		{ID: logs.NewID(), Vault: o.vault, Request: good.Request},            // listed under another id
		{ID: own.Nonce, Vault: o.vault, Requester: acct(a), Request: wire},   // the admin's own: a member
		{ID: id, Vault: o.vault, Requester: acct(b), Request: good.Request},  // genuine
		{ID: er.Nonce, Vault: o.vault, Requester: acct(eve), Request: ewire}, // not a member
	}
	edit := &acFail{AccessTransport: at(a), list: func([]sync.AccessRecord) []sync.AccessRecord { return forged }}
	vs, err := a.e.AccessRequests(w.ctx, edit, o.vault)
	ok(t, err)
	want(t, vs[0].Err, access.ErrRequest)
	want(t, vs[1].Err, access.ErrRequest)
	if vs[2].Err != nil || vs[2].Status != access.StatusMember {
		t.Fatalf("own request %+v", vs[2])
	}
	if _, pinned := a.e.Pin(acct(a)); pinned {
		t.Fatal("the own account was pinned as a peer")
	}
	// A release run skips forged and ordinary requests.
	rel, err := a.e.ReleaseBreakGlass(w.ctx, a.d, edit, o.vault)
	ok(t, err)
	if len(rel) != 0 {
		t.Fatal("released", rel)
	}
	if vs[3].Err != nil || vs[3].Status != access.StatusOpen {
		t.Fatalf("genuine %+v", vs[3])
	}
	want(t, vs[4].Err, access.ErrNotMember)
	want(t, a.e.ApproveAccess(w.ctx, a.d, edit, o.vault, forged[0].ID, logs.Hash{}, logs.RoleRead, 0), access.ErrRequest)
	want(t, a.e.ApproveAccess(w.ctx, a.d, edit, o.vault, own.Nonce, logs.Hash{}, logs.RoleRead, 0), access.ErrPrincipal)
	// The requester's log cannot be fetched.
	a.withFaults(failOn("GetLog", acct(b)))
	vs, err = a.e.AccessRequests(w.ctx, at(a), o.vault)
	ok(t, err)
	want(t, vs[0].Err, sync.ErrPeerLog)
}

// TestAccessRequestFaults: transport failures and invalid input.
func TestAccessRequestFaults(t *testing.T) {
	o := newOffice(t)
	w, a, b := o.w, o.a, o.bob
	noID, err := account.Restore(b.d.Log(), b.d.Saved(), opts("bob"))
	ok(t, err)
	p := access.Params{Vault: o.vault, Mode: access.ModeRequest, Role: logs.RoleRead}
	_, err = b.e.RequestAccess(w.ctx, noID, at(b), p)
	want(t, err, sync.ErrNoKey)
	_, err = b.e.RequestAccess(w.ctx, b.d, &acFail{AccessTransport: at(b), fail: map[string]bool{"Put": true}}, p)
	want(t, err, errBoom)
	bad := p
	bad.Role = logs.RoleAdmin
	_, err = b.e.RequestAccess(w.ctx, b.d, at(b), bad)
	want(t, err, access.ErrRequest)
	o.request(t, b, access.ModeRequest, logs.RoleRead, 0)
	_, err = a.e.AccessRequests(w.ctx, &acFail{AccessTransport: at(a), fail: map[string]bool{"List": true}}, o.vault)
	want(t, err, errBoom)
	want(t, a.e.ApproveAccess(w.ctx, a.d, &acFail{AccessTransport: at(a), fail: map[string]bool{"List": true}},
		o.vault, logs.NewID(), logs.Hash{}, logs.RoleRead, 0), errBoom)
	a.withFaults(failOn("GetLog", o.vault))
	_, err = a.e.AccessRequests(w.ctx, at(a), o.vault)
	want(t, err, errBoom)
	// The grant of an approval fails (the mirror refuses).
	a.withFaults(failOn("SetVaultMember"))
	r := o.views(t)[0].Request
	want(t, a.e.ApproveAccess(w.ctx, a.d, at(a), o.vault, r.Nonce, r.Hash(), logs.RoleRead, 0), errBoom)
}

// TestAccessRequestAccountVault: requests are for org-owned vaults only (AR-3).
func TestAccessRequestAccountVault(t *testing.T) {
	o := newOffice(t)
	w, a, b := o.w, o.a, o.bob
	v := a.sharedVault(t)
	_, err := b.e.RequestAccess(w.ctx, b.d, at(b), access.Params{Vault: v, Mode: access.ModeRequest,
		Role: logs.RoleRead})
	ok(t, err)
	vs, err := a.e.AccessRequests(w.ctx, at(a), v)
	ok(t, err)
	want(t, vs[0].Err, access.ErrRequest)
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, v, acct(b), logs.RoleRead, 0, 900), sync.ErrInvalid)
}

// TestBreakGlass (15 BG-1…BG-5): a setup, a request, first sight, release only after the waiting period on the
// admin's own clock, a temporary grant that names the request and ends the setup.
func TestBreakGlass(t *testing.T) {
	o := newOffice(t)
	w, a, c := o.w, o.a, o.carol
	const wait, duration = 600, 3600
	ok(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, wait, duration))
	if _, ok := a.e.VaultLog(o.vault).BreakGlass(acct(c)); !ok {
		t.Fatal("no setup")
	}
	o.request(t, c, access.ModeBreakGlass, logs.RoleRead, 0)
	o.request(t, o.bob, access.ModeRequest, logs.RoleRead, 0) // an ordinary request beside it is not released
	first := w.clock
	vs := o.views(t)
	if vs[0].Setup == 0 || vs[0].Seen != first || vs[0].ReleaseAt != first+wait || vs[0].Status != access.StatusOpen {
		t.Fatalf("view %+v", vs[0])
	}
	if len(a.e.BreakGlassSeen()) != 1 {
		t.Fatal("first sight not recorded")
	}
	// A later listing keeps the first sight.
	w.clock += 10
	if vs := o.views(t); vs[0].Seen != first {
		t.Fatal("first sight moved", vs[0].Seen)
	}
	w.clock = first + wait - 1
	rel, err := a.e.ReleaseBreakGlass(w.ctx, a.d, at(a), o.vault)
	ok(t, err)
	if len(rel) != 0 {
		t.Fatal("released early", rel)
	}
	w.clock = first + wait
	rel, err = a.e.ReleaseBreakGlass(w.ctx, a.d, at(a), o.vault)
	ok(t, err)
	if len(rel) != 1 || rel[0].Responder != acct(c) || rel[0].Until != w.clock+duration {
		t.Fatalf("release %+v", rel)
	}
	if n, err := c.read(o.vault); err != nil || n != 1 {
		t.Fatal("responder reads", n, err)
	}
	vl := a.e.VaultLog(o.vault)
	if _, ok := vl.BreakGlass(acct(c)); ok {
		t.Fatal("setup survives the release")
	}
	if p, _ := vl.Principal(acct(c)); p.Until != w.clock+duration {
		t.Fatal("until", p.Until)
	}
	// The next listing keeps the first sight until the request expires (BG-4); the ordinary request stays.
	if vs := o.views(t); len(vs) != 1 || vs[0].Request.Mode != access.ModeRequest || len(a.e.BreakGlassSeen()) != 1 {
		t.Fatalf("after release %+v %v", vs, a.e.BreakGlassSeen())
	}
}

// TestBreakGlassOtherAdmin: an admin who never designated the responder releases. No user acts, so the
// responder does not become a contact of that admin (02 PN-1), whose vaults would then be used (05 SH-11).
func TestBreakGlassOtherAdmin(t *testing.T) {
	o := newOffice(t)
	w, a, b, c := o.w, o.a, o.bob, o.carol
	ok(t, a.e.Grant(w.ctx, a.d, o.vault, []sync.Share{{Account: acct(b), Role: logs.RoleAdmin}}))
	ok(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, 0, 900))
	o.request(t, c, access.ModeBreakGlass, logs.RoleRead, 0)
	if p, ok := b.e.Pin(acct(c)); ok && p.State != sync.PinSeen {
		t.Fatal("bob pinned carol before", p)
	}
	rel, err := b.e.ReleaseBreakGlass(w.ctx, b.d, at(b), o.vault)
	ok(t, err)
	if len(rel) != 1 {
		t.Fatal("no release", rel)
	}
	if p, _ := b.e.Pin(acct(c)); p.State != sync.PinSeen {
		t.Fatal("the release made the responder a contact", p)
	}
}

// TestBreakGlassVeto (15 BG-2, BG-3, BG-4): an admin ends the setup during the waiting period; no release, and a
// new setup of the same responder does not revive the request. Alice's first sight stays bound to the ended setup
// (the new setup's entry has the request's time); bob, who never saw the request, finds it filed before a later
// setup's entry. A request filed under the new setup is released.
func TestBreakGlassVeto(t *testing.T) {
	o := newOffice(t)
	w, a, b, d := o.w, o.a, o.bob, o.dave
	ok(t, a.e.Grant(w.ctx, a.d, o.vault, []sync.Share{{Account: acct(b), Role: logs.RoleAdmin}}))
	ok(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(d), logs.RoleWrite, 60, 900))
	old, _ := a.e.VaultLog(o.vault).BreakGlass(acct(d))
	o.request(t, d, access.ModeBreakGlass, logs.RoleWrite, 0)
	o.views(t)
	ok(t, a.e.EndBreakGlass(w.ctx, a.d, o.vault, acct(d)))
	ok(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(d), logs.RoleWrite, 60, 900))
	w.clock += 3600
	rel, err := a.e.ReleaseBreakGlass(w.ctx, a.d, at(a), o.vault)
	ok(t, err)
	if len(rel) != 0 {
		t.Fatal("released after the veto", rel)
	}
	if s := a.e.BreakGlassSeen(); len(s) != 1 || s[0].Setup != old.Seq {
		t.Fatal("first sight moved to the new setup", s)
	}
	if vs := o.views(t); vs[0].Status != access.StatusNoSetup || vs[0].Setup != 0 || vs[0].ReleaseAt != 0 {
		t.Fatalf("revived %+v", vs[0])
	}
	// A setup made after the request: bob has no first sight and finds the request filed before it.
	ok(t, a.e.EndBreakGlass(w.ctx, a.d, o.vault, acct(d)))
	ok(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(d), logs.RoleWrite, 60, 900))
	vs, err := b.e.AccessRequests(w.ctx, at(b), o.vault)
	ok(t, err)
	if vs[0].Status != access.StatusNoSetup || len(b.e.BreakGlassSeen()) != 0 {
		t.Fatalf("bob: %+v %v", vs[0], b.e.BreakGlassSeen())
	}
	w.clock += 3600
	rel, err = b.e.ReleaseBreakGlass(w.ctx, b.d, at(b), o.vault)
	ok(t, err)
	if len(rel) != 0 {
		t.Fatal("bob released the old request", rel)
	}
	// A request filed under the new setup is released after its own waiting period.
	fresh := o.request(t, d, access.ModeBreakGlass, logs.RoleWrite, 0)
	_, err = b.e.ReleaseBreakGlass(w.ctx, b.d, at(b), o.vault)
	ok(t, err)
	w.clock += 60
	rel, err = b.e.ReleaseBreakGlass(w.ctx, b.d, at(b), o.vault)
	ok(t, err)
	if len(rel) != 1 || rel[0].Responder != acct(d) {
		t.Fatal("no release of the new request", rel)
	}
	if vs, _ := b.e.AccessRequests(w.ctx, at(b), o.vault); len(vs) != 1 || vs[0].Server.ID == fresh {
		t.Fatalf("after the release %+v", vs)
	}
	want(t, a.e.EndBreakGlass(w.ctx, a.d, o.vault, acct(d)), logs.ErrMalformed) // the release ended the setup
}

// TestBreakGlassFirstSights: first sights of other vaults are kept, expired ones dropped.
func TestBreakGlassFirstSights(t *testing.T) {
	o := newOffice(t)
	w, a, c := o.w, o.a, o.carol
	other, err := a.e.CreateVault(w.ctx, a.d, logs.VaultShared, &o.org.Org)
	ok(t, err)
	for _, v := range []logs.ID{o.vault, other} {
		ok(t, a.e.SetupBreakGlass(w.ctx, a.d, v, acct(c), logs.RoleRead, logs.MaxBreakGlassWait, 900))
		_, err := c.e.RequestAccess(w.ctx, c.d, at(c), access.Params{Vault: v, Mode: access.ModeBreakGlass,
			Role: logs.RoleRead})
		ok(t, err)
		_, err = a.e.AccessRequests(w.ctx, at(a), v)
		ok(t, err)
	}
	if len(a.e.BreakGlassSeen()) != 2 {
		t.Fatal("first sights", a.e.BreakGlassSeen())
	}
	w.clock += access.RequestLifetime // exactly the expiry
	o.views(t)
	if s := a.e.BreakGlassSeen(); len(s) != 1 || s[0].Vault != other {
		t.Fatal("expired first sight kept or other vault dropped", s)
	}
	w.clock++
	_, err = a.e.AccessRequests(w.ctx, at(a), other)
	ok(t, err)
	if s := a.e.BreakGlassSeen(); len(s) != 0 {
		t.Fatal("expired first sight kept", s)
	}
}

// TestBreakGlassFaults: setup, veto and release with failing transports or invalid input.
func TestBreakGlassFaults(t *testing.T) {
	o := newOffice(t)
	w, a, c := o.w, o.a, o.carol
	eve := w.create("eve")
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(a), logs.RoleRead, 0, 900), sync.ErrInvalid)
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(eve), logs.RoleRead, 0, 900), sync.ErrInvalid)
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, logs.MaxBreakGlassWait+1, 900),
		logs.ErrMalformed)
	noID, err := account.Restore(a.d.Log(), a.d.Saved(), opts("alice"))
	ok(t, err)
	want(t, a.e.SetupBreakGlass(w.ctx, noID, o.vault, acct(c), logs.RoleRead, 0, 900), sync.ErrNoKey)
	a.withFaults(failOn("GetLog", o.vault))
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, 0, 900), errBoom)
	want(t, a.e.EndBreakGlass(w.ctx, a.d, o.vault, acct(c)), errBoom)
	_, err = a.e.ReleaseBreakGlass(w.ctx, a.d, at(a), o.vault)
	want(t, err, errBoom)
	a.withFaults(failOn("GetLog", o.org.Org))
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, 0, 900), errBoom)
	a.withFaults(failOn("AppendLog", o.vault))
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, 0, 900), errBoom)
	a.withFaults(nil)
	ok(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(c), logs.RoleRead, 0, 900))
	o.request(t, c, access.ModeBreakGlass, logs.RoleRead, 0)
	o.views(t)
	// The org log or the responder's log cannot be fetched (the vault log is held already).
	f := a.withFaults(nil)
	o.views(t)
	f.hook = failOn("GetLog", o.org.Org)
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(o.dave), logs.RoleRead, 0, 900), errBoom)
	if vs := o.views(t); !errors.Is(vs[0].Err, errBoom) {
		t.Fatalf("org log refused %+v", vs[0])
	}
	f.hook = failOn("GetLog", acct(o.dave))
	want(t, a.e.SetupBreakGlass(w.ctx, a.d, o.vault, acct(o.dave), logs.RoleRead, 0, 900), errBoom)
	// The release's key load fails, then its grant (the mirror refuses).
	a.withFaults(failOn("GetVaultEnvelopes"))
	_, err = a.e.ReleaseBreakGlass(w.ctx, a.d, at(a), o.vault)
	want(t, err, errBoom)
	a.withFaults(failOn("SetVaultMember"))
	_, err = a.e.ReleaseBreakGlass(w.ctx, a.d, at(a), o.vault)
	want(t, err, errBoom)
	// The entry lands but the sync after it fails.
	appended := false
	a.withFaults(func(op string, id logs.ID) error {
		if op == "AppendLog" {
			appended = true
		}
		if op == "GetLog" && id == o.vault && appended {
			return errBoom
		}
		return nil
	})
	want(t, a.e.EndBreakGlass(w.ctx, a.d, o.vault, acct(c)), errBoom)
}
