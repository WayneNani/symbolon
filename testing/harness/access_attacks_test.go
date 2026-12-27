package harness_test

// Temporary grants, access requests and break-glass (AP 3.10, spec/15) against a malicious server: an extended
// expiry, an expired grantee the server keeps serving, forged and replayed requests, an early break-glass release
// and a suppressed veto (06 rows TG, AR, BG; model M11).

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/testing/harness"
	"github.com/WayneNani/symbolon/testing/harness/memserver"
)

// accessServer is a malicious AccessService for one client: it rewrites the requests the client lists.
type accessServer struct {
	sync.AccessTransport
	edit func([]sync.AccessRecord) []sync.AccessRecord
}

func (a *accessServer) ListAccessRequests(ctx context.Context, v logs.ID) ([]sync.AccessRecord, error) {
	out, err := a.AccessTransport.ListAccessRequests(ctx, v)
	if err != nil {
		return nil, err
	}
	return a.edit(out), nil
}

// ac returns the honest access transport of a device's account.
func (x *device) ac() sync.AccessTransport { return x.n.back.Session(acctOf(x)) }

// team is an org of alice with members bob, carol and dave and an org vault of alice with one secret.
type team struct {
	*family
	bob, carol, dave *device
	vault            logs.ID
}

func newTeam(t *testing.T) *team {
	t.Helper()
	f := newFamily(t)
	tm := &team{family: f}
	tm.bob = f.join(t, "bob", f.alice, f.alice)
	tm.carol = f.join(t, "carol", f.alice, f.alice)
	tm.dave = f.join(t, "dave", f.alice, f.alice)
	v, err := f.alice.e.CreateVault(f.n.ctx, f.alice.d, logs.VaultShared, &f.org.Org)
	noErr(t, err)
	writeSecret(t, f.alice, v, logs.NewID(), "DB", "root")
	tm.vault = v
	return tm
}

func (tm *team) request(t *testing.T, x *device, mode string, role logs.Role) logs.ID {
	t.Helper()
	id, err := x.e.RequestAccess(tm.n.ctx, x.d, x.ac(), access.Params{Vault: tm.vault, Mode: mode, Role: role,
		Reason: "incident"})
	noErr(t, err)
	return id
}

// rewriteGrants returns a mutation that rewrites the body of every grant of a vault a client is served.
func rewriteGrants(client string, vault logs.ID, edit func(b *logs.GrantBody)) harness.Mutation {
	return harness.Mutation{Name: "rewrite grant", Sel: harness.Sel{Clients: []string{client}, Op: harness.OpGetLog,
		Kind: logs.KindVault, ID: vault}, Edit: func(_ harness.Call, p *harness.Payload) {
		for i, raw := range p.Bytes {
			e, err := logs.Decode(raw)
			if err != nil || e.Type != logs.TypeGrant {
				continue
			}
			var b logs.GrantBody
			if cbor.Unmarshal(e.Body, &b) != nil {
				continue
			}
			edit(&b)
			body, _ := cbor.Marshal(b)
			e.Body = body
			p.Bytes[i] = e.Encode()
		}
	}}
}

// TestAttack_TG_ExtendedExpiry (15 TG-1, TG-2): the server cannot extend or strip a signed expiry, and a temporary
// grantee never becomes admin; the grantee's client stops at the signed until.
func TestAttack_TG_ExtendedExpiry(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(b *logs.GrantBody)
	}{
		{"extended", func(b *logs.GrantBody) { b.Until += 1 << 20 }},
		{"stripped", func(b *logs.GrantBody) { b.Until = 0 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			tm := newTeam(t)
			n, a, b := tm.n, tm.alice, tm.bob
			until := n.clock + 600
			noErr(t, a.e.Grant(n.ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(b), Role: logs.RoleRead,
				Until: until}}))
			n.srv.Add(rewriteGrants("bob", tm.vault, c.edit))
			_, err := readVault(b, tm.vault)
			wantAny(t, c.name, err, logs.ErrSignature)
		})
	}
	tm := newTeam(t)
	n, a, b := tm.n, tm.alice, tm.bob
	until := n.clock + 600
	noErr(t, a.e.Grant(n.ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(b), Role: logs.RoleWrite, Until: until}}))
	mustRead(t, b, tm.vault, 1)
	// An admin's client refuses to make the temporary grantee an admin (TG-2): the entry is invalid.
	err := a.e.Grant(n.ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(tm.carol), Role: logs.RoleAdmin, Until: until}})
	wantAny(t, "temporary admin", err, logs.ErrMalformed)
	// The grantee's own clock decides; nothing the server serves moves it.
	n.clock = until
	_, err = readVault(b, tm.vault)
	wantAny(t, "after until", err, sync.ErrGrantExpired)
}

// TestAttack_TG_ExpiredGrantee (15 TG-5, TG-6, G7): the server keeps serving the vault to an expired grantee. Its
// client refuses the keys; the admin's next run revokes and rotates, and revisions after the rotation stay
// unreadable to it.
func TestAttack_TG_ExpiredGrantee(t *testing.T) {
	tm := newTeam(t)
	n, a, b, c := tm.n, tm.alice, tm.bob, tm.carol
	until := n.clock + 600
	noErr(t, a.e.Grant(n.ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(b), Role: logs.RoleRead, Until: until},
		{Account: acctOf(c), Role: logs.RoleRead}}))
	mustRead(t, b, tm.vault, 1)
	n.clock = until
	_, err := readVault(b, tm.vault)
	wantAny(t, "expired grantee", err, sync.ErrGrantExpired)
	revoked, err := a.e.ExpireGrants(n.ctx, a.d, tm.vault)
	noErr(t, err)
	if len(revoked) != 1 || revoked[0] != acctOf(b) {
		t.Fatal("revoked", revoked)
	}
	n.back.SetRole(tm.vault, acctOf(b), memserver.RoleRead) // the server keeps serving bob
	writeSecret(t, a, tm.vault, logs.NewID(), "AFTER", "secret after the rotation")
	mustRead(t, c, tm.vault, 2)
	if _, err := readVault(b, tm.vault); !errors.Is(err, sync.ErrNoKey) {
		t.Fatalf("expired grantee after the rotation: %v", err)
	}
	if _, err := b.e.Keys().TK(items.ID(tm.vault), 1); !errors.Is(err, sync.ErrNoKey) {
		t.Fatal("expired grantee holds the new TK")
	}
}

// TestAttack_AR_ForgedRequest (15 AR-3, AR-9): requests the server injects are shown as forged and never granted;
// an "approval" without a grant gives no access.
func TestAttack_AR_ForgedRequest(t *testing.T) {
	tm := newTeam(t)
	n, a, b := tm.n, tm.alice, tm.bob
	tm.request(t, b, access.ModeRequest, logs.RoleRead)
	eve := n.create("eve")
	stored, err := a.ac().ListAccessRequests(n.ctx, tm.vault)
	noErr(t, err)
	good := stored[0]
	parsed, err := access.ParseRequest(good.Request)
	noErr(t, err)
	mk := func(mut func(r *access.Request), signer *device) sync.AccessRecord {
		r := *parsed
		r.Nonce = logs.NewID()
		mut(&r)
		return sync.AccessRecord{ID: r.Nonce, Vault: tm.vault, Requester: acctOf(b), Request: signRequest(t, signer, &r)}
	}
	evePos := eve.d.Log()
	cases := map[string]struct {
		rec  sync.AccessRecord
		want error
	}{
		"non-member": {mk(func(r *access.Request) {
			r.Requester, r.Ref = evePos.Ref(), evePos.Head()
		}, eve), access.ErrNotMember},
		"other genesis": {mk(func(r *access.Request) { r.Requester.Genesis = crypto.Kid{1} }, b), access.ErrNotMember},
		"in bob's name": {mk(func(r *access.Request) { r.Ref = evePos.Head() }, eve), access.ErrRequest},
		"other vault":   {mk(func(r *access.Request) { r.Vault = logs.NewID() }, b), access.ErrRequest},
		"role altered": {func() sync.AccessRecord {
			r := *parsed
			r.Role = logs.RoleWrite
			enc, _ := cbor.Marshal(r)
			var w struct {
				Request []byte `cbor:"request"`
				Sig     []byte `cbor:"sig"`
			}
			noErr(t, cbor.Unmarshal(good.Request, &w))
			w.Request = enc
			out, _ := cbor.Marshal(w)
			return sync.AccessRecord{ID: r.Nonce, Vault: tm.vault, Request: out}
		}(), access.ErrRequest},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv := &accessServer{AccessTransport: a.ac(), edit: func([]sync.AccessRecord) []sync.AccessRecord {
				return []sync.AccessRecord{c.rec}
			}}
			vs, err := a.e.AccessRequests(n.ctx, srv, tm.vault)
			noErr(t, err)
			wantAny(t, name, vs[0].Err, c.want)
			wantAny(t, name, a.e.ApproveAccess(n.ctx, a.d, srv, tm.vault, c.rec.ID, logs.Hash{}, logs.RoleRead, 0), c.want)
		})
	}
	// The server "approves" by listing bob as a member: without a grant in the log bob has no key and no role.
	n.back.SetRole(tm.vault, acctOf(b), memserver.RoleRead)
	_, err = readVault(b, tm.vault)
	wantAny(t, "approval without grant", err, sync.ErrNoKey)
	if r, _ := b.e.VaultLog(tm.vault).RoleAt(acctOf(b), b.e.VaultLog(tm.vault).Head()); r != logs.RoleNone {
		t.Fatal("role without grant", r)
	}
}

// TestAttack_AR_SwappedRequest (15 AR-4): after the admin saw bob's request, the server serves one that carol signed under
// the same id. The approval of the first one grants nothing to carol.
func TestAttack_AR_SwappedRequest(t *testing.T) {
	tm := newTeam(t)
	n, a, c := tm.n, tm.alice, tm.carol
	id := tm.request(t, tm.bob, access.ModeRequest, logs.RoleRead)
	vs, err := a.e.AccessRequests(n.ctx, a.ac(), tm.vault)
	noErr(t, err)
	shown := vs[0].Request
	swapped := *shown
	swapped.Requester, swapped.Ref = c.d.Log().Ref(), c.d.Log().Head()
	srv := &accessServer{AccessTransport: a.ac(), edit: func([]sync.AccessRecord) []sync.AccessRecord {
		return []sync.AccessRecord{{ID: id, Vault: tm.vault, Request: signRequest(t, c, &swapped)}}
	}}
	if vs, err := a.e.AccessRequests(n.ctx, srv, tm.vault); err != nil || vs[0].Status != access.StatusOpen {
		t.Fatalf("carol's request is genuine: %+v %v", vs, err)
	}
	wantAny(t, "swapped", a.e.ApproveAccess(n.ctx, a.d, srv, tm.vault, id, shown.Hash(), shown.Role, 0), sync.ErrConflict)
	if r, _ := a.e.VaultLog(tm.vault).RoleAt(acctOf(c), a.e.VaultLog(tm.vault).Head()); r != logs.RoleNone {
		t.Fatal("carol got", r)
	}
}

// signRequest encodes and signs a request as x (AR-1).
func signRequest(t *testing.T, x *device, r *access.Request) []byte {
	t.Helper()
	enc, _ := cbor.Marshal(r)
	sig, err := x.d.Identity().Sign("access-request", enc)
	noErr(t, err)
	w, _ := cbor.Marshal(struct {
		Request []byte `cbor:"request"`
		Sig     []byte `cbor:"sig"`
	}{enc, sig.Bytes()})
	return w
}

// TestAttack_AR_ReplayedRequest (15 AR-7): a granted request the server serves again yields no second grant, also
// for break-glass after the temporary grant expired.
func TestAttack_AR_ReplayedRequest(t *testing.T) {
	tm := newTeam(t)
	n, a, b, c := tm.n, tm.alice, tm.bob, tm.carol
	id := tm.request(t, b, access.ModeRequest, logs.RoleRead)
	stored, err := a.ac().ListAccessRequests(n.ctx, tm.vault)
	noErr(t, err)
	shown, err := access.ParseRequest(stored[0].Request)
	noErr(t, err)
	noErr(t, a.e.ApproveAccess(n.ctx, a.d, a.ac(), tm.vault, id, shown.Hash(), logs.RoleRead, 0))
	_, err = a.e.Revoke(n.ctx, a.d, tm.vault, []logs.ID{acctOf(b)})
	noErr(t, err)
	// Break-glass for carol: released at once (wait 0), expired, revoked.
	noErr(t, a.e.SetupBreakGlass(n.ctx, a.d, tm.vault, acctOf(c), logs.RoleRead, 0, 900))
	tm.request(t, c, access.ModeBreakGlass, logs.RoleRead)
	bg, err := a.ac().ListAccessRequests(n.ctx, tm.vault)
	noErr(t, err)
	rel, err := a.e.ReleaseBreakGlass(n.ctx, a.d, a.ac(), tm.vault)
	noErr(t, err)
	if len(rel) != 1 {
		t.Fatal("release", rel)
	}
	n.clock = rel[0].Until
	_, err = a.e.ExpireGrants(n.ctx, a.d, tm.vault)
	noErr(t, err)
	replay := &accessServer{AccessTransport: a.ac(), edit: func([]sync.AccessRecord) []sync.AccessRecord {
		return append(stored, bg...)
	}}
	vs, err := a.e.AccessRequests(n.ctx, replay, tm.vault)
	noErr(t, err)
	for _, v := range vs {
		if v.Err != nil || v.Status != access.StatusGranted {
			t.Fatalf("replayed request %+v", v)
		}
	}
	wantAny(t, "replayed approval", a.e.ApproveAccess(n.ctx, a.d, replay, tm.vault, id, logs.Hash{}, logs.RoleRead, 0),
		access.ErrGranted)
	again, err := a.e.ReleaseBreakGlass(n.ctx, a.d, replay, tm.vault)
	noErr(t, err)
	if len(again) != 0 {
		t.Fatal("replayed break-glass released again", again)
	}
	// A client that names the request in a second grant builds an invalid entry (AR-7).
	h := vs[0].Request.Hash()
	err = a.e.Grant(n.ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(b), Role: logs.RoleRead, Request: &h}})
	wantAny(t, "second grant", err, logs.ErrMalformed)
}

// TestAttack_BG_EarlyRelease (15 BG-4, BG-5, M11 W1): the server claims the request is old; the admin's client
// counts from its own first sight on its own clock.
func TestAttack_BG_EarlyRelease(t *testing.T) {
	tm := newTeam(t)
	n, a, c := tm.n, tm.alice, tm.carol
	const wait = 3600
	noErr(t, a.e.SetupBreakGlass(n.ctx, a.d, tm.vault, acctOf(c), logs.RoleRead, wait, 900))
	tm.request(t, c, access.ModeBreakGlass, logs.RoleRead)
	n.clock += 1000
	first := n.clock
	old := &accessServer{AccessTransport: a.ac(), edit: func(l []sync.AccessRecord) []sync.AccessRecord {
		for i := range l {
			l[i].Created = 1 // "requested long ago"
		}
		return l
	}}
	rel, err := a.e.ReleaseBreakGlass(n.ctx, a.d, old, tm.vault)
	noErr(t, err)
	if len(rel) != 0 {
		t.Fatal("released on the server's word", rel)
	}
	n.clock = first + wait - 1
	rel, err = a.e.ReleaseBreakGlass(n.ctx, a.d, old, tm.vault)
	noErr(t, err)
	if len(rel) != 0 {
		t.Fatal("released before the own waiting period", rel)
	}
	// A restart keeps the first sight (persisted).
	a.reopen()
	n.clock = first + wait
	rel, err = a.e.ReleaseBreakGlass(n.ctx, a.d, old, tm.vault)
	noErr(t, err)
	if len(rel) != 1 {
		t.Fatal("no release after the waiting period", rel)
	}
	mustRead(t, c, tm.vault, 1)
}

// TestAttack_BG_SuppressedVeto (15 BG-2, BG-10, M11 L1): bob ends the setup. The server serves alice's client the
// vault log without the end-breakglass: if alice saw the veto, she reports a rollback and never releases; if she
// never saw it, her client decides to release (the documented limit), and the honest log refuses the grant at that
// position, which a malicious server would accept on a fork that bob's client detects.
func TestAttack_BG_SuppressedVeto(t *testing.T) {
	tm := newTeam(t)
	n, a, b, c := tm.n, tm.alice, tm.bob, tm.carol
	noErr(t, a.e.Grant(n.ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(b), Role: logs.RoleAdmin}}))
	noErr(t, a.e.SetupBreakGlass(n.ctx, a.d, tm.vault, acctOf(c), logs.RoleRead, 600, 900))
	tm.request(t, c, access.ModeBreakGlass, logs.RoleRead)
	_, err := a.e.AccessRequests(n.ctx, a.ac(), tm.vault)
	noErr(t, err)
	pre := a.e.VaultLog(tm.vault).Len()
	noErr(t, b.e.EndBreakGlass(n.ctx, b.d, tm.vault, acctOf(c)))
	n.clock += 600
	// Alice saw the veto: after a restart, a served log without it is a rollback.
	_, err = a.e.AccessRequests(n.ctx, a.ac(), tm.vault)
	noErr(t, err)
	a.e = openWith(t, a, &staleVault{Transport: a.transport(), vault: tm.vault, n: pre})
	_, err = a.e.ReleaseBreakGlass(n.ctx, a.d, a.ac(), tm.vault)
	wantAny(t, "admin that saw the veto", err, sync.ErrRollback)
	// An admin client that never saw the veto (fresh state) is fooled into releasing; the honest store refuses the
	// grant at the vetoed position.
	fresh := n.attach("alice", a.d)
	noErr(t, fresh.e.PinOrg(n.ctx, tm.org))
	fresh.e = openWith(t, fresh, &staleVault{Transport: fresh.transport(), vault: tm.vault, n: pre})
	_, err = fresh.e.AccessRequests(n.ctx, a.ac(), tm.vault)
	noErr(t, err)
	n.clock += 600
	_, err = fresh.e.ReleaseBreakGlass(n.ctx, fresh.d, a.ac(), tm.vault)
	wantAny(t, "admin that never saw the veto", err, sync.ErrConflict)
	if p, _ := b.e.VaultLog(tm.vault).Principal(acctOf(c)); p != nil {
		t.Fatal("responder became a principal on the honest log")
	}
}

// TestAttack_BG_RevivedRequest (15 BG-2, BG-3, BG-4): bob vetoes carol's setup while her request is pending; later
// alice designates carol anew. The server keeps serving the old request, which has not expired. No admin client
// releases it after the new waiting period: alice keeps her first sight under the ended setup, bob and a fresh
// client of alice find it filed before the new setup's entry. A request carol files under the new setup is
// released.
func TestAttack_BG_RevivedRequest(t *testing.T) {
	tm := newTeam(t)
	n, a, b, c := tm.n, tm.alice, tm.bob, tm.carol
	noErr(t, a.e.Grant(n.ctx, a.d, tm.vault, []sync.Share{{Account: acctOf(b), Role: logs.RoleAdmin}}))
	noErr(t, a.e.SetupBreakGlass(n.ctx, a.d, tm.vault, acctOf(c), logs.RoleRead, 600, 900))
	old := tm.request(t, c, access.ModeBreakGlass, logs.RoleRead)
	_, err := a.e.AccessRequests(n.ctx, a.ac(), tm.vault)
	noErr(t, err)
	noErr(t, b.e.EndBreakGlass(n.ctx, b.d, tm.vault, acctOf(c)))
	n.clock += 60
	noErr(t, a.e.SetupBreakGlass(n.ctx, a.d, tm.vault, acctOf(c), logs.RoleRead, 600, 900))
	fresh := n.attach("alice", a.d)
	noErr(t, fresh.e.PinOrg(n.ctx, tm.org))
	for _, x := range []*device{a, b, fresh} {
		_, err := x.e.AccessRequests(n.ctx, x.ac(), tm.vault)
		noErr(t, err)
	}
	n.clock += 3600
	for _, x := range []*device{a, b, fresh} {
		rel, err := x.e.ReleaseBreakGlass(n.ctx, x.d, x.ac(), tm.vault)
		noErr(t, err)
		if len(rel) != 0 {
			t.Fatalf("%s released the vetoed request: %+v", x.name, rel)
		}
		vs, err := x.e.AccessRequests(n.ctx, x.ac(), tm.vault)
		noErr(t, err)
		if len(vs) != 1 || vs[0].Server.ID != old || vs[0].Status != access.StatusNoSetup {
			t.Fatalf("%s: %+v", x.name, vs)
		}
	}
	if _, err := readVault(c, tm.vault); err == nil {
		t.Fatal("the responder reads the vault through the old request")
	}
	tm.request(t, c, access.ModeBreakGlass, logs.RoleRead)
	_, err = b.e.AccessRequests(n.ctx, b.ac(), tm.vault)
	noErr(t, err)
	n.clock += 600
	rel, err := b.e.ReleaseBreakGlass(n.ctx, b.d, b.ac(), tm.vault)
	noErr(t, err)
	if len(rel) != 1 {
		t.Fatalf("the new request is not released: %+v", rel)
	}
	if _, err := readVault(c, tm.vault); err != nil {
		t.Fatal("the responder does not read after the release", err)
	}
}

// staleVault serves a vault log only up to its first n entries (it withholds what follows).
type staleVault struct {
	sync.Transport
	vault logs.ID
	n     uint64
}

func (s *staleVault) GetLog(ctx context.Context, id logs.LogID, from uint64) ([][]byte, error) {
	out, err := s.Transport.GetLog(ctx, id, from)
	if id.Kind != logs.KindVault || id.ID != s.vault {
		return out, err
	}
	var kept [][]byte
	for i, b := range out {
		if from+uint64(i) < s.n {
			kept = append(kept, b)
		}
	}
	return kept, err
}
