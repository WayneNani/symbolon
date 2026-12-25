package api_test

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/server/internal/store"
)

const week = 7 * 24 * 3600

// registerEmergency stores an emergency authority of the account directly (as RegisterAuthority would).
func (e *env) registerEmergency(account store.ID) store.ID {
	e.t.Helper()
	id, k := randID(), crypto.GenerateAuthorityKeys()
	kid := k.Kid()
	if _, err := e.db.Admin.Exec(context.Background(),
		"insert into app.authorities (account_id, id, kind, kid, bundle) values ($1, $2, 'emergency', $3, $4)",
		account, id, kid[:], k.Bundle().Bytes()); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// connect shares a vault of its own between account and each of the others, so that each pair (and no other) reads each
// other's account log (EA-33).
func (e *env) connect(account store.ID, others ...*client) {
	e.t.Helper()
	for _, o := range others {
		v := randID()
		e.exec("insert into app.vaults (id, owner_account) values ($1, $2)", v, account) // the owner becomes its admin
		e.exec("insert into app.vault_members (vault_id, account_id, role) values ($1, $2, 'read')", v, o.account)
	}
}

// setupReq is a setup with the given trustees (indices 1…n).
func setupReq(authority store.ID, trustees ...*client) *symbolonv1.CreateEmergencySetupRequest {
	r := &symbolonv1.CreateEmergencySetupRequest{AuthorityId: authority[:], Threshold: 2, WaitSeconds: week}
	for i, t := range trustees {
		r.Shares = append(r.Shares, &symbolonv1.EmergencyShareUpload{TrusteeAccount: t.account[:], Index: uint32(i + 1),
			Envelope: []byte("share")})
	}
	return r
}

// adminSetup stores a setup of account with the given trustees directly.
func (e *env) adminSetup(account store.ID, trustees ...*client) store.ID {
	e.t.Helper()
	ctx := context.Background()
	auth := e.registerEmergency(account)
	if _, err := e.db.Admin.Exec(ctx, "insert into app.emergency_setups (account_id, authority_id, threshold, wait_seconds) "+
		"values ($1, $2, 2, $3)", account, auth, week); err != nil {
		e.t.Fatal(err)
	}
	for i, t := range trustees {
		if _, err := e.db.Admin.Exec(ctx, "insert into app.emergency_shares (account_id, authority_id, trustee_id, idx, envelope) "+
			"values ($1, $2, $3, $4, 'share')", account, auth, t.account, i+1); err != nil {
			e.t.Fatal(err)
		}
	}
	return auth
}

// adminRequest stores a request of requester against a setup, created ago seconds in the past.
func (e *env) adminRequest(owner, auth, requester store.ID, ago int) store.ID {
	e.t.Helper()
	id := randID()
	if _, err := e.db.Admin.Exec(context.Background(), "insert into app.emergency_requests "+
		"(id, account_id, authority_id, requester_id, request, created_at) values ($1, $2, $3, $4, 'req', "+
		"now() - make_interval(secs => $5))", id, owner, auth, requester, ago); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// emergencyCalls are the rows of EmergencyService in the access matrix. The owner's setup lists the reader and the
// writer as trustees.
func emergencyCalls(t *testing.T, e *env, owner, reader, writer, stranger *client) map[string]call {
	t.Helper()
	setup := e.adminSetup(owner.account, reader, writer)
	vetoSetup := e.adminSetup(owner.account, reader, writer)
	releaseSetup := e.adminSetup(owner.account, reader, writer)
	readerReq := e.adminRequest(owner.account, setup, reader.account, 2*week)
	// Trustees of the personas' own setups: two accounts without any other relation (no new log reads between the
	// personas, which the sharing rows check).
	t1, t2 := e.signUp("trustee-1"), e.signUp("trustee-2")
	_ = stranger
	others := func(*client) []*client { return []*client{t1, t2} }
	return map[string]call{
		"CreateEmergencySetup for an own emergency authority": {"symbolon.v1.EmergencyService.CreateEmergencySetup", func(ctx context.Context, p *client) error {
			auth := randID()
			if p.account != (store.ID{}) {
				auth = e.registerEmergency(p.account)
				e.connect(p.account, others(p)...)
			}
			_, err := p.emerg.CreateEmergencySetup(ctx, req(setupReq(auth, others(p)...)))
			if p == owner && code(err) == connect.CodeAborted {
				return nil // allowed, but the owner has the setups of the rows below already (EA-33)
			}
			return err
		}},
		"DeleteEmergencySetup of an own setup": {"symbolon.v1.EmergencyService.DeleteEmergencySetup", func(ctx context.Context, p *client) error {
			auth := randID()
			if p.account != (store.ID{}) {
				auth = e.adminSetup(p.account, others(p)...)
			}
			_, err := p.emerg.DeleteEmergencySetup(ctx, req(&symbolonv1.DeleteEmergencySetupRequest{AuthorityId: auth[:]}))
			return err
		}},
		"ListEmergencyShares": {"symbolon.v1.EmergencyService.ListEmergencyShares", func(ctx context.Context, p *client) error {
			_, err := p.emerg.ListEmergencyShares(ctx, req(&symbolonv1.ListEmergencySharesRequest{}))
			return err
		}},
		"CreateEmergencyRequest for the owner's setup": {"symbolon.v1.EmergencyService.CreateEmergencyRequest", func(ctx context.Context, p *client) error {
			id := randID()
			_, err := p.emerg.CreateEmergencyRequest(ctx, req(&symbolonv1.CreateEmergencyRequestRequest{RequestId: id[:],
				OwnerAccount: owner.account[:], AuthorityId: setup[:], Request: []byte("request")}))
			return err
		}},
		"ListEmergencyRequests": {"symbolon.v1.EmergencyService.ListEmergencyRequests", func(ctx context.Context, p *client) error {
			_, err := p.emerg.ListEmergencyRequests(ctx, req(&symbolonv1.ListEmergencyRequestsRequest{Scope: symbolonv1.EmergencyScope_EMERGENCY_SCOPE_OWN}))
			return err
		}},
		"VetoEmergencyRequest of a request against the owner's setup": {"symbolon.v1.EmergencyService.VetoEmergencyRequest", func(ctx context.Context, p *client) error {
			r := e.adminRequest(owner.account, vetoSetup, writer.account, 0)
			_, err := p.emerg.VetoEmergencyRequest(ctx, req(&symbolonv1.VetoEmergencyRequestRequest{RequestId: r[:]}))
			return err
		}},
		"PutEmergencyRelease for the reader's request after the waiting period": {"symbolon.v1.EmergencyService.PutEmergencyRelease", func(ctx context.Context, p *client) error {
			r := e.adminRequest(owner.account, releaseSetup, reader.account, 2*week)
			_, err := p.emerg.PutEmergencyRelease(ctx, req(&symbolonv1.PutEmergencyReleaseRequest{RequestId: r[:],
				Envelope: []byte("release")}))
			return err
		}},
		"ListEmergencyReleases of the reader's request": {"symbolon.v1.EmergencyService.ListEmergencyReleases", func(ctx context.Context, p *client) error {
			_, err := p.emerg.ListEmergencyReleases(ctx, req(&symbolonv1.ListEmergencyReleasesRequest{RequestId: readerReq[:]}))
			return err
		}},
	}
}

// TestEmergencyFlow: setup, shares for the trustees, a request, the server-side waiting period and veto (EA-27),
// releases to the requester only, the emergency authority's sign-in gate, and deletion.
func TestEmergencyFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner := e.signUp("owner")
	a, b, c := e.signUp("trustee-a"), e.signUp("trustee-b"), e.signUp("trustee-c")
	auth := e.registerEmergency(owner.account)
	if _, err := owner.emerg.CreateEmergencySetup(ctx, req(setupReq(auth, a, b))); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("setup with strangers as trustees (EA-33): %v", err)
	}
	e.connect(owner.account, a, b, c)

	// invalid setups
	bad := []*symbolonv1.CreateEmergencySetupRequest{
		setupReq(randID(), a, b),        // no such emergency authority
		setupReq(owner.authority, a, b), // a device, not an emergency authority
		setupReq(auth, owner, a),        // the owner as trustee
		{AuthorityId: auth[:], Threshold: 3, WaitSeconds: week, Shares: setupReq(auth, a, b).Shares}, // k > n
	}
	for i, r := range bad {
		if _, err := owner.emerg.CreateEmergencySetup(ctx, req(r)); code(err) != connect.CodeInvalidArgument {
			t.Fatalf("bad setup %d: %v", i, err)
		}
	}
	must(owner.emerg.CreateEmergencySetup(ctx, req(setupReq(auth, a, b, c))))
	if _, err := owner.emerg.CreateEmergencySetup(ctx, req(setupReq(auth, a, b))); code(err) != connect.CodeAborted {
		t.Fatalf("second setup: %v", err)
	}
	shares := must(b.emerg.ListEmergencyShares(ctx, req(&symbolonv1.ListEmergencySharesRequest{}))).Msg.GetShares()
	if len(shares) != 1 || shares[0].GetIndex() != 2 || shares[0].GetWaitSeconds() != week || shares[0].GetThreshold() != 2 {
		t.Fatalf("shares of b: %v", shares)
	}
	if n := len(must(owner.emerg.ListEmergencyShares(ctx, req(&symbolonv1.ListEmergencySharesRequest{}))).Msg.GetShares()); n != 0 {
		t.Fatal("the owner holds no share")
	}

	// a request by a; b and c see it, so does the owner; the owner's co-trustee logs are readable (EA-28)
	rid := randID()
	created := must(a.emerg.CreateEmergencyRequest(ctx, req(&symbolonv1.CreateEmergencyRequestRequest{RequestId: rid[:],
		OwnerAccount: owner.account[:], AuthorityId: auth[:], Request: []byte("signed")}))).Msg.GetCreatedAt()
	if created == nil {
		t.Fatal("no server time")
	}
	own, trustee := symbolonv1.EmergencyScope_EMERGENCY_SCOPE_OWN, symbolonv1.EmergencyScope_EMERGENCY_SCOPE_TRUSTEE
	for x, scope := range map[*client]symbolonv1.EmergencyScope{owner: own, b: trustee, c: trustee} {
		rs := must(x.emerg.ListEmergencyRequests(ctx, req(&symbolonv1.ListEmergencyRequestsRequest{Scope: scope}))).Msg.GetRequests()
		if len(rs) != 1 || string(rs[0].GetRequest()) != "signed" || rs[0].GetVetoed() {
			t.Fatalf("requests: %v", rs)
		}
	}
	for _, pair := range [][2]*client{{a, owner}, {owner, a}, {b, a}} {
		if _, err := pair[0].share.GetPeerAccountLog(ctx, req(&symbolonv1.GetPeerAccountLogRequest{AccountId: pair[1].account[:]})); err != nil {
			t.Fatalf("linked log: %v", err)
		}
	}
	listed := func(x *client, m *symbolonv1.ListEmergencyRequestsRequest) (int, bool) {
		t.Helper()
		r := must(x.emerg.ListEmergencyRequests(ctx, req(m))).Msg
		return len(r.GetRequests()), r.GetHasMore()
	}
	for _, x := range []struct {
		who  *client
		req  *symbolonv1.ListEmergencyRequestsRequest
		want int
	}{
		{owner, &symbolonv1.ListEmergencyRequestsRequest{Scope: own, PageSize: 1}, 1},
		{owner, &symbolonv1.ListEmergencyRequestsRequest{Scope: trustee}, 0},
		{b, &symbolonv1.ListEmergencyRequestsRequest{Scope: own}, 0},
		{b, &symbolonv1.ListEmergencyRequestsRequest{Scope: trustee}, 1},
		{owner, &symbolonv1.ListEmergencyRequestsRequest{Scope: own, AfterRequestId: rid[:]}, 0},
	} {
		if n, more := listed(x.who, x.req); n != x.want || more {
			t.Fatalf("%v: %d requests, more %v; want %d", x.req, n, more, x.want)
		}
	}
	for _, m := range []*symbolonv1.ListEmergencyRequestsRequest{{}, {Scope: 3}, {Scope: own, PageSize: 257}, {Scope: own, AfterRequestId: []byte{1}}} {
		_, err := owner.emerg.ListEmergencyRequests(ctx, req(m))
		expect(t, "invalid listing", err, connect.CodeInvalidArgument)
	}
	_, err := b.emerg.ListEmergencyShares(ctx, req(&symbolonv1.ListEmergencySharesRequest{AfterOwnerAccount: owner.account[:]}))
	expect(t, "half a cursor", err, connect.CodeInvalidArgument)
	if r := must(b.emerg.ListEmergencyShares(ctx, req(&symbolonv1.ListEmergencySharesRequest{OwnerAccount: owner.account[:],
		AfterOwnerAccount: owner.account[:], AfterAuthorityId: auth[:]}))).Msg; len(r.GetShares()) != 0 || r.GetHasMore() {
		t.Fatalf("shares after the last one: %v", r)
	}

	stranger := e.signUp("stranger")
	if _, err := stranger.share.GetPeerAccountLog(ctx, req(&symbolonv1.GetPeerAccountLogRequest{AccountId: owner.account[:]})); code(err) != connect.CodeNotFound {
		t.Fatalf("stranger reads the owner's log: %v", err)
	}

	// releases: not before the waiting period, not by the requester
	put := func(x *client, id store.ID) error {
		_, err := x.emerg.PutEmergencyRelease(ctx, req(&symbolonv1.PutEmergencyReleaseRequest{RequestId: id[:], Envelope: []byte("r")}))
		return err
	}
	if err := put(b, rid); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("early release: %v", err)
	}
	if _, err := e.db.Admin.Exec(ctx, "update app.emergency_requests set created_at = created_at - interval '8 days' where id = $1", rid); err != nil {
		t.Fatal(err)
	}
	if err := put(a, rid); code(err) != connect.CodeNotFound {
		t.Fatalf("release by the requester: %v", err)
	}
	if err := put(b, rid); err != nil {
		t.Fatal(err)
	}
	if err := put(b, rid); code(err) != connect.CodeAborted {
		t.Fatalf("second release: %v", err)
	}
	rels := must(a.emerg.ListEmergencyReleases(ctx, req(&symbolonv1.ListEmergencyReleasesRequest{RequestId: rid[:]}))).Msg.GetReleases()
	if len(rels) != 1 || rels[0].GetIndex() != 2 {
		t.Fatalf("releases: %v", rels)
	}

	// the emergency authority may sign in now (a request passed the period without veto); after the veto it may not
	_, kind, err := signinKind(e, owner.account, auth)
	if err != nil || kind != "emergency" {
		t.Fatalf("emergency sign-in while open: %v %q", err, kind)
	}
	if _, err := b.emerg.VetoEmergencyRequest(ctx, req(&symbolonv1.VetoEmergencyRequestRequest{RequestId: rid[:]})); code(err) != connect.CodeNotFound {
		t.Fatalf("veto by a trustee: %v", err)
	}
	must(owner.emerg.VetoEmergencyRequest(ctx, req(&symbolonv1.VetoEmergencyRequestRequest{RequestId: rid[:]})))
	if n := len(must(a.emerg.ListEmergencyReleases(ctx, req(&symbolonv1.ListEmergencyReleasesRequest{RequestId: rid[:]}))).Msg.GetReleases()); n != 0 {
		t.Fatal("releases kept after the veto")
	}
	if err := put(c, rid); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("release after the veto: %v", err)
	}
	if _, _, err := signinKind(e, owner.account, auth); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("emergency sign-in after the veto: %v", err)
	}

	// at most 2 open requests per requester and setup (EA-31)
	for i := range 3 {
		id := randID()
		_, err := b.emerg.CreateEmergencyRequest(ctx, req(&symbolonv1.CreateEmergencyRequestRequest{RequestId: id[:],
			OwnerAccount: owner.account[:], AuthorityId: auth[:], Request: []byte("r")}))
		if want := connect.Code(0); i == 2 {
			want = connect.CodeResourceExhausted
			if code(err) != want {
				t.Fatalf("request %d: %v", i, err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}

	must(owner.emerg.DeleteEmergencySetup(ctx, req(&symbolonv1.DeleteEmergencySetupRequest{AuthorityId: auth[:]})))
	if _, err := owner.emerg.DeleteEmergencySetup(ctx, req(&symbolonv1.DeleteEmergencySetupRequest{AuthorityId: auth[:]})); code(err) != connect.CodeNotFound {
		t.Fatalf("second delete: %v", err)
	}
	if n := len(must(b.emerg.ListEmergencyShares(ctx, req(&symbolonv1.ListEmergencySharesRequest{}))).Msg.GetShares()); n != 0 {
		t.Fatal("shares kept after the delete")
	}
}

// signinKind asks the store for the sign-in bundle of an authority (EA-27 gate).
func signinKind(e *env, account, authority store.ID) ([]byte, string, error) {
	kind, bundle, err := e.st.SigninAuthority(context.Background(), account, authority)
	return bundle, kind, err
}

// TestEmergencyStorageFailures: a failing table makes every EmergencyService call fail with Internal.
func TestEmergencyStorageFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	owner, a, b := e.signUp("owner"), e.signUp("trustee-a"), e.signUp("trustee-b")
	auth := e.adminSetup(owner.account, a, b)
	rid := e.adminRequest(owner.account, auth, a.account, 2*week)
	if _, err := b.emerg.PutEmergencyRelease(ctx, req(&symbolonv1.PutEmergencyReleaseRequest{RequestId: rid[:], Envelope: []byte("r")})); err != nil {
		t.Fatal(err)
	}
	fresh := e.registerEmergency(owner.account)
	cases := []struct {
		name, table string
		do          func() error
	}{
		{"setup", "emergency_setups", func() error {
			_, err := owner.emerg.CreateEmergencySetup(ctx, req(setupReq(fresh, a, b)))
			return err
		}},
		{"delete", "emergency_setups", func() error {
			_, err := owner.emerg.DeleteEmergencySetup(ctx, req(&symbolonv1.DeleteEmergencySetupRequest{AuthorityId: auth[:]}))
			return err
		}},
		{"shares", "emergency_shares", func() error {
			_, err := a.emerg.ListEmergencyShares(ctx, req(&symbolonv1.ListEmergencySharesRequest{}))
			return err
		}},
		{"request", "emergency_requests", func() error {
			id := randID()
			_, err := a.emerg.CreateEmergencyRequest(ctx, req(&symbolonv1.CreateEmergencyRequestRequest{RequestId: id[:],
				OwnerAccount: owner.account[:], AuthorityId: auth[:], Request: []byte("q")}))
			return err
		}},
		{"requests", "emergency_requests", func() error {
			_, err := a.emerg.ListEmergencyRequests(ctx, req(&symbolonv1.ListEmergencyRequestsRequest{Scope: symbolonv1.EmergencyScope_EMERGENCY_SCOPE_TRUSTEE}))
			return err
		}},
		{"veto", "emergency_requests", func() error {
			_, err := owner.emerg.VetoEmergencyRequest(ctx, req(&symbolonv1.VetoEmergencyRequestRequest{RequestId: rid[:]}))
			return err
		}},
		{"release", "emergency_releases", func() error {
			r2 := e.adminRequest(owner.account, auth, a.account, 2*week)
			_, err := b.emerg.PutEmergencyRelease(ctx, req(&symbolonv1.PutEmergencyReleaseRequest{RequestId: r2[:], Envelope: []byte("r")}))
			return err
		}},
		{"releases", "emergency_releases", func() error {
			_, err := a.emerg.ListEmergencyReleases(ctx, req(&symbolonv1.ListEmergencyReleasesRequest{RequestId: rid[:]}))
			return err
		}},
	}
	for _, c := range cases {
		restore := e.sabotage(c.table, "app_owner")
		if got := code(c.do()); got != connect.CodeInternal {
			t.Errorf("%s: %v, want internal", c.name, got)
		}
		restore()
	}
}
