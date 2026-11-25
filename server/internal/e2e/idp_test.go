package e2e_test

import (
	"context"
	"errors"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/idpflow/idptest"
	"github.com/WayneNani/symbolon/server/internal/api"
)

var (
	idpOnce     stdsync.Once
	idpProvider *idptest.Provider
)

// e2eIdP is the fake OpenID provider of the end-to-end tests (one per test binary).
func e2eIdP() *idptest.Provider {
	idpOnce.Do(func() {
		idpProvider = idptest.New()
		idpProvider.Groups = []string{"team"}
	})
	return idpProvider
}

// e2eIssuers is the operator's issuer configuration of the test server (spec/24 IP-13).
func e2eIssuers() api.IdPIssuers {
	keys, err := oidc.ParseKeySet(e2eIdP().JWKS())
	if err != nil {
		panic(err)
	}
	return api.IdPIssuers{e2eIdP().Issuer(): keys}
}

// TestIdPEndToEnd (spec/24) over TLS against the API server and Postgres with a fake OpenID provider: the org's
// policy requires the IdP; the server gate and the client check refuse bob's vault until bob logs in through the
// real loopback flow (PKCE, nonce bound to his session key); a new session of the same device keeps the login; a
// token bound to another session is refused; when the login runs out at the server the vault is refused again.
func TestIdPEndToEnd(t *testing.T) {
	w := newWorld(t)
	ctx := w.ctx
	p := e2eIdP()
	alice, bob := w.newAccount("alice"), w.newAccount("bob")
	ref, err := alice.e.CreateOrg(ctx, alice.d)
	ok(t, err)
	org := ref.Org
	w.join(alice, bob, org)
	vault, err := alice.e.CreateVault(ctx, alice.d, logs.VaultShared, &org)
	ok(t, err)
	_, err = alice.e.SyncVault(ctx, vault)
	ok(t, err)
	alice.writeIn(vault, logs.NewID(), note("db"))
	ok(t, alice.e.Grant(ctx, alice.d, vault, []sync.Share{{Account: bob.d.Log().Account(), Role: logs.RoleRead}}))
	if titles, err := bob.titles(vault); err != nil || len(titles) != 1 {
		t.Fatalf("bob before the policy: %v %v", titles, err)
	}

	v := logs.IdPPolicy{Issuer: p.Issuer(), ClientID: "symbolon", MaxAge: 3600, Group: "team"}
	pol := logs.DefaultPolicy()
	pol.IdP = &v
	_, err = alice.e.SetPolicy(ctx, alice.d, org, pol)
	ok(t, err)
	ok(t, alice.s.LinkVaultOrg(ctx, vault, org))
	ok(t, alice.s.SetOrgIdP(ctx, org, v, 3))

	// Without a login: the server refuses with the gate's detail (sync.ErrIdPLogin), and so does bob's client.
	if _, err := bob.titles(vault); !errors.Is(err, sync.ErrIdPLogin) {
		t.Fatalf("bob without login: %v", err)
	}
	login := func(x *dev, s *client.Session) *idpflow.Result {
		t.Helper()
		res, err := idpflow.Config{HTTP: p.Client(), Open: p.Browser, Timeout: 10 * time.Second}.Login(ctx,
			idpflow.Request{Issuer: v.Issuer, ClientID: v.ClientID, Group: v.Group, SessionKey: s.SessionPublicKey()})
		ok(t, err)
		return res
	}
	res := login(bob, bob.s)
	// The token is bound to bob's session: presented in alice's session it is refused.
	if _, err := alice.s.PresentIdPAssertion(ctx, org, res.IDToken); !errors.Is(err, sync.ErrForbidden) {
		t.Fatalf("token of another session: %v", err)
	}
	until, err := bob.s.PresentIdPAssertion(ctx, org, res.IDToken)
	ok(t, err)
	if until < uint64(time.Now().Unix())+3500 { //nolint:gosec // G115: after 1970
		t.Fatalf("valid until %d", until)
	}
	_, err = bob.e.RecordIdPLogin(ctx, org, v.Issuer, v.ClientID, oidc.Subject(v.Issuer, res.Claims.Subject))
	ok(t, err)
	if titles, err := bob.titles(vault); err != nil || len(titles) != 1 {
		t.Fatalf("bob after login: %v %v", titles, err)
	}

	// A new session of the same device authority keeps the login (the CLI signs in per command, IP-11).
	s2, err := w.cl.SignIn(ctx, bob.d.Log().Account(), bob.d.Authority(), keys(t, bob.d))
	ok(t, err)
	view, err := s2.GetOrgIdP(ctx, org)
	ok(t, err)
	if view.ValidUntil == 0 || !view.SubjectBound || view.Policy == nil || *view.Policy != v {
		t.Fatalf("view of a new session: %+v", view)
	}
	if _, err := s2.GetVaultEnvelopes(ctx, vault, 0); err != nil {
		t.Fatalf("new session of the logged-in device: %v", err)
	}

	// The login runs out at the server: the gate refuses again, although the client's own check still passes.
	if _, err := w.db.Admin.Exec(context.Background(), "update app.idp_logins set valid_until = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.GetVaultEnvelopes(ctx, vault, 0); !errors.Is(err, sync.ErrIdPLogin) {
		t.Fatalf("after the server login ran out: %v", err)
	}
}
