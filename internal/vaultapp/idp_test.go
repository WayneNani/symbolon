package vaultapp

import (
	"context"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
	"github.com/WayneNani/symbolon/internal/idpflow"
	"github.com/WayneNani/symbolon/internal/idpflow/idptest"
)

// idpTeam is a world with an org of the phone (threshold 1) whose policy requires a login at a fake IdP, an org
// vault with an item, a second org without the policy and a paired app that logs in through the fake IdP.
type idpTeam struct {
	w        *world
	x        *desk
	p        *idptest.Provider
	org, two logs.ID
	vault    logs.ID // of org
	plain    logs.ID // of two
}

func newIdPTeam(t *testing.T) *idpTeam {
	w := newWorld(t)
	ph, ctx := w.phone, w.ctx
	p := idptest.New()
	t.Cleanup(p.Close)
	p.Now = w.clock.Now
	p.Groups = []string{"team"}
	keys, err := oidc.ParseKeySet(p.JWKS())
	must(t, err)
	w.srv.SetIdPIssuers(map[string]*oidc.KeySet{p.Issuer(): keys})
	ref, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	v, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, &ref.Org)
	must(t, err)
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Ops", Tags: []string{devicelayer.TagVaultName}})
	ph.put(v, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "runbook"})
	two, err := ph.eng.CreateOrg(ctx, ph.d)
	must(t, err)
	v2, err := ph.eng.CreateVault(ctx, ph.d, logs.VaultShared, &two.Org) // an org vault of another org
	must(t, err)
	ph.put(v2, logs.NewID(), &items.Plain{Type: items.TypeNote, Title: "Plain", Tags: []string{devicelayer.TagVaultName}})
	ph.recordOrg("Team", ref.Org)
	ph.recordOrg("Team again", ref.Org)
	ph.recordOrg("Plain", two.Org)
	ph.record(devicelayer.TagOrg, "broken", devicelayer.LabelOrg, "zz")
	ph.record(devicelayer.TagOrg, "unpinned", devicelayer.LabelOrg, logs.NewID().String())
	// The app is paired before the policy (TestIdPPairUnderPolicy pairs after it).
	x := w.desk()
	x.app.cfg.IdP = idpflow.Config{HTTP: p.Client(), Open: p.Browser, Timeout: 5 * time.Second, Now: w.clock.Now}
	x.pair()
	pol := logs.DefaultPolicy()
	pol.IdP = &logs.IdPPolicy{Issuer: p.Issuer(), ClientID: "symbolon", MaxAge: 12 * 3600, Group: "team"}
	q, err := ph.eng.SetPolicy(ctx, ph.d, ref.Org, pol)
	must(t, err)
	if !q.Appended {
		t.Fatal("policy not appended")
	}
	_, err = x.b.SyncNow()
	must(t, err)
	return &idpTeam{w: w, x: x, p: p, org: ref.Org, two: two.Org, vault: v, plain: v2}
}

func (tm *idpTeam) hasRunbook() bool {
	tm.w.t.Helper()
	list, err := tm.x.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "runbook"})
	must(tm.w.t, err)
	return len(list) == 1
}

// TestIdPLogin: the org's vault stays refused until the login (fail closed, IP-17); the login in the system browser
// is checked, presented and recorded, the owner sets the server's mirror (IP-15), and the vault opens.
func TestIdPLogin(t *testing.T) {
	tm := newIdPTeam(t)
	x := tm.x
	if tm.hasRunbook() {
		t.Fatal("org vault open without an IdP login")
	}
	orgs, err := x.b.ListIdPOrgs()
	must(t, err)
	if len(orgs) != 1 || orgs[0].Name != "Team" || orgs[0].Valid || orgs[0].ValidUntil != nil || orgs[0].Issuer != tm.p.Issuer() {
		t.Fatalf("%+v", orgs)
	}
	res, err := x.b.IdPLogin(tm.org.String())
	must(t, err)
	if !res.Enforced || res.SubjectChanged || res.ValidUntil == "" {
		t.Fatalf("%+v", res)
	}
	if v, ok := tm.w.srv.IdPMirror(tm.org); !ok || v.Issuer != tm.p.Issuer() {
		t.Fatal("mirror not set")
	}
	if org, ok := tm.w.srv.IdPVaultOrg(tm.vault); !ok || org != tm.org {
		t.Fatal("org vault not linked")
	}
	if org, ok := tm.w.srv.IdPVaultOrg(tm.plain); ok {
		t.Fatalf("the vault of another org is linked to %s", org)
	}
	if !tm.hasRunbook() {
		t.Fatal("org vault still refused after the login")
	}
	created, err := x.b.CreateVault("Neu", "shared", tm.org.String())
	must(t, err)
	id, _ := parseID(created)
	if org, ok := tm.w.srv.IdPVaultOrg(id); !ok || org != tm.org {
		t.Fatal("a new org vault is not linked")
	}
	orgs, err = x.b.ListIdPOrgs()
	must(t, err)
	if !orgs[0].Valid || orgs[0].ValidUntil == nil {
		t.Fatalf("%+v", orgs)
	}
	// a second login with the mirror in place, as another IdP account: the server refuses the other subject
	tm.p.Subject = "mallory"
	_, err = x.b.IdPLogin(tm.org.String())
	if err == nil {
		t.Fatal("login with another subject accepted")
	}
	tm.p.Subject = "user-1"
	res, err = x.b.IdPLogin(tm.org.String())
	must(t, err)
	if !res.Enforced || res.SubjectChanged {
		t.Fatalf("%+v", res)
	}
	// a mirror that differs from the signed policy: the owner's login sets it again (IP-15)
	mirror, _ := tm.w.srv.IdPMirror(tm.org)
	other := mirror
	other.MaxAge = 3600
	o, _ := x.app.s.eng.Org(tm.org)
	must(t, devicelayer.SetIdPMirror(tm.w.ctx, x.app.s.conn.(sync.IdPTransport), o, other))
	res, err = x.b.IdPLogin(tm.org.String())
	must(t, err)
	if v, _ := tm.w.srv.IdPMirror(tm.org); v != mirror || !res.Enforced {
		t.Fatalf("mirror %+v", v)
	}
	// the login runs out after max_age
	tm.w.clock.advance(13 * time.Hour) // the app locked meanwhile
	must(t, x.b.Unlock())
	if tm.hasRunbook() {
		t.Fatal("org vault open after max_age")
	}
	orgs, err = x.b.ListIdPOrgs()
	must(t, err)
	if orgs[0].Valid {
		t.Fatalf("%+v", orgs)
	}
}

func TestIdPLoginRefusals(t *testing.T) {
	tm := newIdPTeam(t)
	x := tm.x
	_, err := x.b.IdPLogin("zz")
	wantCode(t, err, CodeNotFound)
	_, err = x.b.IdPLogin(tm.two.String()) // no IdP policy
	wantCode(t, err, CodeInvalid)
	// the token fails the client's own check (the group)
	tm.p.Groups = []string{"staff"}
	_, err = x.b.IdPLogin(tm.org.String())
	wantCode(t, err, CodeIntegrity)
	tm.p.Groups = []string{"team"}
	// no browser: the wait ends at once
	x.app.cfg.IdP.Open = func(context.Context, string) error { return errInjected }
	_, err = x.b.IdPLogin(tm.org.String())
	wantCode(t, err, CodeCancelled)
	// the user cancels while the browser is open
	x.app.cfg.IdP.Open = func(context.Context, string) error { return x.b.CancelIdPLogin() }
	_, err = x.b.IdPLogin(tm.org.String())
	wantCode(t, err, CodeCancelled)
	// a lock while the browser is open discards the login
	x.app.cfg.IdP.Open = func(context.Context, string) error { x.app.Lock(); return nil }
	_, err = x.b.IdPLogin(tm.org.String())
	wantCode(t, err, CodeLocked)
	must(t, x.b.Unlock())
	// one login at a time
	x.app.mu.Lock()
	x.app.idpCancel = func() {}
	x.app.mu.Unlock()
	_, err = x.b.IdPLogin(tm.org.String())
	wantCode(t, err, CodeInvalid)
	must(t, x.b.CancelIdPLogin())
	x.app.mu.Lock()
	x.app.idpCancel = nil
	x.app.mu.Unlock()
	must(t, x.b.CancelIdPLogin()) // nothing to cancel
	// the IdP is gone
	x.app.cfg.IdP.Open = tm.p.Browser
	tm.p.Close()
	_, err = x.b.IdPLogin(tm.org.String())
	wantCode(t, err, CodeUnavailable)
	if tm.hasRunbook() {
		t.Fatal("org vault open without a login")
	}
	// a local session has no server to present the token to
	x.app.mu.Lock()
	x.app.s.conn = offlineConn{}
	x.app.mu.Unlock()
	_, err = x.b.IdPLogin(tm.org.String())
	wantCode(t, err, CodeUnavailable)
}

// TestIdPPairUnderPolicy (OI-250, 24 IP-18): a device paired while the policy applies skips the org's vaults in the
// handover (fail closed) and opens them after its own login.
func TestIdPPairUnderPolicy(t *testing.T) {
	tm := newIdPTeam(t)
	y := tm.w.desk()
	y.app.cfg.IdP = tm.x.app.cfg.IdP
	y.pair()
	runbook := func() int {
		list, err := y.b.ListItems(ListQuery{Scope: ListScope{Kind: "all"}, Text: "runbook"})
		must(t, err)
		return len(list)
	}
	if runbook() != 0 {
		t.Fatal("org vault open on a new device without a login")
	}
	_, err := y.b.IdPLogin(tm.org.String())
	must(t, err)
	if runbook() != 1 {
		t.Fatal("org vault still refused after the login")
	}
}
