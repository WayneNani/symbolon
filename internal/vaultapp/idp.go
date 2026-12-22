package vaultapp

import (
	"context"
	"errors"
	"time"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/idpflow"
)

// The IdP login of the desktop app (spec/24 IP-8a, OI-250): the same flow as `symbolon org idp login` (IP-5…IP-8,
// internal/idpflow): the system browser and a loopback redirect, the client's own check of the ID token, the
// presentation in this server session (IP-9), the server's mirror for an owner or admin (IP-15) and the record of the
// login (IP-17). The wait for the browser runs outside the app's lock; a lock meanwhile discards the token. Until a
// login is recorded the org's vaults stay refused, as before (fail closed).

// IdPOrgView is an org whose policy requires an IdP login.
type IdPOrgView struct {
	OrgID  string `json:"orgId"`
	Name   string `json:"name"`
	Issuer string `json:"issuer"`
	// ValidUntil is the end of the recorded login on this device (its clock); null without one for this policy.
	ValidUntil *string `json:"validUntil"`
	// Valid is true while the recorded login satisfies the policy (IP-17).
	Valid bool `json:"valid"`
}

// IdPLoginResult is the outcome of a login.
type IdPLoginResult struct {
	ValidUntil string `json:"validUntil"`
	// Enforced is false when the server has no mirror of the policy yet and this account cannot set it (IP-15).
	Enforced bool `json:"enforced"`
	// SubjectChanged is true when the IdP account differs from the one of this device's previous login (IP-17).
	SubjectChanged bool `json:"subjectChanged"`
}

// idpConn is the part of the server's IdPService the login uses (spec/24 IP-9, IP-15); the sessions of
// core/client and the memserver have it, a local session (07 CS-18) has not.
type idpConn interface {
	SessionPublicKey() []byte
	GetOrgIdP(ctx context.Context, org logs.ID) (sync.IdPView, error)
	SetOrgIdP(ctx context.Context, org logs.ID, v logs.IdPPolicy, policySeq uint64) error
	LinkVaultOrg(ctx context.Context, vault, org logs.ID) error
	PresentIdPAssertion(ctx context.Context, org logs.ID, idToken string) (uint64, error)
}

// idpRun is one login in progress.
type idpRun struct {
	s      *session
	conn   idpConn
	org    logs.ID
	policy logs.IdPPolicy
	admin  bool
	key    []byte
}

// idpOrgs lists the orgs of the directory whose policy has idp, synced (an org that does not sync is left out).
func (s *session) idpOrgs(ctx context.Context) []IdPOrgView {
	out := []IdPOrgView{}
	seen := map[logs.ID]bool{}
	for _, r := range s.records(orgTag) {
		id, ok := r.idOf(orgLabel)
		if !ok {
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		o, err := s.eng.SyncOrg(ctx, id)
		if err != nil {
			continue
		}
		v := o.Policy().IdP
		if v == nil {
			continue
		}
		until, valid := s.eng.IdPValidUntil(id, v)
		view := IdPOrgView{OrgID: id.String(), Name: r.name, Issuer: v.Issuer, Valid: valid}
		if until > v.MaxAge { // a recorded login for this issuer and client id
			at := iso(time.Unix(int64(until), 0)) //nolint:gosec // G115: clock seconds
			view.ValidUntil = &at
		}
		out = append(out, view)
	}
	return out
}

// startIdP syncs the org and prepares a login. a.mu is held.
func (a *App) startIdP(ctx context.Context, s *session, orgID string) (*idpRun, error) {
	if a.idpCancel != nil {
		return nil, CodeInvalid // one login at a time
	}
	conn, ok := s.conn.(idpConn)
	if !ok {
		return nil, CodeUnavailable // a local session: the token is presented in a server session
	}
	org, ok := parseID(orgID)
	if !ok {
		return nil, CodeNotFound
	}
	o, err := s.eng.SyncOrg(ctx, org)
	if err != nil {
		return nil, err
	}
	p := o.Policy()
	if p.Supported() != nil {
		return nil, CodeInvalid
	}
	if p.IdP == nil {
		return nil, CodeInvalid
	}
	role, _ := o.RoleAt(s.d.Log().Account(), o.Head())
	return &idpRun{s: s, conn: conn, org: org, policy: *p.IdP, admin: adminRole(role), key: conn.SessionPublicKey()}, nil
}

// idpLogin runs the login of IP-5…IP-8 for an org and records it (IP-17).
func (a *App) idpLogin(ctx context.Context, orgID string) (IdPLoginResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	run, err := online(a, ctx, func(ctx context.Context, s *session) (*idpRun, error) {
		r, err := a.startIdP(ctx, s, orgID)
		if err == nil {
			a.idpCancel = cancel
		}
		return r, err
	})
	if err != nil {
		return IdPLoginResult{}, err
	}
	cfg := a.cfg.IdP
	if cfg.Open == nil {
		cfg.Open = func(_ context.Context, u string) error { return a.cfg.Desktop.OpenURL(u) }
	}
	open := cfg.Open
	cfg.Open = func(ctx context.Context, u string) error {
		if err := open(ctx, u); err != nil {
			cancel() // without a browser nobody can log in: end the wait
			return err
		}
		return nil
	}
	cfg.Show = func(string) {} // the URL is opened in the system browser, never shown in the web view (RFC 8252)
	res, lerr := cfg.Login(ctx, idpflow.Request{Issuer: run.policy.Issuer, ClientID: run.policy.ClientID,
		Group: run.policy.Group, SessionKey: run.key})
	return online(a, ctx, func(ctx context.Context, s *session) (IdPLoginResult, error) {
		a.idpCancel = nil
		if s != run.s {
			return IdPLoginResult{}, CodeLocked
		}
		if lerr != nil {
			return IdPLoginResult{}, idpCode(lerr)
		}
		return a.finishIdP(ctx, run, res)
	})
}

// idpCode maps a failed flow: the user or the IdP ended it, the IdP was not reachable, or the token did not pass the
// client's own check (IP-8, IP-10).
func idpCode(err error) Code {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, idpflow.ErrDenied), errors.Is(err, idpflow.ErrTimeout):
		return CodeCancelled
	case errors.Is(err, idpflow.ErrHTTP):
		return CodeUnavailable
	}
	return CodeIntegrity
}

// finishIdP presents the verified token (IP-9), sets the server's mirror as an owner or admin (IP-15), records the
// login (IP-17) and links the org vaults this device administers. a.mu is held.
func (a *App) finishIdP(ctx context.Context, run *idpRun, res *idpflow.Result) (IdPLoginResult, error) {
	s := run.s
	if run.admin {
		s.linkIdPVaults(ctx, run)
	}
	enforced, err := s.presentIdP(ctx, run, res.IDToken)
	if err != nil {
		return IdPLoginResult{}, err
	}
	changed, err := s.eng.RecordIdPLogin(ctx, run.org, run.policy.Issuer, run.policy.ClientID,
		oidc.Subject(run.policy.Issuer, res.Claims.Subject))
	if err != nil {
		return IdPLoginResult{}, err
	}
	// The org's vaults, refused before the login, and their links at the server (IP-15).
	a.syncLocked(ctx)
	if a.s == s { // else the sync locked the app or opened the state again; the next login links them
		s.linkIdPVaults(ctx, run)
	}
	until := iso(time.Unix(int64(a.now()+run.policy.MaxAge), 0)) //nolint:gosec // G115: clock seconds
	return IdPLoginResult{ValidUntil: until, Enforced: enforced, SubjectChanged: changed}, nil
}

// presentIdP presents the token; an owner or admin sets a missing or different mirror and presents again. enforced
// is false when the server has no mirror and this account cannot set it.
func (s *session) presentIdP(ctx context.Context, run *idpRun, token string) (bool, error) {
	view, err := run.conn.GetOrgIdP(ctx, run.org)
	if err != nil {
		return false, err
	}
	if view.Policy != nil {
		if _, err := run.conn.PresentIdPAssertion(ctx, run.org, token); err != nil {
			return false, err
		}
		if !run.admin {
			return true, nil
		}
		if *view.Policy == run.policy {
			return true, nil
		}
	}
	if !run.admin {
		return false, nil
	}
	o, _ := s.eng.Org(run.org) // synced by startIdP
	if err := run.conn.SetOrgIdP(ctx, run.org, run.policy, policySeq(o)); err != nil {
		return false, err
	}
	if _, err := run.conn.PresentIdPAssertion(ctx, run.org, token); err != nil {
		return false, err
	}
	return true, nil
}

// policySeq returns the position of the last set-policy of an org log (a hint for the server, IP-15).
func policySeq(o *logs.OrgLog) uint64 {
	for i := o.Len(); i > 0; i-- {
		e, _ := o.Entry(i - 1)
		if e.Type == logs.TypeSetPolicy {
			return e.Seq
		}
	}
	return 0
}

// linkIdPVaults links the org vaults this device administers to the org at the server (IP-15); refusals are left
// for the next login.
func (s *session) linkIdPVaults(ctx context.Context, run *idpRun) {
	own := s.d.Log().Account()
	for _, v := range s.vaults {
		vl := s.eng.VaultLog(v.id)
		ref := vl.Owner().Org
		if ref == nil {
			continue
		}
		if ref.Org != run.org {
			continue
		}
		if r, _ := vl.RoleAt(own, vl.Head()); r != logs.RoleAdmin {
			continue
		}
		_ = run.conn.LinkVaultOrg(ctx, v.id, run.org)
	}
}

// ListIdPOrgs lists the orgs whose policy requires an IdP login, with the state of this device's login (IP-17).
func (b *Bindings) ListIdPOrgs() ([]IdPOrgView, error) {
	return on(b, func(ctx context.Context, s *session) ([]IdPOrgView, error) { return s.idpOrgs(ctx), nil })
}

// IdPLogin logs in at the IdP of an org in the system browser (spec/24 IP-5…IP-8, IP-8a) and syncs, so that the
// org's vaults open. "cancelled" when the user or the IdP ended the login or it timed out, "unavailable" when the IdP
// was not reachable, "integrity" for a token that fails the client's check, "invalid" without an IdP policy or while
// another login runs.
func (b *Bindings) IdPLogin(orgID string) (IdPLoginResult, error) {
	return run(b, func(ctx context.Context) (IdPLoginResult, error) { return b.app.idpLogin(ctx, orgID) })
}

// CancelIdPLogin ends a login that waits for the browser.
func (b *Bindings) CancelIdPLogin() error {
	return do(b, func(context.Context) error {
		b.app.mu.Lock()
		defer b.app.mu.Unlock()
		if b.app.idpCancel != nil {
			b.app.idpCancel()
		}
		return nil
	})
}
