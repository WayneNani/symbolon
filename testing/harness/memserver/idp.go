package memserver

import (
	"context"
	"crypto/rand"
	"maps"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/core/sync"
)

// IdP policy (spec/24 IP-9…IP-15) as server/ enforces it: the operator's issuers (SetIdPIssuers), the mirror of an
// org's idp value, the links of org vaults, logins per (account, device authority, org) until min(iat, now) +
// max_age, the subject binding per (account, org), and the gate: a session without an unexpired login has no role
// in a mirrored org and its linked vaults.
//
// Deviations, documented: the gate applies where this server checks roles centrally (org-log appends, org admin
// operations, vault-log appends and the member check of heads, blobs and envelopes); a session of
// Server.Session (no device authority) logs in under the zero authority, so all such sessions of an account share
// one login; every refusal of the gate is sync.ErrIdPLogin.

type idpMirror struct {
	v   logs.IdPPolicy
	seq uint64
}

type idpLoginKey struct{ account, authority, org logs.ID }

type idpState struct {
	issuers  map[string]*oidc.KeySet
	mirrors  map[logs.ID]idpMirror
	links    map[logs.ID]logs.ID // vault → org
	logins   map[idpLoginKey]uint64
	subjects map[[2]logs.ID][32]byte // (account, org) → subject binding
}

func newIdPState() *idpState {
	return &idpState{issuers: map[string]*oidc.KeySet{}, mirrors: map[logs.ID]idpMirror{}, links: map[logs.ID]logs.ID{},
		logins: map[idpLoginKey]uint64{}, subjects: map[[2]logs.ID][32]byte{}}
}

func (p *idpState) clone() *idpState {
	return &idpState{issuers: maps.Clone(p.issuers), mirrors: maps.Clone(p.mirrors), links: maps.Clone(p.links),
		logins: maps.Clone(p.logins), subjects: maps.Clone(p.subjects)}
}

// SetIdPIssuers configures the issuers and key sets the server accepts (IP-13).
func (s *Server) SetIdPIssuers(issuers map[string]*oidc.KeySet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idp.issuers = maps.Clone(issuers)
}

// IdPMirror returns the server's mirror of an org (for assertions).
func (s *Server) IdPMirror(org logs.ID) (logs.IdPPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.idp.mirrors[org]
	return m.v, ok
}

// IdPVaultOrg returns the org a vault is linked to for the IdP gate (for assertions).
func (s *Server) IdPVaultOrg(vault logs.ID) (logs.ID, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	org, ok := s.idp.links[vault]
	return org, ok
}

// ClearIdPMirror drops an org's mirror as the operator (symbolon-admin idp-clear) or as a lying server would.
func (s *Server) ClearIdPMirror(org logs.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idp.dropOrg(org, true)
}

// ExpireIdPLogins lets every login of an org run out (time passing at the server).
func (s *Server) ExpireIdPLogins(org logs.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.idp.logins {
		if k.org == org {
			s.idp.logins[k] = 0
		}
	}
}

func (p *idpState) dropOrg(org logs.ID, mirror bool) {
	if mirror {
		delete(p.mirrors, org)
	}
	for k := range p.logins {
		if k.org == org {
			delete(p.logins, k)
		}
	}
}

func (p *idpState) dropMember(org, account logs.ID) {
	for k := range p.logins {
		if k.org == org && k.account == account {
			delete(p.logins, k)
		}
	}
	delete(p.subjects, [2]logs.ID{account, org})
}

// idpOpen reports whether the session may act in org (no mirror, or an unexpired login of this authority).
func (c *Session) idpOpen(org logs.ID) bool {
	if _, mirrored := c.s.idp.mirrors[org]; !mirrored {
		return true
	}
	return c.s.idp.logins[idpLoginKey{c.account, c.authority, org}] > c.s.now()
}

// idpOrg returns ErrIdPLogin when the gate refuses the session in org. An invited account is not gated: it reads
// only the genesis, which it needs to pin the org before it is admitted (server/: org_role).
func (c *Session) idpOrg(org logs.ID) error {
	if o, ok := c.s.orgs[org]; ok && o.roles[c.account] == OrgInvited {
		return nil
	}
	if !c.idpOpen(org) {
		return sync.ErrIdPLogin
	}
	return nil
}

// idpVault returns ErrIdPLogin when the vault is linked to an org whose gate refuses the session.
func (c *Session) idpVault(v logs.ID) error {
	org, linked := c.s.idp.links[v]
	if !linked {
		return nil
	}
	return c.idpOrg(org)
}

// SessionPublicKey implements sync.IdPTransport: a random key per session object, created on first use.
func (c *Session) SessionPublicKey() []byte {
	defer c.lock()()
	if c.key == nil {
		c.key = make([]byte, 32)
		_, _ = rand.Read(c.key)
	}
	return c.key
}

// GetOrgIdP implements sync.IdPTransport.
func (c *Session) GetOrgIdP(_ context.Context, org logs.ID) (sync.IdPView, error) {
	defer c.lock()()
	o, ok := c.s.orgs[org]
	if !ok {
		return sync.IdPView{}, sync.ErrForbidden
	}
	if !admitted(o.roles[c.account]) {
		return sync.IdPView{}, sync.ErrForbidden
	}
	m, ok := c.s.idp.mirrors[org]
	if !ok {
		return sync.IdPView{}, nil
	}
	v := m.v
	view := sync.IdPView{Policy: &v, PolicySeq: m.seq}
	if until := c.s.idp.logins[idpLoginKey{c.account, c.authority, org}]; until > c.s.now() {
		view.ValidUntil = until
	}
	_, view.SubjectBound = c.s.idp.subjects[[2]logs.ID{c.account, org}]
	for vault, linked := range c.s.idp.links {
		if linked != org {
			continue
		}
		if vd, ok := c.s.vaults[vault]; ok {
			if _, member := vd.roles[c.account]; member {
				view.Vaults = append(view.Vaults, vault)
			}
		}
	}
	admin := orgAdmin(o.roles[c.account]) && c.idpOpen(org)
	latest := map[logs.ID]uint64{}
	for k, until := range c.s.idp.logins {
		if k.org != org {
			continue
		}
		if !admin && k.account != c.account {
			continue
		}
		latest[k.account] = max(latest[k.account], until)
	}
	for a, until := range latest {
		view.Members = append(view.Members, sync.IdPMemberLogin{Account: a, ValidUntil: until})
	}
	return view, nil
}

// SetOrgIdP implements sync.IdPTransport.
func (c *Session) SetOrgIdP(_ context.Context, org logs.ID, v logs.IdPPolicy, seq uint64) error {
	defer c.lock()()
	if err := v.Check(); err != nil {
		return sync.ErrInvalid
	}
	if _, ok := c.s.idp.issuers[v.Issuer]; !ok {
		return sync.ErrSequence // server/: FailedPrecondition (issuer not configured)
	}
	if _, err := c.orgAsAdmin(org); err != nil {
		return err
	}
	old, had := c.s.idp.mirrors[org]
	if had && seq < old.seq {
		return sync.ErrSequence // server/: never back to an older policy position (migration 00026)
	}
	c.s.idp.mirrors[org] = idpMirror{v: v, seq: seq}
	if had && old.v == v {
		return nil
	}
	c.s.idp.dropOrg(org, false)
	if had && old.v.Issuer != v.Issuer {
		for k := range c.s.idp.subjects {
			if k[1] == org {
				delete(c.s.idp.subjects, k)
			}
		}
	}
	c.s.write()
	return nil
}

// ClearOrgIdP implements sync.IdPTransport.
func (c *Session) ClearOrgIdP(_ context.Context, org logs.ID) error {
	defer c.lock()()
	if _, err := c.orgAsAdmin(org); err != nil {
		return err
	}
	if _, ok := c.s.idp.mirrors[org]; !ok {
		return sync.ErrNotFound
	}
	c.s.idp.dropOrg(org, true)
	for k := range c.s.idp.subjects {
		if k[1] == org {
			delete(c.s.idp.subjects, k)
		}
	}
	c.s.write()
	return nil
}

// LinkVaultOrg implements sync.IdPTransport.
func (c *Session) LinkVaultOrg(_ context.Context, vault, org logs.ID) error {
	defer c.lock()()
	vd, ok := c.s.vaults[vault]
	if !ok {
		return sync.ErrForbidden
	}
	if vd.roles[c.account] != RoleAdmin {
		return sync.ErrForbidden
	}
	if err := c.idpVault(vault); err != nil {
		return err
	}
	o, ok := c.s.orgs[org]
	if !ok {
		return sync.ErrForbidden
	}
	if !admitted(o.roles[c.account]) {
		return sync.ErrForbidden
	}
	if err := c.idpOrg(org); err != nil {
		return err
	}
	if linked, ok := c.s.idp.links[vault]; ok {
		if linked != org {
			return sync.ErrConflict
		}
		return nil
	}
	c.s.idp.links[vault] = org
	c.s.write()
	return nil
}

// PresentIdPAssertion implements sync.IdPTransport.
func (c *Session) PresentIdPAssertion(_ context.Context, org logs.ID, token string) (uint64, error) {
	key := c.SessionPublicKey()
	defer c.lock()()
	o, ok := c.s.orgs[org]
	if !ok {
		return 0, sync.ErrForbidden
	}
	if !admitted(o.roles[c.account]) {
		return 0, sync.ErrForbidden
	}
	m, ok := c.s.idp.mirrors[org]
	if !ok {
		return 0, sync.ErrNotFound
	}
	keys, ok := c.s.idp.issuers[m.v.Issuer]
	if !ok {
		return 0, sync.ErrSequence
	}
	now := c.s.now()
	claims, err := oidc.Verify(token, keys, oidc.Expect{Issuer: m.v.Issuer, ClientID: m.v.ClientID, Group: m.v.Group,
		Nonce: oidc.Nonce(key), Now: now})
	if err != nil {
		return 0, sync.ErrForbidden
	}
	sub := oidc.Subject(m.v.Issuer, claims.Subject)
	bound, ok := c.s.idp.subjects[[2]logs.ID{c.account, org}]
	if ok && bound != sub {
		return 0, sync.ErrForbidden
	}
	c.s.idp.subjects[[2]logs.ID{c.account, org}] = sub
	until := min(claims.IssuedAt, now) + m.v.MaxAge
	c.s.idp.logins[idpLoginKey{c.account, c.authority, org}] = until
	c.s.write()
	return until, nil
}

// ResetIdPSubject implements sync.IdPTransport.
func (c *Session) ResetIdPSubject(_ context.Context, org, account logs.ID) error {
	defer c.lock()()
	if _, err := c.orgAsAdmin(org); err != nil {
		return err
	}
	k := [2]logs.ID{account, org}
	if _, ok := c.s.idp.subjects[k]; !ok {
		return sync.ErrNotFound
	}
	delete(c.s.idp.subjects, k)
	c.s.write()
	return nil
}
