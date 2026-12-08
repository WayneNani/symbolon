package memserver

import (
	"bytes"
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Access requests (spec/15 §4, AR-8) as server/ enforces them (migrations 00015, 00027): an account that shares an
// org with an admin of the vault stores a request (at most 8 live per requester, 32 per vault, 16 KiB); the vault's
// admins list and delete them; the requester lists and deletes its own. A request lives until it is deleted or one
// day after the requester's expiry, capped at 8 days from storing. The server verifies nothing. The IdP gate
// (24 IP-14) applies to the requester: the shared org counts only while the gate admits the requester there, and a
// requester the gate of the vault's linked org refuses neither stores, lists nor deletes requests for the vault.

// Access-request limits of server/.
const (
	MaxRequestsPerRequester = 8
	MaxRequestsPerVault     = 32
	MaxAccessRequest        = access.MaxRequestSize
	AccessGrace             = 24 * 3600     // kept one day after the requester's expiry
	MaxAccessExpiry         = 8 * 24 * 3600 // an expiry hint is capped at 8 days from storing
)

type accessReq struct {
	rec     sync.AccessRecord
	expires uint64
}

var _ sync.AccessTransport = (*Session)(nil)

// liveRequests drops requests past their expiry and grace and returns the rest.
func (s *Server) liveRequests() []*accessReq {
	now := s.now()
	s.requests = slices.DeleteFunc(s.requests, func(r *accessReq) bool { return r.expires+AccessGrace <= now })
	return s.requests
}

// adminOf reports whether the caller is a mirror admin of a vault.
func (c *Session) adminOf(v logs.ID) bool {
	vd, ok := c.s.vaults[v]
	return ok && vd.roles[c.account] == RoleAdmin
}

// sharesOrgWithAdmin reports whether the caller shares an org whose gate admits it with an admin of the vault.
func (c *Session) sharesOrgWithAdmin(vd *vault) bool {
	for a, r := range vd.roles {
		if r == RoleAdmin && c.sharesOpenOrg(a) {
			return true
		}
	}
	return false
}

// requesterGated reports whether the vault is linked to an org of which the caller is an admitted member that the
// gate refuses (server/: app.vault_idp_gated).
func (c *Session) requesterGated(v logs.ID) bool {
	org, linked := c.s.idp.links[v]
	if !linked {
		return false
	}
	return admitted(c.s.orgs[org].roles[c.account]) && !c.idpOpen(org)
}

// PutAccessRequest implements sync.AccessTransport.
func (c *Session) PutAccessRequest(_ context.Context, v, id logs.ID, request []byte, expires uint64) error {
	defer c.lock()()
	if len(request) > MaxAccessRequest {
		return sync.ErrTooLarge
	}
	vd, ok := c.s.vaults[v]
	if !ok {
		return sync.ErrForbidden
	}
	if c.requesterGated(v) || !c.sharesOrgWithAdmin(vd) {
		return sync.ErrForbidden
	}
	live := c.s.liveRequests()
	if slices.ContainsFunc(live, func(r *accessReq) bool { return r.rec.Vault == v && r.rec.ID == id }) {
		return sync.ErrConflict
	}
	mine, inVault := 0, 0
	for _, r := range live {
		if r.rec.Requester == c.account {
			mine++
		}
		if r.rec.Vault == v {
			inVault++
		}
	}
	if mine >= MaxRequestsPerRequester || inVault >= MaxRequestsPerVault {
		return sync.ErrRateLimited
	}
	now := c.s.now()
	c.s.requests = append(live, &accessReq{rec: sync.AccessRecord{ID: id, Vault: v, Requester: c.account,
		Request: bytes.Clone(request), Created: now}, expires: min(expires, now+MaxAccessExpiry)})
	c.s.write()
	return nil
}

// ListAccessRequests implements sync.AccessTransport: the vault's admins, oldest first.
func (c *Session) ListAccessRequests(_ context.Context, v logs.ID) ([]sync.AccessRecord, error) {
	defer c.lock()()
	if !c.adminOf(v) {
		return nil, sync.ErrForbidden
	}
	return c.listRequests(func(r *accessReq) bool { return r.rec.Vault == v }), nil
}

// ListOwnAccessRequests implements sync.AccessTransport.
func (c *Session) ListOwnAccessRequests(context.Context) ([]sync.AccessRecord, error) {
	defer c.lock()()
	return c.listRequests(func(r *accessReq) bool {
		return r.rec.Requester == c.account && !c.requesterGated(r.rec.Vault)
	}), nil
}

func (c *Session) listRequests(keep func(*accessReq) bool) []sync.AccessRecord {
	var out []sync.AccessRecord
	for _, r := range c.s.liveRequests() {
		if keep(r) {
			rec := r.rec
			rec.Request = bytes.Clone(rec.Request)
			out = append(out, rec)
		}
	}
	return out
}

// DeleteAccessRequest implements sync.AccessTransport: the vault's admins or the requester.
func (c *Session) DeleteAccessRequest(_ context.Context, v, id logs.ID) error {
	defer c.lock()()
	live := c.s.liveRequests()
	i := slices.IndexFunc(live, func(r *accessReq) bool { return r.rec.Vault == v && r.rec.ID == id })
	if i < 0 {
		return sync.ErrNotFound
	}
	if (live[i].rec.Requester != c.account || c.requesterGated(v)) && !c.adminOf(v) {
		return sync.ErrForbidden
	}
	c.s.requests = slices.Delete(live, i, i+1)
	c.s.write()
	return nil
}

// AccessRequests returns every stored request (for assertions and attacks).
func (s *Server) AccessRequests() []sync.AccessRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []sync.AccessRecord
	for _, r := range s.requests {
		out = append(out, r.rec)
	}
	return out
}
