package memserver

import (
	"bytes"
	"context"
	"slices"

	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Emergency access (spec/12 §8) as server/ enforces it (migrations 00013, 00018): a setup needs at least threshold
// trustees, never the owner, whose account logs the owner can read already (EA-33); trustees list their shares and create requests (at most 2 open, not vetoed ones per
// requester and setup, EA-31); a request expires after created_at + wait + the release window; the owner and the
// trustees list the requests that have not expired; only the owner vetoes (releases are deleted); a release comes
// from another trustee of the setup after created_at + wait, before the expiry and without veto, once per trustee;
// only the requester lists the releases. Owner, trustees and co-trustees read each other's account logs (EA-28). Deviation, documented: the
// gate of the emergency authority's sign-in and recovery envelope (EA-27) is not modelled (the harness signs in
// directly), nor is the limit of one setup per account (EA-33: memserver does not know which authorities were revoked);
// listings are complete (no pages).

// Emergency limits of server/.
const (
	MaxOpenEmergencyRequests = 2       // per requester and setup
	EmergencyReleaseWindow   = 2592000 // seconds after the waiting period until a request expires (30 days)
	MaxEmergencyEnvelope     = 16 << 10
	MaxEmergencyRequest      = emergency.MaxRequestSize
)

type emSetup struct {
	owner, authority logs.ID
	threshold, wait  uint64
	shares           []sync.EmergencyShareUpload
}

type emRequest struct {
	r        sync.EmergencyRequest
	releases []sync.EmergencyRelease
}

// live reports whether the request has not expired at now (EA-31).
func (r *emRequest) live(now uint64) bool { return now < r.r.Created+r.r.Wait+EmergencyReleaseWindow }

func emKey(owner, authority logs.ID) [32]byte {
	var k [32]byte
	copy(k[:16], owner[:])
	copy(k[16:], authority[:])
	return k
}

// share returns the trustee's share upload of a setup.
func (s *emSetup) share(trustee logs.ID) (sync.EmergencyShareUpload, bool) {
	for _, sh := range s.shares {
		if sh.Trustee == trustee {
			return sh, true
		}
	}
	return sync.EmergencyShareUpload{}, false
}

var _ sync.EmergencyTransport = (*Session)(nil)

// CreateEmergencySetup implements sync.EmergencyTransport.
func (c *Session) CreateEmergencySetup(_ context.Context, setup sync.EmergencySetup) error {
	defer c.lock()()
	if uint64(len(setup.Shares)) < setup.Threshold {
		return sync.ErrInvalid
	}
	for _, sh := range setup.Shares {
		if sh.Trustee == c.account {
			return sync.ErrInvalid
		}
		if len(sh.Envelope) > MaxEmergencyEnvelope {
			return sync.ErrTooLarge
		}
		if n, err := c.mayRead(logs.LogID{Kind: logs.KindAccount, ID: sh.Trustee}); err != nil || n != noLimit {
			return sync.ErrInvalid // EA-33
		}
	}
	k := emKey(c.account, setup.Authority)
	if _, ok := c.s.emSetups[k]; ok {
		return sync.ErrConflict
	}
	c.s.emSetups[k] = &emSetup{owner: c.account, authority: setup.Authority, threshold: setup.Threshold,
		wait: setup.Wait, shares: slices.Clone(setup.Shares)}
	c.s.write()
	return nil
}

// DeleteEmergencySetup implements sync.EmergencyTransport.
func (c *Session) DeleteEmergencySetup(_ context.Context, authority logs.ID) error {
	defer c.lock()()
	k := emKey(c.account, authority)
	if _, ok := c.s.emSetups[k]; !ok {
		return sync.ErrNotFound
	}
	delete(c.s.emSetups, k)
	for id, r := range c.s.emRequests {
		if emKey(r.r.Owner, r.r.Authority) == k {
			delete(c.s.emRequests, id)
		}
	}
	c.s.write()
	return nil
}

// ListEmergencyShares implements sync.EmergencyTransport.
func (c *Session) ListEmergencyShares(_ context.Context, owner logs.ID) (sync.EmergencyShareList, error) {
	defer c.lock()()
	var out []sync.EmergencyShare
	for _, s := range c.s.emSetups {
		if owner != (logs.ID{}) && s.owner != owner {
			continue
		}
		if sh, ok := s.share(c.account); ok {
			out = append(out, sync.EmergencyShare{Owner: s.owner, Authority: s.authority, Index: sh.Index,
				Envelope: bytes.Clone(sh.Envelope), Threshold: s.threshold, Wait: s.wait})
		}
	}
	slices.SortFunc(out, func(a, b sync.EmergencyShare) int { return bytes.Compare(a.Authority[:], b.Authority[:]) })
	return sync.EmergencyShareList{Shares: out}, nil
}

// CreateEmergencyRequest implements sync.EmergencyTransport.
func (c *Session) CreateEmergencyRequest(_ context.Context, id, owner, authority logs.ID, request []byte) (uint64, error) {
	defer c.lock()()
	if len(request) > MaxEmergencyRequest {
		return 0, sync.ErrTooLarge
	}
	s, ok := c.s.emSetups[emKey(owner, authority)]
	if !ok {
		return 0, sync.ErrNotFound
	}
	if _, ok := s.share(c.account); !ok {
		return 0, sync.ErrNotFound
	}
	if _, taken := c.s.emRequests[id]; taken {
		return 0, sync.ErrConflict
	}
	now := c.s.now()
	open := 0
	for _, r := range c.s.emRequests {
		if emKey(r.r.Owner, r.r.Authority) == emKey(owner, authority) && r.r.Requester == c.account && !r.r.Vetoed &&
			r.live(now) {
			open++
		}
	}
	if open >= MaxOpenEmergencyRequests {
		return 0, sync.ErrRateLimited
	}
	c.s.emRequests[id] = &emRequest{r: sync.EmergencyRequest{ID: id, Owner: owner, Authority: authority,
		Requester: c.account, Request: bytes.Clone(request), Created: now, Wait: s.wait}}
	c.s.write()
	return now, nil
}

// ListEmergencyRequests implements sync.EmergencyTransport.
func (c *Session) ListEmergencyRequests(_ context.Context) (sync.EmergencyRequestList, error) {
	defer c.lock()()
	var out []sync.EmergencyRequest
	now := c.s.now()
	for _, r := range c.s.emRequests {
		if !r.live(now) {
			continue
		}
		s := c.s.emSetups[emKey(r.r.Owner, r.r.Authority)]
		_, trustee := s.share(c.account)
		if r.r.Owner == c.account || trustee {
			x := r.r
			x.Request = bytes.Clone(x.Request)
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b sync.EmergencyRequest) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return sync.EmergencyRequestList{Requests: out}, nil
}

// VetoEmergencyRequest implements sync.EmergencyTransport.
func (c *Session) VetoEmergencyRequest(_ context.Context, id logs.ID) error {
	defer c.lock()()
	r, ok := c.s.emRequests[id]
	if !ok {
		return sync.ErrNotFound
	}
	if r.r.Owner != c.account {
		return sync.ErrNotFound
	}
	r.r.Vetoed = true
	r.releases = nil
	c.s.write()
	return nil
}

// PutEmergencyRelease implements sync.EmergencyTransport.
func (c *Session) PutEmergencyRelease(_ context.Context, id logs.ID, envelope []byte) error {
	defer c.lock()()
	if len(envelope) > MaxEmergencyEnvelope {
		return sync.ErrTooLarge
	}
	r, ok := c.s.emRequests[id]
	if !ok {
		return sync.ErrNotFound
	}
	sh, ok := c.s.emSetups[emKey(r.r.Owner, r.r.Authority)].share(c.account)
	if !ok {
		return sync.ErrNotFound
	}
	if r.r.Requester == c.account {
		return sync.ErrNotFound
	}
	if r.r.Vetoed {
		return sync.ErrInvalid
	}
	if c.s.now() < r.r.Created+r.r.Wait {
		return sync.ErrInvalid
	}
	if !r.live(c.s.now()) {
		return sync.ErrInvalid
	}
	for _, x := range r.releases {
		if x.Trustee == c.account {
			return sync.ErrConflict
		}
	}
	r.releases = append(r.releases, sync.EmergencyRelease{Trustee: c.account, Index: sh.Index, Envelope: bytes.Clone(envelope)})
	c.s.write()
	return nil
}

// ListEmergencyReleases implements sync.EmergencyTransport.
func (c *Session) ListEmergencyReleases(_ context.Context, id logs.ID) ([]sync.EmergencyRelease, error) {
	defer c.lock()()
	r, ok := c.s.emRequests[id]
	if !ok {
		return nil, sync.ErrNotFound
	}
	if r.r.Requester != c.account {
		return nil, sync.ErrNotFound
	}
	out := slices.Clone(r.releases)
	slices.SortFunc(out, func(a, b sync.EmergencyRelease) int { return int(a.Index) - int(b.Index) }) //nolint:gosec // 1…16
	return out, nil
}

// emergencyLinked reports whether the caller and account are owner and trustee, or co-trustees, of a setup (EA-28).
func (c *Session) emergencyLinked(account logs.ID) bool {
	for _, s := range c.s.emSetups {
		_, me := s.share(c.account)
		_, other := s.share(account)
		if s.owner == c.account && other {
			return true
		}
		if s.owner == account && me {
			return true
		}
		if me && other {
			return true
		}
	}
	return false
}

// forgetEmergency removes a deleted account's setups, shares, requests and releases (server/: app.emergency_forget).
func (s *Server) forgetEmergency(me logs.ID) {
	for k, st := range s.emSetups {
		if st.owner == me {
			delete(s.emSetups, k)
			continue
		}
		st.shares = slices.DeleteFunc(st.shares, func(sh sync.EmergencyShareUpload) bool { return sh.Trustee == me })
	}
	for id, r := range s.emRequests {
		if _, ok := s.emSetups[emKey(r.r.Owner, r.r.Authority)]; !ok {
			delete(s.emRequests, id)
			continue
		}
		if r.r.Requester == me {
			delete(s.emRequests, id)
			continue
		}
		r.releases = slices.DeleteFunc(r.releases, func(x sync.EmergencyRelease) bool { return x.Trustee == me })
	}
}

// SetEmergencyCreated sets the server's time of a request (for tests that let the waiting period pass on the
// server's clock only).
func (s *Server) SetEmergencyCreated(id logs.ID, created uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.emRequests[id]; ok {
		r.r.Created = created
	}
}
