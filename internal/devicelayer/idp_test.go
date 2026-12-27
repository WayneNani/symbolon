package devicelayer

import (
	"context"
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// idpServer is the IdP side of a server: its mirror and the calls that fail.
type idpServer struct {
	sync.IdPTransport
	mirror             *logs.IdPPolicy
	seq                uint64
	presented          int
	failGet, failSet   bool
	clearErr           error
	failPresent, until uint64 // the presentation that fails; the answer
}

func (s *idpServer) GetOrgIdP(context.Context, logs.ID) (sync.IdPView, error) {
	if s.failGet {
		return sync.IdPView{}, errInjected
	}
	return sync.IdPView{Policy: s.mirror}, nil
}

func (s *idpServer) SetOrgIdP(_ context.Context, _ logs.ID, v logs.IdPPolicy, seq uint64) error {
	if s.failSet {
		return errInjected
	}
	s.mirror, s.seq = &v, seq
	return nil
}

func (s *idpServer) PresentIdPAssertion(context.Context, logs.ID, string) (uint64, error) {
	s.presented++
	if uint64(s.presented) == s.failPresent {
		return 0, errInjected
	}
	return s.until, nil
}

// TestPresentIdP (24 IP-9, IP-15): the token is presented where the server has a mirror; only an owner or admin sets a
// missing or different one, and then presents again.
func TestPresentIdP(t *testing.T) {
	w := newWorld(t)
	ref, err := w.eng.CreateOrg(w.ctx, w.d)
	must(t, err)
	_, err = w.eng.SetPolicy(w.ctx, w.d, ref.Org, logs.DefaultPolicy())
	must(t, err)
	must(t, w.eng.SetGroup(w.ctx, w.d, ref.Org, logs.NewID(), nil, nil)) // the policy is not the last entry
	o, err := w.eng.SyncOrg(w.ctx, ref.Org)
	must(t, err)
	v, old := logs.IdPPolicy{Issuer: "new"}, logs.IdPPolicy{Issuer: "old"}
	for name, c := range map[string]struct {
		srv           idpServer
		admin         bool
		until         uint64
		enforced, set bool
		presented     int
		failed        bool
	}{
		"no mirror, member":      {srv: idpServer{until: 9}},
		"no mirror, admin":       {srv: idpServer{until: 9}, admin: true, until: 9, enforced: true, set: true, presented: 1},
		"mirror, member":         {srv: idpServer{until: 9, mirror: &old}, until: 9, enforced: true, presented: 1},
		"same mirror, member":    {srv: idpServer{until: 9, mirror: &v}, until: 9, enforced: true, presented: 1},
		"same mirror, admin":     {srv: idpServer{until: 9, mirror: &v}, admin: true, until: 9, enforced: true, presented: 1},
		"other mirror, admin":    {srv: idpServer{until: 9, mirror: &old}, admin: true, until: 9, enforced: true, set: true, presented: 2},
		"no answer":              {srv: idpServer{failGet: true}, admin: true, failed: true},
		"token refused":          {srv: idpServer{mirror: &old, failPresent: 1}, admin: true, presented: 1, failed: true},
		"mirror refused":         {srv: idpServer{mirror: &old, failSet: true}, admin: true, presented: 1, failed: true},
		"token refused, set now": {srv: idpServer{mirror: &old, failPresent: 2}, admin: true, set: true, presented: 2, failed: true},
	} {
		until, enforced, set, err := PresentIdP(w.ctx, &c.srv, o, v, "token", c.admin)
		if until != c.until || enforced != c.enforced || set != c.set || c.srv.presented != c.presented ||
			errors.Is(err, errInjected) != c.failed {
			t.Errorf("%s: until %d, enforced %v, set %v, %d presented: %v", name, until, enforced, set, c.srv.presented, err)
		}
		if set && (*c.srv.mirror != v || c.srv.seq != 1) {
			t.Errorf("%s: mirror %+v at %d", name, c.srv.mirror, c.srv.seq)
		}
	}
}
