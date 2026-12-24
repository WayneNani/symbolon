package devicelayer

import (
	"context"
	"fmt"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// PresentIdP presents the ID token of a login to the server (24 IP-9). An owner or admin (admin) sets a missing or
// different mirror of the org's policy v and presents again, since a new mirror drops the presentations (IP-15); set
// reports that, also with an error of the second presentation. enforced is false when the server has no mirror and this
// account cannot set it; until is the server's time up to which the login backs the device's sessions.
func PresentIdP(ctx context.Context, conn sync.IdPTransport, o *logs.OrgLog, v logs.IdPPolicy, token string, admin bool) (
	until uint64, enforced, set bool, err error) {
	view, err := conn.GetOrgIdP(ctx, o.Ref().Org)
	if err != nil {
		return 0, false, false, err
	}
	present := func() error {
		if until, err = conn.PresentIdPAssertion(ctx, o.Ref().Org, token); err != nil {
			return fmt.Errorf("the server refused the IdP login: %w", err)
		}
		return nil
	}
	same := false
	if view.Policy != nil {
		if err := present(); err != nil {
			return 0, false, false, err
		}
		same = *view.Policy == v
	}
	if !admin || same {
		return until, view.Policy != nil, false, nil
	}
	if err := SetIdPMirror(ctx, conn, o, v); err != nil {
		return 0, false, false, fmt.Errorf("setting the server's IdP mirror: %w", err)
	}
	if err := present(); err != nil {
		return 0, false, true, err
	}
	return until, true, true, nil
}

// SetIdPMirror sets the server's mirror of the org's IdP policy v, with the position of the last set-policy as a hint
// (24 IP-15).
func SetIdPMirror(ctx context.Context, conn sync.IdPTransport, o *logs.OrgLog, v logs.IdPPolicy) error {
	var seq uint64
	for i := range o.Len() {
		if e, _ := o.Entry(i); e.Type == logs.TypeSetPolicy {
			seq = i
		}
	}
	return conn.SetOrgIdP(ctx, o.Ref().Org, v, seq)
}
