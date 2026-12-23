package devicelayer

import (
	"context"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// The access follow-ups of a vault admin's client (15 TG-6, BG-5, BG-6, OI-151): every run of the CLI and every sync
// of the desktop and Android apps revokes expired temporary grants, releases break-glass requests whose waiting
// period has passed on this device's clock and lists the open requests. The validated vault logs and the engine's
// record of first sights decide everything (TG-6: resumable without persisted follow-ups); the callers show the
// outcome in their own words.

// AccessResult is what the access follow-ups did in one vault the account administers.
type AccessResult struct {
	Vault logs.ID
	// Expired are the accounts whose expired temporary grant was revoked, with a rotation (TG-6).
	Expired []logs.ID
	// ExpireErr is why expired grants were not revoked yet (the next run tries again); nil otherwise.
	ExpireErr error
	// Released are the break-glass releases this run appended (BG-5). Requests and break-glass are for org-owned
	// vaults only (AR-3, BG-1): for other vaults this and the fields below are empty.
	Released []sync.BreakGlassRelease
	// ReleaseErr is why the break-glass requests were not checked; Open is then empty.
	ReleaseErr error
	// Open are the verified requests whose status is open (BG-6, AR-5); invalid ones are left out.
	Open []sync.AccessRequestView
	// ListErr is why the requests were not listed.
	ListErr error
}

// AccessFollowups runs the access follow-ups on a device that may write, in every vault of vaults in which the own
// account is an admin at the validated head (vaults must be synced). Failures are reported per vault, not fatal.
func (s *Session) AccessFollowups(ctx context.Context, at sync.AccessTransport, vaults []logs.ID) []AccessResult {
	if s.Writable() != nil {
		return nil
	}
	own := s.D.Log().Account()
	var out []AccessResult
	for _, v := range vaults {
		vl := s.Eng.VaultLog(v)
		if r, _ := vl.RoleAt(own, vl.Head()); r != logs.RoleAdmin {
			continue
		}
		res := AccessResult{Vault: v}
		res.Expired, res.ExpireErr = s.Eng.ExpireGrants(ctx, s.D, v)
		if len(res.Expired) > 0 {
			s.closeNow(ctx, v)
		}
		if vl.Owner().Org != nil {
			s.breakGlass(ctx, at, &res)
		}
		out = append(out, res)
	}
	return out
}

// breakGlass releases due break-glass requests of an org vault and lists its open requests.
func (s *Session) breakGlass(ctx context.Context, at sync.AccessTransport, res *AccessResult) {
	res.Released, res.ReleaseErr = s.Eng.ReleaseBreakGlass(ctx, s.D, at, res.Vault)
	if res.ReleaseErr != nil {
		return
	}
	views, err := s.Eng.AccessRequests(ctx, at, res.Vault)
	if err != nil {
		res.ListErr = err
		return
	}
	for _, v := range views {
		if v.Status == access.StatusOpen {
			res.Open = append(res.Open, v)
		}
	}
}
