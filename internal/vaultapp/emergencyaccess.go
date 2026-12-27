package vaultapp

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Emergency access in the app (spec/12): setting it up and ending it, and what a trustee does for others. The alarms and
// their veto are in emergency.go, opening the owner's account in accounts.go.

const day = 24 * 3600

// EmergencyView is the emergency access of the account and what it holds for others.
type EmergencyView struct {
	// Setup is the own emergency access; null without one.
	Setup *EmergencySetup `json:"setup"`
	// Trusts are the accounts that chose this one as a trustee.
	Trusts []EmergencyTrust `json:"trusts"`
	// Requests are the open requests, those against the own account first in the server's order.
	Requests []EmergencyRequest `json:"requests"`
	// Incomplete: the server lists more than this version reads (EA-32).
	Incomplete bool `json:"incomplete"`
}

// EmergencySetup is the own emergency access.
type EmergencySetup struct {
	Trustees  []string `json:"trustees"`
	Threshold int      `json:"threshold"`
	WaitDays  int      `json:"waitDays"`
	// Ready is false while the trustees do not hold their shares (EA-7): FinishEmergency uploads them.
	Ready bool `json:"ready"`
}

// EmergencyTrust is an account that chose this one as a trustee. Threshold is 0 if that could not be checked, because the
// account's log could not be fetched.
type EmergencyTrust struct {
	AccountID string `json:"accountId"`
	Name      string `json:"name"`
	Threshold int    `json:"threshold"`
	WaitDays  int    `json:"waitDays"`
}

// EmergencyRequest is a request for emergency access. State is "own" (against this account: veto it), "mine" (made by this
// account), "waiting" (this trustee may approve from ReleaseAt), "ready" (may approve now), "released" (approved),
// "unchecked" (a log could not be fetched, try again) or "invalid" (not genuine).
type EmergencyRequest struct {
	ID string `json:"id"`
	// Hash names the request behind the id for ApproveEmergency; "" for one that is not genuine or could not be checked.
	Hash      string `json:"hash"`
	State     string `json:"state"`
	OwnerID   string `json:"ownerId"`
	Owner     string `json:"owner"`
	Requester string `json:"requester"`
	// Seen is when this device saw the request first, ReleaseAt when the waiting period ends; null unless this account is
	// asked to approve.
	Seen      *string `json:"seen"`
	ReleaseAt *string `json:"releaseAt"`
	// Shares are the shares there are for a request of this account, its own included, and Needed how many it takes; both 0
	// for other requests. The server counts them.
	Shares int `json:"shares"`
	Needed int `json:"needed"`
}

// emergencyView reads the emergency access from the server.
func (s *session) emergencyView(ctx context.Context) (EmergencyView, error) {
	pending, unclear := s.eng.PendingEmergency()
	v := EmergencyView{Trusts: []EmergencyTrust{}, Requests: []EmergencyRequest{}}
	if a, active := s.d.Log().ActiveEmergency(); active {
		v.Setup = &EmergencySetup{Threshold: int(a.Emergency.Threshold), WaitDays: int(a.Emergency.Wait / day), //nolint:gosec // G115: at most 16 and 90
			Ready: pending == nil && unclear == nil}
		for _, t := range a.Emergency.Trustees {
			v.Setup.Trustees = append(v.Setup.Trustees, s.personName(t.Account))
		}
	}
	held, err := s.eng.EmergencyShares(ctx, s.d, s.conn)
	if err != nil {
		return EmergencyView{}, err
	}
	needed := map[logs.ID]int{}
	for _, h := range held.Shares {
		needed[h.Owner] = int(h.Threshold) //nolint:gosec // G115: at most 16
		v.Trusts = append(v.Trusts, EmergencyTrust{AccountID: h.Owner.String(), Name: s.personName(h.Owner),
			Threshold: needed[h.Owner], WaitDays: int(h.Wait / day)}) //nolint:gosec // G115: at most 90
	}
	for _, id := range held.Unchecked {
		v.Trusts = append(v.Trusts, EmergencyTrust{AccountID: id.String(), Name: s.personName(id)})
	}
	views, err := s.eng.EmergencyRequests(ctx, s.conn)
	if err != nil {
		return EmergencyView{}, err
	}
	s.alerts.emergency = emergencyState{EmergencyRequestViews: views}
	v.Incomplete = held.Truncated || views.Truncated || views.OwnTruncated
	for _, r := range views.Requests {
		if !openRequest(r) {
			continue
		}
		e := EmergencyRequest{ID: r.Server.ID.String(), State: requestState(r, s.app.now()),
			OwnerID: r.Server.Owner.String(), Owner: s.personName(r.Server.Owner), Requester: s.personName(r.Server.Requester),
			Seen: unixISO(r.Seen), ReleaseAt: unixISO(r.ReleaseAt)}
		if r.Request != nil {
			e.Hash = r.Request.Hash().String()
		}
		if e.State == "mine" {
			releases, err := s.conn.ListEmergencyReleases(ctx, r.Server.ID)
			if err != nil {
				return EmergencyView{}, err
			}
			if e.Shares, e.Needed = 1+len(releases), needed[r.Server.Owner]; e.Needed == 0 {
				e.State = "unchecked" // the owner's log could not be fetched
			}
		}
		v.Requests = append(v.Requests, e)
	}
	return v, nil
}

func requestState(v sync.EmergencyRequestView, now uint64) string {
	switch {
	case v.Unchecked():
		return "unchecked"
	case v.Err != nil && !v.Own:
		return "invalid"
	case v.Own:
		return "own"
	case v.Mine:
		return "mine"
	case v.Released:
		return "released"
	case now < v.ReleaseAt:
		return "waiting"
	}
	return "ready"
}

// setupEmergency sets emergency access up (12 §2). The engine takes only trustees whose safety number was compared.
func (s *session) setupEmergency(ctx context.Context, accountIDs []string, threshold, days int) error {
	trustees := ids(accountIDs)
	if len(trustees) < len(accountIDs) { // never fewer than the user chose
		return CodeInvalid
	}
	if threshold < logs.MinEmergencyThreshold || threshold > len(trustees) {
		return CodeInvalid
	}
	if days < logs.MinEmergencyWait/day || days > logs.MaxEmergencyWait/day {
		return CodeInvalid
	}
	if _, active := s.d.Log().ActiveEmergency(); active {
		return CodeInvalid
	}
	p := sync.EmergencyParams{Threshold: uint64(threshold), Wait: uint64(days) * day, Trustees: trustees}
	if _, err := s.eng.SetupEmergency(ctx, s.d, s.conn, p); err != nil {
		invariant(s.d.Discard()) // to what the server has; the account's genesis is acknowledged (the device signed in)
		return err
	}
	return s.save()
}

func (s *session) requestEmergency(ctx context.Context, ownerID string) error {
	id, ok := parseID(ownerID)
	if !ok {
		return CodeNotFound
	}
	_, err := s.eng.RequestEmergency(ctx, s.d, s.conn, id)
	return errors.Join(err, s.save())
}

// approveEmergency releases the own share for exactly the request that the user saw (EA-17).
func (s *session) approveEmergency(ctx context.Context, requestID, shown string) error {
	id, ok := parseID(requestID)
	hash, err := hex.DecodeString(shown)
	if !ok || err != nil || len(hash) != len(logs.Hash{}) {
		return CodeNotFound
	}
	return errors.Join(s.eng.ApproveEmergency(ctx, s.d, s.conn, id, logs.Hash(hash)), s.save())
}

// GetEmergency returns the emergency access of this account and its requests.
func (b *Bindings) GetEmergency() (EmergencyView, error) {
	return on(b, func(ctx context.Context, s *session) (EmergencyView, error) { return s.emergencyView(ctx) })
}

// SetupEmergency gives the accounts, compared contacts, a share each: threshold of them together open this account, unless it
// vetoes within days (12 EA-2).
func (b *Bindings) SetupEmergency(accountIDs []string, threshold, days int) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.setupEmergency(ctx, accountIDs, threshold, days) })
}

// FinishEmergency uploads the shares of a setup that broke off (12 EA-7).
func (b *Bindings) FinishEmergency() error {
	return follow(b, func(ctx context.Context, s *session) error {
		_, err := s.eng.FinishEmergency(ctx, s.conn)
		return err
	})
}

// RevokeEmergency ends the own emergency access, vetoes the open requests and rotates the account keys (12 EA-21, EA-23).
func (b *Bindings) RevokeEmergency() error {
	return b.write(func(ctx context.Context, s *session) error { return s.veto(ctx) })
}

// RequestEmergency asks for the account of an owner that chose this account as a trustee (12 EA-11). The owner is told and
// can veto.
func (b *Bindings) RequestEmergency(ownerID string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.requestEmergency(ctx, ownerID) })
}

// ApproveEmergency releases the own share for the request that GetEmergency showed with this hash, after the waiting period
// (12 EA-15 to EA-19).
func (b *Bindings) ApproveEmergency(requestID, hash string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.approveEmergency(ctx, requestID, hash) })
}
