package vaultapp

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/text"
	"golang.org/x/text/unicode/norm"
)

// Access for a time, access requests and break-glass in the apps (spec/15), as `symbolon share --until`, `vault request`,
// `vault approve|deny` and `breakglass`. A sync revokes what expired and releases what waited long enough (recordFollowups).

// AccessRequest is what a notification shows of an open request (SecurityAlert.Request).
type AccessRequest struct {
	VaultID   string `json:"vaultId"`
	RequestID string `json:"requestId"`
	// Hash names exactly the request that was shown (15 AR-4).
	Hash      string `json:"hash"`
	AccountID string `json:"accountId"`
	Role      string `json:"role"`
	// Until is the end that was asked for, or that an approval of a break-glass request gives; null: no end.
	Until *string `json:"until"`
	// Unmatched: an emergency request that no setup in force fits. Nobody gets in by it; DenyRequest deletes it.
	Unmatched bool `json:"unmatched"`
}

// OwnAccessRequest is a request of the own account that the server still holds (15 AR-6).
type OwnAccessRequest struct {
	VaultID   string  `json:"vaultId"`
	Emergency bool    `json:"emergency"`
	Role      string  `json:"role"`
	Until     *string `json:"until"`
	Reason    string  `json:"reason"`
	At        *string `json:"at"`
}

// Responder is an account that may get into a vault without an admin after a waiting time (15 BG-1), both in seconds.
type Responder struct {
	VaultPerson
	Role     string `json:"role"`
	Wait     uint64 `json:"wait"`
	Duration uint64 `json:"duration"`
}

// parseUntil reads the end of an access for a time: "" (0) for none, else an RFC 3339 time ahead (15 TG-1).
func (s *session) parseUntil(text string) (uint64, error) {
	if text == "" {
		return 0, nil
	}
	t, _ := time.Parse(time.RFC3339, text) // what is no time is not ahead
	now, until := s.app.now(), uint64(max(t.Unix(), 0))
	if until <= now || until > now+logs.MaxGrantLifetime {
		return 0, CodeInvalid
	}
	return until, nil
}

// accessRequest describes an open request for a notification.
func (s *session) accessRequest(vault logs.ID, v sync.AccessRequestView) *AccessRequest {
	r := v.Request
	out := &AccessRequest{VaultID: vault.String(), RequestID: v.Server.ID.String(), Hash: r.Hash().String(),
		AccountID: r.Requester.Account.String(), Role: string(r.Role), Until: unixISO(r.Until)}
	if v.Status != access.StatusOpen {
		out.Unmatched = true
	} else if r.Mode == access.ModeBreakGlass {
		bg, _ := s.eng.VaultLog(vault).BreakGlass(r.Requester.Account)
		out.Until = unixISO(s.app.now() + bg.Duration)
	}
	return out
}

// responders lists the break-glass setups of a vault.
func (s *session) responders(vault logs.ID) []Responder {
	out := []Responder{}
	for _, bg := range s.eng.VaultLog(vault).BreakGlasses() {
		out = append(out, Responder{VaultPerson: s.person(bg.Responder.Account), Role: string(bg.Role), Wait: bg.Wait,
			Duration: bg.Duration})
	}
	slices.SortFunc(out, func(a, b Responder) int { return byName(a.VaultPerson, b.VaultPerson) })
	return out
}

// requestAccess asks the admins of an org's vault for access. The vault is named by its id: an account cannot list vaults
// that it does not hold (15 AR-2).
func (s *session) requestAccess(ctx context.Context, vaultID, role, until, reason string, emergency bool) error {
	v, ok := parseID(vaultID)
	if !ok {
		return CodeInvalid
	}
	end, err := s.parseUntil(until)
	if err != nil {
		return err
	}
	p := access.Params{Vault: v, Mode: access.ModeRequest, Role: logs.Role(role), Until: end, Reason: norm.NFC.String(reason)}
	if emergency {
		p.Mode = access.ModeBreakGlass
	}
	_, err = s.eng.RequestAccess(ctx, s.d, s.conn, p)
	if errors.Is(err, access.ErrRequest) {
		return CodeInvalid
	}
	return err
}

// ownAccessRequests lists the own requests as the server states them; one that this device cannot read is left out.
func (s *session) ownAccessRequests(ctx context.Context) ([]OwnAccessRequest, error) {
	list, err := s.conn.ListOwnAccessRequests(ctx)
	if err != nil {
		return nil, err
	}
	out := []OwnAccessRequest{}
	for _, rec := range list {
		r, err := access.ParseRequest(rec.Request)
		if err != nil {
			continue
		}
		out = append(out, OwnAccessRequest{VaultID: r.Vault.String(), Emergency: r.Mode == access.ModeBreakGlass,
			Role: string(r.Role), Until: unixISO(r.Until), Reason: text.Display(r.Reason), At: unixISO(rec.Created)})
	}
	return out, nil
}

// grantRequest grants what a request asks for, or less. hash names the request that the user saw (15 AR-4).
func (s *session) grantRequest(ctx context.Context, vaultID, requestID, hash, role, until string) error {
	v, r, err := s.shareTarget(vaultID, role)
	if err != nil {
		return err
	}
	end, err := s.parseUntil(until)
	if err != nil {
		return err
	}
	shown, ok := s.shownRequest(v, requestID, hash)
	if !ok {
		return CodeChanged
	}
	err = s.eng.ApproveAccess(ctx, s.d, s.conn, v, shown.Nonce, shown.Hash(), r, end)
	for _, gone := range []error{sync.ErrConflict, sync.ErrNotFound, access.ErrGranted, access.ErrPrincipal, access.ErrExpired, access.ErrVetoed} {
		if errors.Is(err, gone) {
			return CodeChanged
		}
	}
	return err
}

// shownRequest returns the open request that the notifications of the last sync show with this hash.
func (s *session) shownRequest(vault logs.ID, id, hash string) (*access.Request, bool) {
	for _, res := range s.alerts.access {
		for _, v := range res.Open {
			if res.Vault == vault && v.Server.ID.String() == id && v.Request.Hash().String() == hash {
				return v.Request, true
			}
		}
	}
	return nil, false
}

// denyRequest deletes a request at the server (15 AR-5).
func (s *session) denyRequest(ctx context.Context, vaultID, requestID string) error {
	v, err := s.managed(vaultID)
	if err != nil {
		return err
	}
	id, _ := parseID(requestID)
	return s.eng.DenyAccess(ctx, s.conn, v, id)
}

// setUpBreakGlass names a member of the vault's org as responder (15 BG-1). The log rules bound the times.
func (s *session) setUpBreakGlass(ctx context.Context, vaultID, accountID, role string, wait, duration uint64) error {
	v, r, err := s.shareTarget(vaultID, role)
	if err != nil {
		return err
	}
	id, _ := parseID(accountID)
	err = s.eng.SetupBreakGlass(ctx, s.d, v, id, r, wait, duration)
	if errors.Is(err, logs.ErrMalformed) || errors.Is(err, sync.ErrInvalid) {
		return CodeInvalid // the bounds, nobody of the org
	}
	return err
}

// endBreakGlass ends the setup of a responder and takes back an access that it gave already (devicelayer.EndBreakGlass); the
// items that the responder could read are returned. Its open requests are deleted: nothing answers them any more.
func (s *session) endBreakGlass(ctx context.Context, vaultID, accountID string) ([]ExposedItem, error) {
	v, err := s.managed(vaultID)
	if err != nil {
		return nil, err
	}
	id, _ := parseID(accountID)
	ended, holds, err := s.layer().EndBreakGlass(ctx, v, id)
	if err != nil {
		return nil, err
	}
	for _, res := range s.alerts.access {
		for _, r := range res.Open {
			if res.Vault == v && r.Request.Mode == access.ModeBreakGlass && r.Request.Requester.Account == id {
				_ = s.eng.DenyAccess(ctx, s.conn, v, r.Server.ID) // one that stays is shown as unmatched
			}
		}
	}
	if holds {
		return s.unshare(ctx, vaultID, []string{accountID})
	}
	if !ended {
		return nil, CodeNotFound
	}
	return []ExposedItem{}, nil
}

// RequestAccess asks the admins of a vault of an org for access: role "read" or "write", until an RFC 3339 time or "" for
// no end. emergency asks as a responder (SetUpBreakGlass): the access comes by itself after the waiting time.
func (b *Bindings) RequestAccess(vaultID, role, until, reason string, emergency bool) error {
	_, err := on(b, func(ctx context.Context, s *session) (struct{}, error) {
		return struct{}{}, s.requestAccess(ctx, vaultID, role, until, reason, emergency)
	})
	return err
}

// GetOwnAccessRequests lists the open requests of the own account, as the server states them.
func (b *Bindings) GetOwnAccessRequests() ([]OwnAccessRequest, error) {
	return on(b, func(ctx context.Context, s *session) ([]OwnAccessRequest, error) { return s.ownAccessRequests(ctx) })
}

// GrantRequest answers a request with a grant: role and until as for ShareVault, hash from the notification. "changed" if
// the request is another one by now, was answered already or expired.
func (b *Bindings) GrantRequest(vaultID, requestID, hash, role, until string) error {
	return follow(b, func(ctx context.Context, s *session) error {
		return s.grantRequest(ctx, vaultID, requestID, hash, role, until)
	})
}

// DenyRequest deletes a request.
func (b *Bindings) DenyRequest(vaultID, requestID string) error {
	return follow(b, func(ctx context.Context, s *session) error { return s.denyRequest(ctx, vaultID, requestID) })
}

// SetUpBreakGlass lets a member of the org into the vault in an emergency: wait seconds after its request, for duration
// seconds, unless an admin objects.
func (b *Bindings) SetUpBreakGlass(vaultID, accountID, role string, wait, duration uint64) error {
	return follow(b, func(ctx context.Context, s *session) error {
		return s.setUpBreakGlass(ctx, vaultID, accountID, role, wait, duration)
	})
}

// EndBreakGlass objects to a request of a responder: its setup ends and with it an access that it has already. Then it returns
// the items that the responder could read, as UnshareVault.
func (b *Bindings) EndBreakGlass(vaultID, accountID string) ([]ExposedItem, error) {
	return changing(b, func(ctx context.Context, s *session) ([]ExposedItem, error) {
		return s.endBreakGlass(ctx, vaultID, accountID)
	})
}
