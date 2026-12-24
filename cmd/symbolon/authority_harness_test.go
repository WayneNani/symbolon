package main

import (
	"context"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// ListAuthorities lists every authority the account log ever added and the CLI did not revoke at the server, registered
// a day ago, as server/ would; w.registrations rewrites the list. A log that does not replay lists nothing.
func (c memConn) ListAuthorities(ctx context.Context) (sync.Registrations, error) {
	if err := c.w.hit(); err != nil {
		return sync.Registrations{}, err
	}
	raw, err := c.Session.GetLog(ctx, logs.LogID{Kind: logs.KindAccount, ID: c.Account()}, 0)
	if err != nil {
		return sync.Registrations{}, err
	}
	entries, err := logs.DecodeEntries(raw)
	if err != nil {
		return sync.Registrations{}, client.ErrUnimplemented
	}
	l, _ := logs.ReplayAccount(c.Account(), entries) // the valid prefix
	var r sync.Registrations
	at := time.Unix(c.w.clock, 0).Add(-24 * time.Hour)
	for _, a := range l.Authorities() {
		if slices.Contains(c.w.revoked, a.ID) {
			continue
		}
		r.Authorities = append(r.Authorities, sync.RegisteredAuthority{ID: a.ID, Kind: a.Kind, Kid: a.Bundle.B.Kid(), Registered: at})
		if len(a.CredentialID) > 0 {
			r.Credentials = append(r.Credentials, sync.RegisteredCredential{ID: a.CredentialID, Authority: a.ID, Registered: at})
		}
	}
	if c.w.registrations != nil {
		return c.w.registrations(r)
	}
	return r, nil
}

func (c memConn) RevokeCredential(_ context.Context, id []byte) error {
	if err := c.w.hit(); err != nil {
		return err
	}
	if c.w.revokeErr != nil {
		return c.w.revokeErr
	}
	c.w.revokedCreds = append(c.w.revokedCreds, id)
	return nil
}
