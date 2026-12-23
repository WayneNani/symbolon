package vaultapp

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Sign-ins registered at the server that the account log does not list (02 LC-2, 05 RV-8), as the CLI's notices and
// `devices revoke`: every online sync compares them, and an unknown or removed one is ended after the user's yes.

const (
	alertRegistrationRecent    = "registration-recent"
	alertRegistrationUnknown   = "registration-unknown"
	alertRegistrationRemoved   = "registration-removed"
	alertRegistrationChanged   = "registration-changed"
	alertRegistrationTruncated = "registration-truncated"
	alertRegistrationError     = "registration-check-failed"

	// decisionEnd ends a registration at the server.
	decisionEnd = "end"
	// kindCredential is the Detail of a login-only passkey: no authority of the account.
	kindCredential = "credential"
)

// registrationState is the outcome of the last comparison.
type registrationState struct {
	sync.RegistrationCheck
	err error
}

// checkRegistrations compares what the server lets sign in with the account log. It never fails the sync: the server
// may also hide a registration. A server from before the listing is no reason for an alert.
func (s *session) checkRegistrations(ctx context.Context) {
	c, err := s.eng.CheckRegistrations(ctx, s.conn)
	if errors.Is(err, client.ErrUnimplemented) {
		err = nil
	}
	s.alerts.registrations = registrationState{RegistrationCheck: c, err: err}
}

// registrationID is the alert id of a finding.
func registrationID(f sync.RegistrationFinding) string {
	if f.Authority != (logs.ID{}) {
		return "registration:" + f.Authority.String()
	}
	return "registration:" + hex.EncodeToString(f.Credential)
}

// registrationAlerts are the findings of the last comparison: conditions, which end with the registration.
func (s *session) registrationAlerts() []SecurityAlert {
	r := s.alerts.registrations
	var out []SecurityAlert
	for _, f := range r.Findings {
		a := SecurityAlert{ID: registrationID(f), Kind: alertRegistrationUnknown, Severity: severityWarning,
			Detail: string(f.Kind), At: ptr(iso(f.Registered)), Decision: ptr(decisionEnd)}
		if f.Credential != nil {
			a.Detail = kindCredential
		}
		a.Name = a.ID[len("registration:"):]
		a.Name = a.Name[:min(len(a.Name), 8)]
		switch {
		case f.Recent:
			a.Kind, a.Severity = alertRegistrationRecent, severityInfo
		case f.Reason == sync.RegistrationRemoved:
			a.Kind = alertRegistrationRemoved
		case f.Reason == sync.RegistrationChanged:
			a.Kind, a.Decision = alertRegistrationChanged, nil // the log lists it: it goes with its log entry (RV-8)
		}
		out = append(out, a)
	}
	if r.Truncated {
		out = append(out, SecurityAlert{ID: alertRegistrationTruncated, Kind: alertRegistrationTruncated,
			Severity: severityWarning})
	}
	if r.err != nil {
		out = append(out, SecurityAlert{ID: alertRegistrationError, Kind: alertRegistrationError,
			Severity: severityWarning, Detail: string(codeOf(r.err))})
	}
	return out
}

// endRegistration ends the sign-in that the alert id showed, with its sessions, and compares again. One that is gone
// meanwhile is ended as well.
func (s *session) endRegistration(ctx context.Context, id string) error {
	for _, f := range s.alerts.registrations.Findings {
		if registrationID(f) != id {
			continue
		}
		var err error
		if f.Authority == (logs.ID{}) {
			err = s.conn.RevokeCredential(ctx, f.Credential)
		} else {
			err = s.conn.RevokeAuthority(ctx, f.Authority)
		}
		if err := ignoreNotFound(err); err != nil {
			return err
		}
		s.checkRegistrations(ctx)
		return nil
	}
	return CodeNotFound // resolveAlert found it in the list
}
