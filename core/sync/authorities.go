package sync

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
)

// What the server lets sign in, compared with the validated account log (02 LC-2, 05 RV-8). Registering an authority
// or a passkey at the server is a claim of a signed-in session, which the server cannot check (02 LC-1); clients never
// accept anything from an authority the log does not list, but the server gives it sessions. This comparison shows
// such a registration to the owner. It is a report: it changes no state and nothing else depends on it. A malicious
// server can hide a registration, which gains it nothing (it needs none).

// RegisteredAuthority is an authority of the own account as the server reports it.
type RegisteredAuthority struct {
	ID         ID
	Kind       logs.AuthorityKind // empty for a kind this client does not know
	Kid        crypto.Kid
	Registered time.Time
}

// RegisteredCredential is a WebAuthn credential of the own account as the server reports it.
type RegisteredCredential struct {
	ID         []byte
	Authority  ID // the passkey authority it was registered for; zero for a login-only credential (02 §3.5)
	Registered time.Time
}

// Registrations is what can sign in to the own account according to the server. Truncated: there is more than the
// client reads.
type Registrations struct {
	Authorities []RegisteredAuthority
	Credentials []RegisteredCredential
	Truncated   bool
}

// RegistrationTransport lists the registrations of the own account. *client.Session implements it.
type RegistrationTransport interface {
	ListAuthorities(ctx context.Context) (Registrations, error)
}

// RegistrationReason says how a registration differs from the account log.
type RegistrationReason string

const (
	// RegistrationUnknown: the log does not list it.
	RegistrationUnknown RegistrationReason = "unknown"
	// RegistrationRemoved: the log shows it removed, and the removal at the server is not pending on this device: the
	// removing device has not finished yet, or it never did.
	RegistrationRemoved RegistrationReason = "removed"
	// RegistrationChanged: the log lists the id with another key, or the passkey authority with another credential.
	RegistrationChanged RegistrationReason = "changed"
)

// RegistrationGrace is how long an unknown registration may be on its way into the log: a device or passkey being
// added right now. It is the lifetime of a pairing (05 PR-5).
const RegistrationGrace = 10 * time.Minute

// RegistrationFinding is a registration that the account log does not list as active. RevokeAuthority(Authority)
// ends it at the server, for a login-only credential (zero Authority) RevokeCredential(Credential).
type RegistrationFinding struct {
	Reason     RegistrationReason
	Authority  ID                 // zero for a login-only credential
	Kind       logs.AuthorityKind // of an authority, as the server reports it
	Credential []byte             // nil for an authority
	Registered time.Time
	// Recent: unknown and registered within RegistrationGrace, so an addition may still be in progress. Show it, but
	// warn only when a later comparison still finds it.
	Recent bool
}

// RegistrationCheck is the outcome of a comparison. Truncated: the server reports more registrations than the client
// reads, far more than an account has, so the findings are incomplete.
type RegistrationCheck struct {
	Findings  []RegistrationFinding
	Truncated bool
}

// CheckRegistrations compares what the server lets sign in with the validated account log (LC-2). Call it after
// SyncAccount: clients append the log entry before they register the authority, so that a log synced just before the
// listing lacks only what was added in between, which is Recent. An authority whose removal at the server this device
// still has pending (Revocations, RV-5) is not reported. The server's clock is within a minute of this device's, or it
// would have refused the request (05 SV-6).
func (e *Engine) CheckRegistrations(ctx context.Context, t RegistrationTransport) (RegistrationCheck, error) {
	r, err := t.ListAuthorities(ctx)
	if err != nil {
		return RegistrationCheck{}, err
	}
	out := RegistrationCheck{Truncated: r.Truncated}
	l := e.cfg.Account.Log()
	reported := map[ID]bool{}
	for _, a := range r.Authorities {
		reason := e.authorityReason(l, a)
		if reason == "" {
			continue
		}
		reported[a.ID] = true
		out.Findings = append(out.Findings, e.finding(RegistrationFinding{Reason: reason, Authority: a.ID, Kind: a.Kind,
			Registered: a.Registered}))
	}
	for _, c := range r.Credentials {
		if reported[c.Authority] { // goes with its authority
			continue
		}
		reason := e.credentialReason(l, c)
		if reason == "" {
			continue
		}
		out.Findings = append(out.Findings, e.finding(RegistrationFinding{Reason: reason, Authority: c.Authority,
			Credential: c.ID, Registered: c.Registered}))
	}
	return out, nil
}

func (e *Engine) finding(f RegistrationFinding) RegistrationFinding {
	if f.Reason == RegistrationUnknown {
		f.Recent = time.Unix(int64(e.now()), 0).Sub(f.Registered) < RegistrationGrace //nolint:gosec // G115: a clock in seconds
	}
	return f
}

// authorityReason returns how a registered authority differs from the log; empty: it does not.
func (e *Engine) authorityReason(l *logs.AccountLog, a RegisteredAuthority) RegistrationReason {
	rec, ok := l.Authority(a.ID)
	if !ok {
		return RegistrationUnknown
	}
	if rec.Removed {
		return e.removedReason(a.ID)
	}
	if rec.Bundle.B.Kid() != a.Kid {
		return RegistrationChanged
	}
	return ""
}

// removedReason: a removal at the server that this device still has to do is no finding.
func (e *Engine) removedReason(authority ID) RegistrationReason {
	if slices.Contains(e.st.Revocations, authority) {
		return ""
	}
	return RegistrationRemoved
}

// credentialReason returns how a registered credential differs from the log; empty: it does not.
func (e *Engine) credentialReason(l *logs.AccountLog, c RegisteredCredential) RegistrationReason {
	if c.Authority == (ID{}) {
		return loginReason(l, c.ID)
	}
	rec, ok := l.Authority(c.Authority)
	if !ok {
		return RegistrationUnknown
	}
	if rec.Removed {
		return e.removedReason(c.Authority)
	}
	if !bytes.Equal(rec.CredentialID, c.ID) {
		return RegistrationChanged
	}
	return ""
}

// loginReason compares a login-only credential (02 §3.5) with those the log lists; the log keeps no record of removed
// ones, so they are unknown.
func loginReason(l *logs.AccountLog, id []byte) RegistrationReason {
	if slices.ContainsFunc(l.Credentials(), func(c *logs.Credential) bool { return bytes.Equal(c.ID, id) }) {
		return ""
	}
	return RegistrationUnknown
}
