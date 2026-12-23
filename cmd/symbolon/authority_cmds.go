package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Registrations at the server that the account log does not list (02 LC-2, 05 RV-8): a warning on every sync and
// 'devices revoke', which ends one.

// registrationNotice compares what the server lets sign in with the account log and warns about every difference. It
// never fails the command: the server may also hide a registration. A server from before the listing is no reason for a
// notice: the user can do nothing about it.
func (x *device) registrationNotice(ctx context.Context) {
	c, err := x.eng.CheckRegistrations(ctx, x.conn)
	if errors.Is(err, client.ErrUnimplemented) {
		return
	}
	if err != nil {
		fmtNotice(x.e, "the sign-ins registered at the server could not be checked: "+describe(err))
		return
	}
	x.registrations = c.Findings
	for _, f := range c.Findings {
		fmtNotice(x.e, describeRegistration(f))
	}
	if c.Truncated {
		fmtNotice(x.e, "WARNING: the server lists more sign-ins for your account than this version reads; the list "+
			"above is incomplete. Ask the operator of the server.")
	}
}

// registrationID is the id that names a finding on the command line: the authority's, or the first 8 bytes of a
// login-only credential's.
func registrationID(f sync.RegistrationFinding) string {
	if f.Authority != (logs.ID{}) {
		return f.Authority.String()
	}
	return hex.EncodeToString(f.Credential[:min(len(f.Credential), 8)])
}

// describeRegistration says what a finding means and what to do about it.
func describeRegistration(f sync.RegistrationFinding) string {
	id := registrationID(f)
	id = id[:min(len(id), 8)]
	what := string(f.Kind)
	if f.Credential != nil {
		what = "passkey sign-in"
	}
	if what == "" {
		what = "authority"
	}
	at := f.Registered.UTC().Format("2006-01-02 15:04 UTC")
	switch {
	case f.Recent:
		return fmt.Sprintf("the server registered %s %s at %s, which your account log does not list (yet). If you are "+
			"adding a device or passkey right now, this is normal; otherwise run 'symbolon devices revoke %s'.", what, id, at, id)
	case f.Reason == sync.RegistrationRemoved:
		return fmt.Sprintf("WARNING: %s %s was removed from your account but can still sign in at the server (it reads "+
			"no content). If the removal is not running on another device right now, end it with 'symbolon devices "+
			"revoke %s'.", what, id, id)
	case f.Reason == sync.RegistrationChanged:
		return fmt.Sprintf("WARNING: the server has another key registered for %s %s than your account log lists. Remove "+
			"it with 'symbolon devices rm %s' and add it again.", what, id, id)
	}
	return fmt.Sprintf("WARNING: %s %s can sign in to your account at the server, but your account log does not list it "+
		"(registered %s). It cannot read your data, but someone used a session of yours. End it with 'symbolon devices "+
		"revoke %s' and check your devices.", what, id, at, id)
}

// revokeRegistration ends a registration the last comparison reported, after a confirmation (RV-8). Only an unknown or
// removed one: a registration the log lists goes with the log entry ('devices rm').
func (x *device) revokeRegistration(ctx context.Context, prefix string) error {
	var found []sync.RegistrationFinding
	for _, f := range x.registrations {
		if strings.HasPrefix(registrationID(f), strings.ToLower(prefix)) {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return cliError("the server lists no sign-in with id " + prefix + " that your account log does not list; " +
			"'symbolon devices rm' removes a device of the account")
	}
	if len(found) > 1 {
		return usageErr("the id prefix %q is ambiguous", prefix)
	}
	f := found[0]
	if f.Reason == sync.RegistrationChanged {
		return cliError("your account log lists " + prefix + "; remove it with 'symbolon devices rm " + prefix + "'")
	}
	if !yes(x.e, "End the sign-in of "+registrationID(f)+" at the server? [y/N] ") {
		return sync.ErrDeclined
	}
	if err := ignoreNotFound(x.endRegistration(ctx, f)); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Ended the sign-in of %s and its sessions at the server.\n", registrationID(f))
	return nil
}

func (x *device) endRegistration(ctx context.Context, f sync.RegistrationFinding) error {
	if f.Authority == (logs.ID{}) {
		return x.conn.RevokeCredential(ctx, f.Credential)
	}
	return x.conn.RevokeAuthority(ctx, f.Authority)
}
