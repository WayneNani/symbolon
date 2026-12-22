package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/oidc"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/idpflow"
)

// IdP policy (spec/24, AP 4.4): `symbolon org idp login|status|reset`, the policy value idp=…, and keeping the
// server's mirror and vault links in step with the signed policy (IP-15). The IdP gates access only and never sees
// or releases keys (IP-1).

const idpUse = "org idp login <org> [--scope <scope>]... [--no-browser] | org idp status <org> | " +
	"org idp reset <org> <member>"

// cmdOrgIdP runs `symbolon org idp …`.
func cmdOrgIdP(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "org idp", idpUse)
	var scopes multiFlag
	fs.Var(&scopes, "scope", "login: an extra scope to request (repeatable)")
	noBrowser := fs.Bool("no-browser", false, "login: only print the URL, do not open a browser")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return usageErr("%s", idpUse)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	switch {
	case pos[0] == "login" && len(pos) == 2:
		return x.idpLogin(ctx, pos[1], scopes, *noBrowser)
	case pos[0] == "status" && len(pos) == 2:
		return x.idpStatus(ctx, pos[1])
	case pos[0] == "reset" && len(pos) == 3:
		return x.idpReset(ctx, pos[1], pos[2])
	}
	return usageErr("%s", idpUse)
}

// multiFlag is a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, " ") }

func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// orgIdPPolicy syncs an org and returns its IdP policy value; an org without one is a usage error.
func (x *device) orgIdPPolicy(ctx context.Context, name string) (logs.ID, *logs.OrgLog, *logs.IdPPolicy, error) {
	org, o, err := x.syncedOrg(ctx, name)
	if err != nil {
		return org, nil, nil, err
	}
	p := o.Policy()
	if err := p.Supported(); err != nil {
		return org, nil, nil, err
	}
	if p.IdP == nil {
		return org, nil, nil, cliError("the policy of " + name + " does not require an IdP login")
	}
	return org, o, p.IdP, nil
}

// idpLogin runs the login of IP-5…IP-8, presents the token in this session (IP-9), keeps the mirror and the vault
// links in step when this account is an owner or admin (IP-15) and records the login (IP-17).
func (x *device) idpLogin(ctx context.Context, name string, scopes []string, noBrowser bool) error {
	org, o, v, err := x.orgIdPPolicy(ctx, name)
	if err != nil {
		return err
	}
	cfg := x.e.oidcConfig()
	cfg.Show = func(u string) {
		fmt.Fprintf(x.e.stderr, "Log in at %s in your browser:\n  %s\n", v.Issuer, u)
	}
	if noBrowser {
		cfg.Open = nil
	}
	var res *idpflow.Result
	if err := x.e.unlocked(func() (err error) {
		res, err = cfg.Login(ctx, idpflow.Request{Issuer: v.Issuer, ClientID: v.ClientID, Group: v.Group, Extra: scopes,
			SessionKey: x.conn.SessionPublicKey()})
		if err != nil {
			return fmt.Errorf("IdP login: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	admin := adminOrOwner(roleOf(o, x.d.Log().Account()))
	if admin {
		x.linkIdPVaults(ctx, org)
	}
	until, enforced, err := x.presentIdP(ctx, org, o, v, res.IDToken, admin)
	if err != nil {
		return err
	}
	sub := oidc.Subject(v.Issuer, res.Claims.Subject)
	changed, err := x.eng.RecordIdPLogin(ctx, org, v.Issuer, v.ClientID, sub)
	if err != nil {
		return err
	}
	if changed {
		fmtNotice(x.e, "the IdP account differs from the one of the previous login of this device")
	}
	// Links of the org vaults this device administers that were gated before the login, also for a vault admin
	// that is no owner or admin of the org (IP-15).
	x.linkIdPVaults(ctx, org)
	at := time.Unix(int64(x.e.clock()+v.MaxAge), 0).UTC().Format(time.RFC3339) //nolint:gosec // G115: Unix seconds
	fmt.Fprintf(x.e.stdout, "IdP login for %s as %s, valid on this device until %s.\n", name, res.Claims.Subject, at)
	if !enforced {
		fmt.Fprintln(x.e.stdout, "The server does not enforce the org's IdP policy yet: an owner or admin of the org "+
			"runs 'symbolon org idp login' to set it up there.")
		return nil
	}
	fmt.Fprintf(x.e.stdout, "The server accepts this device's sessions for %s until %s.\n", name,
		time.Unix(int64(until), 0).UTC().Format(time.RFC3339)) //nolint:gosec // G115: Unix seconds
	return nil
}

// presentIdP presents the token; an owner or admin sets a missing or different mirror (and presents again, since a
// changed mirror ends every login). enforced is false when the server has no mirror and this account cannot set it.
func (x *device) presentIdP(ctx context.Context, org logs.ID, o *logs.OrgLog, v *logs.IdPPolicy, token string,
	admin bool) (until uint64, enforced bool, err error) {
	view, err := x.conn.GetOrgIdP(ctx, org)
	if err != nil {
		return 0, false, err
	}
	if view.Policy != nil {
		if until, err = x.conn.PresentIdPAssertion(ctx, org, token); err != nil {
			return 0, false, fmt.Errorf("the server refused the IdP login: %w", err)
		}
	}
	if !admin {
		return until, view.Policy != nil, nil
	}
	if view.Policy != nil {
		if *view.Policy == *v {
			return until, true, nil
		}
	}
	if err := x.conn.SetOrgIdP(ctx, org, *v, policySeq(o)); err != nil {
		return 0, false, fmt.Errorf("setting the server's IdP mirror: %w", err)
	}
	fmt.Fprintln(x.e.stdout, "The server's mirror of the IdP policy is set.")
	if until, err = x.conn.PresentIdPAssertion(ctx, org, token); err != nil {
		return 0, false, fmt.Errorf("the server refused the IdP login: %w", err)
	}
	return until, true, nil
}

// policySeq returns the position of the last set-policy of an org log (a hint for the server, IP-15).
func policySeq(o *logs.OrgLog) uint64 {
	for s := o.Len(); s > 0; s-- {
		e, _ := o.Entry(s - 1)
		if e.Type == logs.TypeSetPolicy {
			return e.Seq
		}
	}
	return 0
}

// roleOf returns an account's role in an org at its head.
func roleOf(o *logs.OrgLog, account logs.ID) logs.OrgRole {
	r, _ := o.RoleAt(account, o.Head())
	return r
}

// linkIdPVaults links every org vault of org this device administers at the server (IP-15); refusals are notices.
func (x *device) linkIdPVaults(ctx context.Context, org logs.ID) {
	vaults, err := x.orgVaults(org)
	if err != nil {
		return
	}
	own := x.d.Log().Account()
	for _, v := range vaults {
		vl := x.eng.VaultLog(v)
		if r, _ := vl.RoleAt(own, vl.Head()); r != logs.RoleAdmin {
			continue
		}
		x.linkIdPVault(ctx, org, v)
	}
}

// linkIdPVault links one org vault; a refusal is a notice (the next run repeats it).
func (x *device) linkIdPVault(ctx context.Context, org, v logs.ID) {
	if err := x.conn.LinkVaultOrg(ctx, v, org); err != nil {
		fmtNotice(x.e, fmt.Sprintf("vault %s: the server did not link it to its org (%s)", x.vaultName(v), describe(err)))
	}
}

// idpFollowup keeps the server's mirror in step after a policy change this device appended (IP-15): with idp the
// org vaults this device administers are linked first, then the mirror is set; without idp a mirror is dropped. A
// refusal (the gate of an older mirror needs a login) is a notice with the way out.
func (x *device) idpFollowup(ctx context.Context, org logs.ID) {
	o, err := x.eng.SyncOrg(ctx, org)
	if err != nil {
		return
	}
	v := o.Policy().IdP
	if v != nil {
		x.linkIdPVaults(ctx, org)
		err = x.conn.SetOrgIdP(ctx, org, *v, policySeq(o))
	} else {
		err = x.conn.ClearOrgIdP(ctx, org)
		if errors.Is(err, sync.ErrNotFound) {
			return
		}
	}
	if err != nil {
		fmtNotice(x.e, fmt.Sprintf("the server's mirror of the IdP policy was not updated (%s); run 'symbolon org idp "+
			"login %s' (or, when the IdP is gone, ask the operator for 'symbolon-admin idp-clear %s')", describe(err),
			x.orgName(org), org))
		return
	}
	if v != nil {
		fmt.Fprintln(x.e.stdout, "The server's mirror of the IdP policy is set; members run 'symbolon org idp login "+
			x.orgName(org)+"'.")
	}
}

// idpStatus shows the policy, this device's login, the server's mirror and, for owners and admins, the members
// whose login ran out (IP-16, IP-19).
func (x *device) idpStatus(ctx context.Context, name string) error {
	org, o, v, err := x.orgIdPPolicy(ctx, name)
	if err != nil {
		return err
	}
	w := x.e.stdout
	fmt.Fprintf(w, "IdP policy of %s: issuer %s, client %s, login valid for %s", name, v.Issuer, v.ClientID,
		time.Duration(v.MaxAge)*time.Second) //nolint:gosec // G115: at most 7 days
	if v.Group != "" {
		fmt.Fprintf(w, ", group %q", v.Group)
	}
	fmt.Fprintln(w)
	if until, ok := x.eng.IdPValidUntil(org, v); ok {
		fmt.Fprintf(w, "This device: logged in, valid until %s.\n", unixText(until))
	} else {
		fmt.Fprintf(w, "This device: no valid login; the org's vaults are not used. Run 'symbolon org idp login %s'.\n", name)
	}
	view, err := x.conn.GetOrgIdP(ctx, org)
	if err != nil {
		return err
	}
	switch {
	case view.Policy == nil:
		fmt.Fprintln(w, "Server: does not enforce the policy (no mirror); an owner or admin runs 'symbolon org idp login'.")
	case *view.Policy != *v:
		fmt.Fprintln(w, "Server: enforces another IdP setting than the signed policy; an owner or admin runs 'symbolon "+
			"org idp login' to update it.")
	default:
		fmt.Fprintln(w, "Server: enforces the policy.")
	}
	if view.ValidUntil > 0 {
		fmt.Fprintf(w, "Server login of this device: valid until %s.\n", unixText(view.ValidUntil))
	}
	vaults, err := x.orgVaults(org)
	if err != nil {
		return err
	}
	unlinked := 0
	for _, vault := range vaults {
		if !slices.Contains(view.Vaults, vault) {
			unlinked++
		}
	}
	if unlinked > 0 {
		fmt.Fprintf(w, "%d org vault(s) this device knows are not linked at the server yet (not gated there); their "+
			"admins link them with 'symbolon org idp login %s'.\n", unlinked, name)
	}
	if !adminOrOwner(roleOf(o, x.d.Log().Account())) {
		return nil
	}
	x.idpMembers(org, o, view)
	return nil
}

// idpMembers prints the members without a valid login at the server (a hint, IP-19).
func (x *device) idpMembers(org logs.ID, o *logs.OrgLog, view sync.IdPView) {
	latest := map[logs.ID]uint64{}
	for _, m := range view.Members {
		latest[m.Account] = m.ValidUntil
	}
	now := x.e.clock()
	for _, m := range o.Members() {
		if m.RoleAt(o.Head().Seq) == logs.OrgNone {
			continue
		}
		until := latest[m.Ref.Account]
		if until > now {
			continue
		}
		last := "never logged in"
		if until > 0 {
			last = "last login valid until " + unixText(until)
		}
		fmt.Fprintf(x.e.stdout, "No valid IdP login: %s (%s). If the member left, run 'symbolon org offboard %s %s' "+
			"(revocation and rotation, 13 OB-1).\n", x.accountName(m.Ref.Account), last, x.orgName(org),
			x.accountName(m.Ref.Account))
	}
}

func unixText(t uint64) string {
	return time.Unix(int64(t), 0).UTC().Format(time.RFC3339) //nolint:gosec // G115: Unix seconds
}

// idpReset removes the subject binding of a member at the server (IP-12).
func (x *device) idpReset(ctx context.Context, name, who string) error {
	org, _, _, err := x.orgIdPPolicy(ctx, name)
	if err != nil {
		return err
	}
	id, err := x.resolveAccount(ctx, who)
	if err != nil {
		return err
	}
	if err := x.conn.ResetIdPSubject(ctx, org, id); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "The IdP account binding of %s in %s is reset; its next login binds again.\n", who, name)
	return nil
}

// idpPolicyValue encodes the command-line value of the policy key idp: none (absent: nil), or
// <issuer>,<client_id>[,<max_age>[,<group>]] with max_age in seconds or as a duration (12h), default 12 hours.
func idpPolicyValue(value string) ([]byte, error) {
	if value == "none" {
		return nil, nil
	}
	parts := strings.SplitN(value, ",", 4)
	if len(parts) < 2 {
		return nil, usageErr("idp takes none or <issuer>,<client_id>[,<max_age>[,<group>]]")
	}
	v := logs.IdPPolicy{Issuer: parts[0], ClientID: parts[1], MaxAge: 12 * 3600}
	if len(parts) > 2 {
		age, err := parseAge(parts[2])
		if err != nil {
			return nil, err
		}
		v.MaxAge = age
	}
	if len(parts) > 3 {
		v.Group = parts[3]
	}
	if err := v.Check(); err != nil {
		return nil, usageErr("invalid idp value (spec/24 IP-4: https issuer, client id, max_age 1h…168h, group)")
	}
	return cbor.Marshal(v)
}

// parseAge parses a max_age in seconds or as a Go duration.
func parseAge(s string) (uint64, error) {
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return n, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, usageErr("max_age is a number of seconds or a duration such as 12h")
	}
	if d < 0 {
		return 0, usageErr("max_age is a number of seconds or a duration such as 12h")
	}
	return uint64(d / time.Second), nil
}

// printIdP prints the policy key idp.
func (x *device) printIdP(p *logs.Policy) {
	if p.IdP == nil {
		fmt.Fprintf(x.e.stdout, "  %s = none\n", logs.PolicyIdP)
		return
	}
	fmt.Fprintf(x.e.stdout, "  %s = issuer %s, client %s, max_age %ds, group %q\n", logs.PolicyIdP, p.IdP.Issuer,
		p.IdP.ClientID, p.IdP.MaxAge, p.IdP.Group)
}

// oidcConfig returns the IdP login configuration (tests set e.oidc), with the browser opened by the platform's
// opener.
func (e *env) oidcConfig() idpflow.Config {
	if e.oidc != nil {
		return *e.oidc
	}
	return idpflow.Config{Open: func(ctx context.Context, u string) error {
		name, args := browserCommand(runtime.GOOS, u)
		q := *e
		q.stdout, q.stderr = discard{}, discard{}
		_, err := e.exec(ctx, &q, name, args, e.environ())
		return err
	}}
}

// browserCommand returns the command that opens a URL in the system browser (RFC 8252 §8.12: never an embedded
// web view).
func browserCommand(goos, u string) (string, []string) {
	switch goos {
	case "darwin":
		return "open", []string{u}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", u}
	}
	return "xdg-open", []string{u}
}

// discard is an io.Writer that drops everything.
type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
