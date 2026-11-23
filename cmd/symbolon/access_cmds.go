package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/access"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Temporary grants, access requests and break-glass (spec/15): 'share --until' and 'vault grant', 'vault
// request|requests|approve|deny', 'breakglass setup|request|status|veto', and the follow-ups every run of a
// vault admin's client performs (revocation of expired grants, break-glass releases, notices).

const (
	vaultAccessUsage = "vault grant <vault> --with <contact> [--role R] [--until D] | " +
		"request <vault> [--role read|write] [--until D] [--reason TEXT] | requests [<vault>] | " +
		"approve <vault> <request> [--role R] [--until D | --permanent] | deny <vault> <request>"
	breakGlassUsage = "breakglass setup <vault> --responder <contact> [--role read|write] [--wait 1h] [--duration 4h] | " +
		"request <vault> [--reason TEXT] | status [<vault>] | veto <vault> <responder>"
)

// vaultAccess dispatches the vault subcommands of spec/15; ok is false for every other subcommand.
func vaultAccess(ctx context.Context, e *env, args []string) (bool, error) {
	sub, rest := args[0], args[1:]
	switch sub {
	case "grant":
		return true, shareCmd(ctx, e, "vault grant", rest)
	case "request":
		return true, vaultRequest(ctx, e, rest)
	case "requests":
		return true, vaultRequests(ctx, e, rest)
	case "approve", "deny":
		return true, vaultDecide(ctx, e, sub, rest)
	}
	return false, nil
}

// parseSpan parses a length of time: Go durations ("90m", "8h") or whole days ("3d").
func parseSpan(s string) (uint64, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		d, err := parseUint(n)
		return d * day, err
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, errInput
	}
	return uint64(d / time.Second), nil
}

// parseUntil parses --until: a length of time from now, or an RFC 3339 time. It must lie in the future and at most
// 365 days ahead (15 TG-1).
func parseUntil(s string, now uint64) (uint64, error) {
	until := uint64(0)
	if span, err := parseSpan(s); err == nil {
		until = now + span
	} else if t, err := time.Parse(time.RFC3339, s); err == nil {
		until = uint64(max(t.Unix(), 0))
	} else {
		return 0, usageErr("invalid --until %q (8h, 3d or an RFC 3339 time)", s)
	}
	if until <= now {
		return 0, usageErr("--until must lie in the future")
	}
	if until > now+logs.MaxGrantLifetime {
		return 0, usageErr("--until must lie within 365 days")
	}
	return until, nil
}

// untilNote describes an expiry for output ("" for a permanent grant).
func untilNote(until uint64) string {
	if until == 0 {
		return ""
	}
	return " until " + emergencyTime(until)
}

// requestedVault resolves the vault of a request: a vault this device knows by name, or a full vault id.
func (x *device) requestedVault(arg string) (logs.ID, error) {
	if id, err := x.resolveVault(arg); err == nil {
		return id, nil
	}
	id, err := parseID(arg)
	if err != nil {
		return logs.ID{}, usageErr("name a vault by its 32-digit id (the vault's admin sees it in 'symbolon vault list')")
	}
	return id, nil
}

// vaultRequest asks the admins of an org vault for access (15 AR-2).
func vaultRequest(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "vault request", "<vault> [--role read|write] [--until D] [--reason TEXT]")
	role := fs.String("role", "read", "read or write")
	untilFlag := fs.String("until", "", "ask for access until this time or for this long (8h, 3d)")
	reason := fs.String("reason", "", "why you need access (shown to the admins)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("vault request <vault> [--role read|write] [--until D] [--reason TEXT]")
	}
	return requestAccess(ctx, e, pos[0], access.Params{Mode: access.ModeRequest, Role: logs.Role(*role),
		Reason: *reason}, *untilFlag)
}

// requestAccess signs and stores a request (vault request, breakglass request).
func requestAccess(ctx context.Context, e *env, vaultArg string, p access.Params, untilArg string) error {
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if untilArg != "" {
		u, err := parseUntil(untilArg, e.clock())
		if err != nil {
			return err
		}
		p.Until = u
	}
	v, err := x.requestedVault(vaultArg)
	if err != nil {
		return err
	}
	p.Vault = v
	id, err := x.eng.RequestAccess(ctx, x.d, x.conn, p)
	if errors.Is(err, access.ErrRequest) {
		return usageErr("invalid request: role read or write, a reason of at most 256 bytes, no --until for break-glass")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Request %s stored for vault %s; its admins see it on their next run.\n", shortID(id),
		shortID(v))
	return x.save()
}

// vaultRequests lists the requests of a vault the account administers, or without a vault the own requests.
func vaultRequests(ctx context.Context, e *env, args []string) error {
	if len(args) > 1 {
		return usageErr("vault requests [<vault>]")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return x.ownRequests(ctx)
	}
	v, err := x.resolveVault(args[0])
	if err != nil {
		return err
	}
	vs, err := x.eng.AccessRequests(ctx, x.conn, v)
	if err != nil {
		return err
	}
	if len(vs) == 0 {
		fmt.Fprintln(x.e.stdout, "No requests.")
	}
	for _, view := range vs {
		fmt.Fprintln(x.e.stdout, x.describeAccess(args[0], view))
	}
	return x.save()
}

// ownRequests lists the account's own stored requests (a server hint; AR-6).
func (x *device) ownRequests(ctx context.Context) error {
	list, err := x.conn.ListOwnAccessRequests(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(x.e.stdout, "No open requests of yours (granted, denied, expired or dropped requests are gone).")
	}
	for _, rec := range list {
		r, err := access.ParseRequest(rec.Request)
		if err != nil {
			fmt.Fprintf(x.e.stdout, "request %s: not readable (%s)\n", shortID(rec.ID), describe(err))
			continue
		}
		fmt.Fprintf(x.e.stdout, "request %s for vault %s: %s, %s%s, waiting since %s (server time)\n", shortID(rec.ID),
			r.Vault, r.Mode, r.Role, untilNote(r.Until), emergencyTime(rec.Created))
	}
	return x.save()
}

// describeAccess is one line about a stored request as this device checked it (AR-3, BG-6).
func (x *device) describeAccess(vault string, v sync.AccessRequestView) string {
	head := fmt.Sprintf("request %s", shortID(v.Server.ID))
	if v.Err != nil {
		return head + ": INVALID, not shown as genuine (" + describe(v.Err) + ")"
	}
	r := v.Request
	who := x.accountName(r.Requester.Account)
	head += fmt.Sprintf(" by %s: %s%s, reason %q, stored %s (server time)", who, r.Role, untilNote(r.Until), r.Reason,
		emergencyTime(v.Server.Created))
	if r.Mode == access.ModeBreakGlass {
		head = "BREAK-GLASS " + head
	}
	switch v.Status {
	case access.StatusOpen:
	case access.StatusGranted:
		return head + ": granted"
	case access.StatusMember:
		return head + ": " + who + " has access already"
	case access.StatusExpired:
		return head + ": expired"
	default: // access.StatusNoSetup
		return head + ": no break-glass setup in force (ended or vetoed)"
	}
	if r.Mode != access.ModeBreakGlass {
		return head + fmt.Sprintf(": open; 'symbolon vault approve %s %s' or 'vault deny'", vault, shortID(v.Server.ID))
	}
	return head + fmt.Sprintf(": first seen %s, released automatically from %s unless vetoed with "+
		"'symbolon breakglass veto %s %s'", emergencyTime(v.Seen), emergencyTime(v.ReleaseAt), vault, who)
}

// findRequestView returns the checked request of a vault whose id starts with prefix.
func (x *device) findRequestView(ctx context.Context, v logs.ID, prefix string) (sync.AccessRequestView, error) {
	vs, err := x.eng.AccessRequests(ctx, x.conn, v)
	if err != nil {
		return sync.AccessRequestView{}, err
	}
	var found []sync.AccessRequestView
	for _, view := range vs {
		if strings.HasPrefix(view.Server.ID.String(), strings.ToLower(prefix)) {
			found = append(found, view)
		}
	}
	if len(found) != 1 {
		return sync.AccessRequestView{}, cliError("no single request with id " + prefix + " (symbolon vault requests)")
	}
	return found[0], nil
}

// vaultDecide approves or denies a request (AR-4, AR-5).
func vaultDecide(ctx context.Context, e *env, sub string, args []string) error {
	fs := flags(e, "vault "+sub, "<vault> <request> [--role R] [--until D | --permanent]")
	roleFlag := fs.String("role", "", "approve: the role to grant (default: the requested one)")
	untilFlag := fs.String("until", "", "approve: a temporary grant until this time or for this long")
	permanent := fs.Bool("permanent", false, "approve: a permanent grant, also if the request asked for an expiry")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageErr("vault %s <vault> <request>", sub)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.resolveVault(pos[0])
	if err != nil {
		return err
	}
	view, err := x.findRequestView(ctx, v, pos[1])
	if err != nil {
		return err
	}
	if sub == "deny" {
		if err := x.eng.DenyAccess(ctx, x.conn, v, view.Server.ID); err != nil {
			return err
		}
		fmt.Fprintf(x.e.stdout, "Denied request %s (deleted at the server).\n", shortID(view.Server.ID))
		return x.save()
	}
	if view.Err != nil {
		return view.Err
	}
	role, until := x.grantTerms(v, view.Request)
	if *roleFlag != "" {
		r, err := parseRole(*roleFlag)
		if err != nil {
			return err
		}
		role = r
	}
	if *untilFlag != "" {
		u, err := parseUntil(*untilFlag, e.clock())
		if err != nil {
			return err
		}
		until = u
	}
	if *permanent {
		until = 0
	}
	who := x.accountName(view.Request.Requester.Account)
	if !yes(x.e, fmt.Sprintf("Grant %s role %s%s in %s? [y/N] ", who, role, untilNote(until), pos[0])) {
		return sync.ErrDeclined
	}
	err = x.eng.ApproveAccess(ctx, x.d, x.conn, v, view.Server.ID, role, until)
	if err != nil {
		return x.keyChange(ctx, view.Request.Requester.Account, err)
	}
	fmt.Fprintf(x.e.stdout, "Granted %s role %s%s in %s.\n", who, role, untilNote(until), pos[0])
	return x.save()
}

// grantTerms returns the default role and until of an approval: the request's, or for a break-glass request the
// setup's role and duration from now (the fast path, BG-7).
func (x *device) grantTerms(v logs.ID, r *access.Request) (logs.Role, uint64) {
	if r.Mode != access.ModeBreakGlass {
		return r.Role, r.Until
	}
	bg, _ := x.eng.VaultLog(v).BreakGlass(r.Requester.Account) // an approvable request has an active setup
	return bg.Role, x.e.clock() + bg.Duration
}

// cmdBreakGlass manages break-glass (spec/15 §3).
func cmdBreakGlass(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(breakGlassUsage)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "setup":
		return breakGlassSetup(ctx, e, rest)
	case "request":
		return breakGlassRequest(ctx, e, rest)
	case "status":
		return breakGlassStatus(ctx, e, rest)
	case "veto":
		return breakGlassVeto(ctx, e, rest)
	}
	return usageErr(breakGlassUsage)
}

// breakGlassSetup designates a responder (BG-1).
func breakGlassSetup(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "breakglass setup", "<vault> --responder <contact> [--role read|write] [--wait 1h] [--duration 4h]")
	responder := fs.String("responder", "", "the member who may get access in an emergency")
	role := fs.String("role", "read", "read or write")
	waitFlag := fs.String("wait", "1h", "waiting period before an admin's client releases (0s to 3d)")
	durationFlag := fs.String("duration", "4h", "how long a released access lasts (15m to 7d)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *responder == "" {
		return usageErr("breakglass setup <vault> --responder <contact>")
	}
	wait, err := parseSpan(*waitFlag)
	if err != nil {
		return usageErr("invalid --wait %q", *waitFlag)
	}
	duration, err := parseSpan(*durationFlag)
	if err != nil {
		return usageErr("invalid --duration %q", *durationFlag)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.resolveVault(pos[0])
	if err != nil {
		return err
	}
	id, err := x.resolveAccount(ctx, *responder)
	if err != nil {
		return err
	}
	err = x.eng.SetupBreakGlass(ctx, x.d, v, id, logs.Role(*role), wait, duration)
	if errors.Is(err, sync.ErrInvalid) {
		return cliError("break-glass needs a vault of an org and a responder who is a member of it")
	}
	if err != nil {
		return x.keyChange(ctx, id, err)
	}
	fmt.Fprintf(x.e.stdout, "%s may get %s access to %s in an emergency: released by an admin's client %s after "+
		"its first sight of the request, for %s, unless an admin vetoes.\n", *responder, *role, pos[0],
		time.Duration(wait)*time.Second, time.Duration(duration)*time.Second) //nolint:gosec // G115: bounded spans
	return x.save()
}

// breakGlassRequest files a break-glass request (BG-3); the role is the setup's, which the responder names.
func breakGlassRequest(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "breakglass request", "<vault> [--role read|write] [--reason TEXT]")
	role := fs.String("role", "read", "the role of your setup")
	reason := fs.String("reason", "", "the emergency (shown to the admins)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("breakglass request <vault> [--reason TEXT]")
	}
	return requestAccess(ctx, e, pos[0], access.Params{Mode: access.ModeBreakGlass, Role: logs.Role(*role),
		Reason: *reason}, "")
}

// breakGlassStatus shows the setups and break-glass requests of the vaults the account administers (BG-6); the
// releases themselves happen on every run (accessFollowups).
func breakGlassStatus(ctx context.Context, e *env, args []string) error {
	if len(args) > 1 {
		return usageErr("breakglass status [<vault>]")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	vaults := x.administered()
	if len(args) == 1 {
		v, err := x.resolveVault(args[0])
		if err != nil {
			return err
		}
		vaults = []logs.ID{v}
	}
	for _, v := range vaults {
		name := x.vaultName(v)
		for _, bg := range x.eng.VaultLog(v).BreakGlasses() {
			fmt.Fprintf(x.e.stdout, "%s: %s may break the glass (%s, wait %s, for %s)\n", name,
				x.accountName(bg.Responder.Account), bg.Role, time.Duration(bg.Wait)*time.Second, //nolint:gosec // G115: bounded
				time.Duration(bg.Duration)*time.Second) //nolint:gosec // G115: bounded
		}
		vs, err := x.eng.AccessRequests(ctx, x.conn, v)
		if err != nil {
			return err
		}
		for _, view := range vs {
			fmt.Fprintln(x.e.stdout, name+": "+x.describeAccess(name, view))
		}
	}
	return x.save()
}

// breakGlassVeto ends a responder's setup (BG-2) and, if it already holds access, revokes it and rotates (BG-8).
func breakGlassVeto(ctx context.Context, e *env, args []string) error {
	if len(args) != 2 {
		return usageErr("breakglass veto <vault> <responder>")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	v, err := x.resolveVault(args[0])
	if err != nil {
		return err
	}
	id, err := x.resolveAccount(ctx, args[1])
	if err != nil {
		return err
	}
	vl := x.eng.VaultLog(v)
	if _, ok := vl.BreakGlass(id); ok {
		if err := x.eng.EndBreakGlass(ctx, x.d, v, id); err != nil {
			return err
		}
		fmt.Fprintf(x.e.stdout, "Ended the break-glass setup of %s in %s: no admin client releases it.\n", args[1], args[0])
	}
	if until, _ := x.principalUntil(v, id); until == 0 {
		return x.save()
	}
	if _, err := x.eng.Revoke(ctx, x.d, v, []logs.ID{id}); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Revoked the temporary access of %s to %s and rotated the vault key.\n", args[1], args[0])
	return x.save()
}

// principalUntil returns the until of an active principal of a vault (0 for a permanent grant or none) and whether
// it is a principal.
func (x *device) principalUntil(v, id logs.ID) (uint64, bool) {
	vl := x.eng.VaultLog(v)
	p, ok := vl.Principal(id)
	if !ok {
		return 0, false
	}
	if p.RoleAt(vl.Head().Seq) == logs.RoleNone {
		return 0, false
	}
	return p.Until, true
}

// administered returns the vaults of the directory and those shared with the account in which the own account is
// an admin (by the logs refresh validated).
func (x *device) administered() []logs.ID {
	dir, _ := x.directory() // read by refresh
	own := x.d.Log().Account()
	var out []logs.ID
	for _, v := range append(dirIDs(dir), x.shared...) {
		vl := x.eng.VaultLog(v)
		if r, _ := vl.RoleAt(own, vl.Head()); r == logs.RoleAdmin {
			out = append(out, v)
		}
	}
	return out
}

// accessFollowups runs on every run of a device that may write (15 TG-6, BG-5, BG-6): in every vault the account
// administers it revokes expired temporary grants, releases break-glass requests whose waiting period has passed
// on this device's clock, and shows open requests. Failures are notices, not fatal.
func (x *device) accessFollowups(ctx context.Context) {
	if x.writable() != nil {
		return
	}
	for _, v := range x.administered() {
		name := x.vaultName(v)
		ids, err := x.eng.ExpireGrants(ctx, x.d, v)
		if err != nil {
			fmtNotice(x.e, fmt.Sprintf("vault %s: expired temporary access not revoked yet: %s", name, describe(err)))
		}
		for _, id := range ids {
			fmtNotice(x.e, fmt.Sprintf("vault %s: revoked the expired temporary access of %s and rotated the key", name,
				x.accountName(id)))
		}
		if x.eng.VaultLog(v).Owner().Org == nil {
			continue // requests and break-glass are for org vaults (AR-3, BG-1)
		}
		x.breakGlassFollowups(ctx, v, name)
	}
}

// breakGlassFollowups releases due break-glass requests of an org vault and shows the open requests.
func (x *device) breakGlassFollowups(ctx context.Context, v logs.ID, name string) {
	rel, err := x.eng.ReleaseBreakGlass(ctx, x.d, x.conn, v)
	if err != nil {
		fmtNotice(x.e, fmt.Sprintf("vault %s: break-glass requests not checked: %s", name, describe(err)))
		return
	}
	for _, r := range rel {
		fmtNotice(x.e, fmt.Sprintf("vault %s: BREAK-GLASS: released access to %s%s (pre-authorised; every admin "+
			"sees the grant)", name, x.accountName(r.Responder), untilNote(r.Until)))
	}
	vs, err := x.eng.AccessRequests(ctx, x.conn, v)
	if err != nil {
		fmtNotice(x.e, fmt.Sprintf("vault %s: requests not checked: %s", name, describe(err)))
		return
	}
	for _, view := range vs {
		if view.Status == access.StatusOpen {
			fmtNotice(x.e, fmt.Sprintf("vault %s: %s", name, x.describeAccess(name, view)))
		}
	}
}
