package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/emergency"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// Emergency access (spec/12): the owner sets up k-of-n trustees, trustees request, approve after the waiting
// period on their own clock and the requester combines the shares into a new device of the owner's account.

const emergencyUsage = "emergency setup --trustee NAME... [--threshold K] [--wait 14d] | status | revoke | " +
	"veto <request> | request <owner> | approve <request> | combine <request> --into DIR [--name DEVICE] [--handle H]"

const day = 24 * 3600

func cmdEmergency(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		return usageErr(emergencyUsage)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "setup":
		return emergencySetup(ctx, e, rest)
	case "status", "revoke", "veto", "request", "approve":
		return emergencySimple(ctx, e, sub, rest)
	case "combine":
		return emergencyCombine(ctx, e, rest)
	}
	return usageErr(emergencyUsage)
}

// parseWait parses a waiting period in days ("14d" or "14"), 3 to 90 days (AL-13).
func parseWait(s string) (uint64, error) {
	n, err := parseUint(strings.TrimSuffix(s, "d"))
	if err != nil {
		return 0, usageErr("invalid --wait %q (days, e.g. 14d)", s)
	}
	w := n * day
	if w < logs.MinEmergencyWait {
		return 0, usageErr("--wait must be between 3d and 90d")
	}
	if w > logs.MaxEmergencyWait {
		return 0, usageErr("--wait must be between 3d and 90d")
	}
	return w, nil
}

func parseUint(s string) (uint64, error) {
	var n uint64
	if s == "" {
		return 0, errInput
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789", c) {
			return 0, errInput
		}
		n = n*10 + uint64(c-'0') //nolint:gosec // G115: c is an ASCII digit
		if n > 1<<32 {
			return 0, errInput
		}
	}
	return n, nil
}

// emergencySetup creates the emergency authority and distributes the shares (12 §2).
func emergencySetup(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "emergency setup", "--trustee NAME --trustee NAME... [--threshold K] [--wait 14d]")
	var trustees multi
	fs.Var(&trustees, "trustee", "a verified contact (repeat for every trustee)")
	threshold := fs.Uint64("threshold", logs.MinEmergencyThreshold, "trustees needed (at least 2)")
	waitText := fs.String("wait", "14d", "waiting period in days (3d to 90d)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	wait, err := parseWait(*waitText)
	if err != nil {
		return err
	}
	if *threshold < logs.MinEmergencyThreshold {
		return usageErr("--threshold must be at least 2: a single trustee would be key escrow")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.writable(); err != nil {
		return err
	}
	if _, active := x.d.Log().ActiveEmergency(); active {
		return x.emergencyFinish(ctx) // needs no trustees: they are in the log
	}
	if uint64(len(trustees)) < *threshold {
		return usageErr("emergency setup needs at least --threshold trustees")
	}
	ids := make([]logs.ID, 0, len(trustees))
	for _, name := range trustees {
		id, err := x.resolveAccount(ctx, name)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	fmt.Fprintf(e.stdout, "Emergency access: %d of %d trustees (%s) after a waiting period of %d days.\n", *threshold,
		len(ids), strings.Join(trustees, ", "), wait/day)
	fmt.Fprintln(e.stdout, "Together they can take over this account if you do not veto within that period.")
	if !yes(e, "Set it up? [y/N] ") {
		return sync.ErrDeclined
	}
	auth, err := x.eng.SetupEmergency(ctx, x.d, x.conn, sync.EmergencyParams{Threshold: *threshold, Wait: wait, Trustees: ids})
	if errors.Is(err, sync.ErrTrustee) {
		return fmt.Errorf("%w: verify every trustee's safety number first ('symbolon contact verify')", err)
	}
	if err != nil {
		return x.emergencyUnfinished(err)
	}
	if err := x.save(); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Emergency access set up (authority %s).\n", shortID(auth))
	return nil
}

// emergencyFinish completes a setup that broke off before the server stored the shares (12 EA-7), with the trustees,
// threshold and waiting period chosen then. A finished one is not set up again.
func (x *device) emergencyFinish(ctx context.Context) error {
	a, err := x.eng.PendingEmergency()
	if err != nil {
		return fmt.Errorf("%w; run 'symbolon emergency revoke' and set emergency access up again", err)
	}
	if a == nil {
		return cliError("emergency access is already set up; run 'symbolon emergency revoke' first")
	}
	if _, err := x.eng.FinishEmergency(ctx, x.conn); err != nil {
		return x.emergencyUnfinished(err)
	}
	fmt.Fprintf(x.e.stdout, "Finished the emergency access that an earlier run began, as chosen then: %s.\n",
		x.emergencyTerms(a))
	return x.save()
}

// emergencyUnfinished explains a failure that left a setup without its shares; any other passes unchanged.
func (x *device) emergencyUnfinished(err error) error {
	if a, _ := x.eng.PendingEmergency(); a == nil {
		return err
	}
	return fmt.Errorf("emergency access is not ready yet, your trustees do not hold their shares: %w; run the "+
		"same command again to finish it, or 'symbolon emergency revoke' to remove it", err)
}

// emergencyTerms describes the parameters of an emergency authority.
func (x *device) emergencyTerms(a *logs.Authority) string {
	var names []string
	for _, t := range a.Emergency.Trustees {
		names = append(names, x.accountName(t.Account))
	}
	return fmt.Sprintf("%d of %s, waiting period %d days (authority %s)", a.Emergency.Threshold,
		strings.Join(names, ", "), a.Emergency.Wait/day, shortID(a.ID))
}

// emergencySimple runs the subcommands that take at most one positional argument on the own device.
func emergencySimple(ctx context.Context, e *env, sub string, args []string) error {
	fs := flags(e, "emergency "+sub, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	want := map[string]int{"status": 0, "revoke": 0, "veto": 1, "request": 1, "approve": 1}[sub]
	if len(pos) != want {
		return usageErr(emergencyUsage)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	switch sub {
	case "status":
		return x.emergencyStatus(ctx)
	case "revoke":
		return x.emergencyRevoke(ctx, nil)
	case "veto":
		return x.emergencyVeto(ctx, pos[0])
	case "request":
		return x.emergencyRequest(ctx, pos[0])
	default:
		return x.emergencyApprove(ctx, pos[0])
	}
}

// emergencyTime formats a Unix time of the own clock.
func emergencyTime(t uint64) string {
	return time.Unix(int64(t), 0).UTC().Format("2006-01-02 15:04 UTC") //nolint:gosec // G115: a clock value
}

// emergencyStatus shows the own setup, requests against it, the shares the account holds and the requests of
// other trustees with the own waiting period (12 EA-20, EA-22).
func (x *device) emergencyStatus(ctx context.Context) error {
	out := x.e.stdout
	pending, err := x.eng.PendingEmergency()
	if err != nil { // the rest of the status is still worth showing
		fmt.Fprintf(out, "Whether this device finished setting up your emergency access cannot be told: %v.\n", err)
	}
	a, active := x.d.Log().ActiveEmergency()
	switch {
	case !active:
		fmt.Fprintln(out, "You have not set up emergency access.")
	case pending != nil:
		fmt.Fprintf(out, "Your emergency access is NOT ready: %s. The setup broke off, your trustees do not hold their "+
			"shares. Run 'symbolon emergency setup' again to finish it, or 'symbolon emergency revoke' to remove it.\n",
			x.emergencyTerms(a))
	default:
		fmt.Fprintf(out, "Your emergency access: %s.\n", x.emergencyTerms(a))
	}
	shares, err := x.eng.EmergencyShares(ctx, x.d, x.conn)
	if err != nil {
		return err
	}
	for _, s := range shares.Shares {
		fmt.Fprintf(out, "You are a trustee of %s (%d needed, waiting period %d days).\n", x.accountName(s.Owner),
			s.Threshold, s.Wait/day)
	}
	for _, owner := range shares.Unchecked {
		fmt.Fprintf(out, "The server lists you as a trustee of %s; that could not be checked, because the account log "+
			"could not be fetched.\n", x.accountName(owner))
	}
	if shares.Truncated {
		fmt.Fprintln(out, "The server lists more accounts you are a trustee of than this version reads.")
	}
	views, err := x.eng.EmergencyRequests(ctx, x.conn)
	if err != nil {
		return err
	}
	for _, v := range views.Requests {
		fmt.Fprintln(out, x.describeRequest(v))
	}
	for _, line := range describeCut(views) {
		fmt.Fprintln(out, line)
	}
	return x.save()
}

// describeRequest is one line about a request as the holder validated it.
func (x *device) describeRequest(v sync.EmergencyRequestView) string {
	r := v.Server
	head := fmt.Sprintf("request %s by %s for %s", shortID(r.ID), x.accountName(r.Requester), x.accountName(r.Owner))
	switch {
	case v.Unchecked() && v.Own:
		return head + ": NOT CHECKED (" + v.Err.Error() + "); it names YOUR account, run the command again or veto it " +
			"with 'symbolon emergency veto " + shortID(r.ID) + "' if you are in doubt"
	case v.Unchecked():
		return head + ": NOT CHECKED, run the command again (" + v.Err.Error() + ")"
	case v.Err != nil && v.Own:
		return head + ": INVALID, could not be verified (" + v.Err.Error() + "); it names YOUR account, veto it with " +
			"'symbolon emergency veto " + shortID(r.ID) + "' if you are in doubt"
	case v.Err != nil:
		return head + ": INVALID, not shown as genuine (" + v.Err.Error() + ")"
	case r.Vetoed:
		return head + ": vetoed"
	case v.Own:
		return head + fmt.Sprintf(": OPEN against YOUR account since %s (server time); veto with "+
			"'symbolon emergency veto %s'", emergencyTime(r.Created), shortID(r.ID))
	case v.Mine:
		return head + ": yours; combine with 'symbolon emergency combine " + shortID(r.ID) + " --into DIR' " +
			"once enough trustees approved"
	case v.Released:
		return head + ": you released your share"
	}
	return head + fmt.Sprintf(": first seen %s, you may approve from %s", emergencyTime(v.Seen),
		emergencyTime(v.ReleaseAt))
}

// findView returns the validated request whose id starts with prefix.
func (x *device) findView(ctx context.Context, prefix string) (sync.EmergencyRequestView, error) {
	views, err := x.eng.EmergencyRequests(ctx, x.conn)
	if err != nil {
		return sync.EmergencyRequestView{}, err
	}
	var found []sync.EmergencyRequestView
	for _, v := range views.Requests {
		if strings.HasPrefix(v.Server.ID.String(), strings.ToLower(prefix)) {
			found = append(found, v)
		}
	}
	if len(found) != 1 {
		return sync.EmergencyRequestView{}, cliError("no single emergency request with id " + prefix)
	}
	return found[0], nil
}

// emergencyRevoke removes the active emergency authority and rotates (12 EA-21, EA-23): a secret combined later
// derives a removed authority and opens no AK of the new epoch. vetoed is the request that caused it, if any. The
// server-side steps (revocation, veto, deletion of the setup) come before the re-anchoring (05 RV-5).
func (x *device) emergencyRevoke(ctx context.Context, vetoed *logs.ID) error {
	if err := x.writable(); err != nil {
		return err
	}
	a, active := x.d.Log().ActiveEmergency()
	if !active {
		return cliError("no emergency access is set up")
	}
	if !yes(x.e, "Remove emergency access and rotate the account keys? [y/N] ") {
		return sync.ErrDeclined
	}
	out, err := x.d.RemoveAndRotate(logs.ReasonRemoval, x.eng.VaultLog(x.personal()), a.ID)
	if err != nil {
		return err
	}
	if err := x.rotateUpload(ctx, out, a.ID); err != nil {
		if vetoed != nil && errors.Is(err, devicelayer.ErrNotStarted) {
			// The waiting period of the request goes on, so the server at least hears of the veto.
			err = errors.Join(err, x.conn.VetoEmergencyRequest(ctx, *vetoed))
		}
		return err
	}
	if vetoed != nil {
		if err := x.conn.VetoEmergencyRequest(ctx, *vetoed); err != nil {
			return err
		}
	}
	if err := ignoreNotFound(x.conn.DeleteEmergencySetup(ctx, a.ID)); err != nil {
		return err
	}
	x.ask()
	if err := x.reanchor(ctx); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Emergency access removed and account keys rotated (epoch %d). Set it up again with "+
		"'symbolon emergency setup' if you want to.\n", x.d.AKEpoch())
	return nil
}

// emergencyVeto vetoes a request against the own account (12 EA-21): the emergency authority is removed.
func (x *device) emergencyVeto(ctx context.Context, prefix string) error {
	v, err := x.findView(ctx, prefix)
	if err != nil {
		return err
	}
	if !v.Own {
		return cliError("request " + prefix + " is not against your account")
	}
	fmt.Fprintf(x.e.stdout, "Vetoing request %s by %s: emergency access is removed; your trustees cannot use the "+
		"shares they hold.\n", shortID(v.Server.ID), x.accountName(v.Server.Requester))
	return x.emergencyRevoke(ctx, &v.Server.ID)
}

// emergencyRequest requests activation of an owner's emergency access as a trustee (12 EA-11).
func (x *device) emergencyRequest(ctx context.Context, who string) error {
	owner, err := x.resolveAccount(ctx, who)
	if err != nil {
		return err
	}
	if !yes(x.e, fmt.Sprintf("Request emergency access to %s's account? %s is notified and can veto. [y/N] ", who, who)) {
		return sync.ErrDeclined
	}
	id, err := x.eng.RequestEmergency(ctx, x.d, x.conn, owner)
	if err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "Requested (request %s). The other trustees can approve after the waiting period; then "+
		"run 'symbolon emergency combine %s --into DIR'.\n", shortID(id), shortID(id))
	return x.save()
}

// emergencyApprove releases the own share for another trustee's request after the waiting period on this device's
// clock, once the user confirmed an out-of-band check with the owner (12 EA-15…EA-19).
func (x *device) emergencyApprove(ctx context.Context, prefix string) error {
	v, err := x.findView(ctx, prefix)
	if err != nil {
		return err
	}
	if v.Err != nil {
		return v.Err
	}
	if v.Released {
		return emergency.ErrReleased // EA-18; ApproveEmergency checks again, this saves the user the question
	}
	r := v.Server
	out := x.e.stdout
	fmt.Fprintf(out, "%s requests emergency access to %s's account.\n", x.personName(r.Requester), x.personName(r.Owner))
	fmt.Fprintf(out, "First seen on this device: %s; approval possible from %s.\n", emergencyTime(v.Seen),
		emergencyTime(v.ReleaseAt))
	if x.e.clock() < v.ReleaseAt {
		return emergency.ErrWaiting
	}
	fmt.Fprintf(out, "Before you approve, reach %s in person or by phone. If %s is fine, do not approve.\n",
		x.personName(r.Owner), x.personName(r.Owner))
	if !yes(x.e, "Did you check, and do you approve? [y/N] ") {
		return sync.ErrDeclined
	}
	if err := x.eng.ApproveEmergency(ctx, x.d, x.conn, r.ID); err != nil {
		return err
	}
	fmt.Fprintln(out, "Your share was released to the requester.")
	return x.save()
}

// emergencyCombine combines the own share with the released ones and joins the owner's account as a new,
// unconfirmed device in an empty directory (12 EA-24, EA-25).
func emergencyCombine(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "emergency combine", "<request> --into DIR [--name DEVICE] [--handle HANDLE] [--rp-id RPID]")
	into := fs.String("into", "", "empty data directory for the owner's account")
	name := fs.String("name", "emergency", "name of the new device")
	handle := fs.String("handle", "", "the owner's handle (default: the owner's contact name)")
	rpID := rpidFlag(fs, "RP ID of the owner's account")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("emergency combine <request> --into DIR")
	}
	if *into == "" {
		return usageErr("emergency combine needs --into DIR (an empty directory for the owner's account)")
	}
	rp, err := relyingParty(*rpID)
	if err != nil {
		return err
	}
	h := &home{dir: *into, store: e.store}
	if err := h.requireEmpty(); err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	v, err := x.findView(ctx, pos[0])
	if err != nil {
		return err
	}
	act, err := x.eng.CombineEmergency(ctx, x.d, x.conn, v.Server.ID)
	if err != nil {
		return err
	}
	defer act.Secret.Wipe()
	if *handle == "" {
		*handle, _ = x.contactOf(act.Owner) // without a contact the server knows no such handle
	}
	anon, err := e.net.Anonymous(ctx, x.f.Server)
	if err != nil {
		return err
	}
	mat, err := anon.FetchRecovery(ctx, *handle)
	if err != nil {
		return err
	}
	if mat.Account != act.Owner {
		return cliError("the handle " + *handle + " names another account; pass the owner's handle with --handle")
	}
	entries, err := logs.DecodeEntries(mat.Entries)
	if err != nil {
		return err
	}
	l, err := logs.ReplayAccount(mat.Account, entries)
	if err != nil {
		return err
	}
	envs := devicelayer.RecoveryEnvelopes(l, mat.Envelopes)
	err = joinInto(ctx, e, h, joinTarget{server: x.f.Server, handle: *handle, name: norm.NFC.String(*name), account: act.Owner,
		rpid: rp.ID()},
		func(o account.Options) (*account.Device, *account.Output, error) {
			return account.JoinEmergency(act.Owner, account.EmergencyJoin{Served: entries, Envelopes: envs,
				Authority: act.Authority, Secret: act.Secret}, o)
		})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Emergency access to %s activated in %s. The owner's devices are notified.\n", *handle, *into)
	fmt.Fprintf(e.stdout, "Check the account history, then run 'SYMBOLON_HOME=%s symbolon confirm --history'.\n", *into)
	return nil
}

// emergencyNotice warns on every sync about requests against the own account, also those that do not verify, shows
// requests other trustees made and says when the list is incomplete (12 EA-20, EA-22, EA-32). It never fails the
// command: the server may also suppress the list.
func (x *device) emergencyNotice(ctx context.Context) {
	x.activationNotice()
	views, err := x.eng.EmergencyRequests(ctx, x.conn)
	if err != nil {
		fmtNotice(x.e, "emergency requests could not be checked: "+err.Error())
		return
	}
	var own, others []string
	unverified := 0
	for _, v := range views.Requests {
		if v.Server.Vetoed {
			continue
		}
		if errors.Is(v.Err, emergency.ErrVetoed) {
			continue // the log shows the authority removed: nobody can use the request any more
		}
		if v.Own {
			own = append(own, "WARNING: "+x.describeRequest(v))
			continue
		}
		if v.Mine {
			continue
		}
		if v.Err != nil {
			unverified++ // counted only: anyone connected can name this account as a trustee and file requests
			continue
		}
		others = append(others, x.describeRequest(v))
	}
	x.requestNotices(own, "WARNING: %d more emergency requests against YOUR account")
	x.requestNotices(others, "%d more emergency requests of your contacts")
	if unverified > 0 {
		fmtNotice(x.e, fmt.Sprintf("%d emergency requests for other accounts could not be verified (the owner is no "+
			"contact of yours, a log could not be fetched, or the request is not genuine); 'symbolon emergency status' "+
			"lists them", unverified))
	}
	for _, line := range describeCut(views) {
		fmtNotice(x.e, line)
	}
}

// maxRequestNotices is how many requests of one kind a sync shows in full.
const maxRequestNotices = 8

// requestNotices shows the first lines and the number of the rest.
func (x *device) requestNotices(lines []string, rest string) {
	for _, l := range lines[:min(len(lines), maxRequestNotices)] {
		fmtNotice(x.e, l)
	}
	if n := len(lines) - maxRequestNotices; n > 0 {
		fmtNotice(x.e, fmt.Sprintf(rest+"; 'symbolon emergency status' lists them", n))
	}
}

// describeCut says which part of the listing is incomplete (12 EA-32).
func describeCut(v sync.EmergencyRequestViews) []string {
	var out []string
	if v.OwnTruncated {
		out = append(out, "WARNING: the server lists more emergency requests than this version reads; requests against "+
			"YOUR account may be missing here. If in doubt, run 'symbolon emergency revoke' and ask the operator of the server.")
	}
	if v.Truncated {
		out = append(out, "The list of emergency requests for other accounts is incomplete: the server has more than this "+
			"version reads.")
	}
	return out
}

// ignoreNotFound drops sync.ErrNotFound (a setup the server no longer has).
func ignoreNotFound(err error) error {
	if errors.Is(err, sync.ErrNotFound) {
		return nil
	}
	return err
}

// activationNotice warns about every active device that an emergency authority added (AL-11, 12 EA-22): emergency
// access was used. The warning stays until the device is removed.
func (x *device) activationNotice() {
	l := x.d.Log()
	for _, a := range l.Authorities() {
		if a.Removed {
			continue
		}
		by, _ := l.Authority(a.AddedBy) // every authority was added by one the log knows
		if by.Kind != logs.AuthorityEmergency {
			continue
		}
		fmtNotice(x.e, fmt.Sprintf("WARNING: emergency access to your account was used: your trustees added device "+
			"%s at entry %d. If this was not agreed, remove it with 'symbolon devices rm %s'.", shortID(a.ID), a.Added,
			shortID(a.ID)))
	}
}
