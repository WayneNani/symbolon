// Package admin implements symbolon-admin: migrate, invite, status, account, delete-account, audit-retention, idp-clear
// and tlog. It connects as the owner role app_owner, whose credentials the server never holds. Admins can create
// invites, see counts, disable, enable and delete accounts and set the retention of the access log; there is nothing
// to read in a vault (konzept §10: admins can lock and delete, not read).
package admin

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/internal/version"
	"github.com/WayneNani/symbolon/server/internal/auth"
	"github.com/WayneNani/symbolon/server/internal/store"
	"github.com/WayneNani/symbolon/server/internal/translog"
)

// Usage is printed for unknown commands.
const Usage = `usage: symbolon-admin <command>

commands:
  migrate [--abandon-0.1]         apply the schema migrations (as app_owner); stops before any change if the
                                  database holds accounts or machines of version 0.1, which this version cannot
                                  read; --abandon-0.1 migrates it anyway
  invite                          create a single-use account invite, valid for 24 hours; prints the token once
  status                          print the build of this binary, the schema version and object counts
  account disable <handle> | --id <account id>
                                  disable an account: it no longer signs in and every session of it, its machines'
                                  included, ends at once (spec/05 SV-5); its share and request links stop until it
                                  is enabled again; recorded in the audit log
  account enable <handle> | --id <account id>
                                  enable a disabled account again; its users sign in anew, a deleted account stays
                                  deleted
  delete-account <handle> [--yes] show what deleting the account removes; with --yes delete it irreversibly
                                  (spec/05 §15.1 AD-7)
  audit-retention [<days>]        print or set the retention of the access log (1 to 3650 days, AU-3)
  idp-clear <org id>              drop the IdP mirror of an org with its logins (spec/24 IP-15: the escape when the
                                  org's IdP is gone for good; the org's quorum still has to drop the policy)
  tlog [resume]                   print size and root of the transparency log; with resume confirm this tree, so that
                                  the server signs it although its consistency lock is missing (first start, new
                                  generation, lost volume; spec/20 LK-3b). Compare it with a device first. Valid once
                                  and for an hour

environment:
  SYMBOLON_MIGRATE_DATABASE_URL  owner role app_owner, sslmode=verify-full (required)
  SYMBOLON_INSECURE_DB           "true" allows a URL without verify-full (local development only)
`

// ErrUsage is an unknown or missing command.
var ErrUsage = errors.New("usage")

// InviteTTL is how long an invite stays valid.
const InviteTTL = 24 * time.Hour

// Run executes one command and writes its output to out.
func Run(ctx context.Context, args []string, getenv func(string) string, out io.Writer) error {
	if len(args) == 0 {
		return ErrUsage
	}
	url := getenv("SYMBOLON_MIGRATE_DATABASE_URL")
	if url == "" {
		return errors.New("SYMBOLON_MIGRATE_DATABASE_URL is required")
	}
	requireTLS := getenv("SYMBOLON_INSECURE_DB") != "true"
	cmd, ok := commands[args[0]]
	if !ok {
		return ErrUsage
	}
	if !slices.Contains(cmd.args, len(args)-1) {
		return ErrUsage
	}
	if cmd.migrate != nil {
		return cmd.migrate(ctx, args[1:], url, requireTLS, out)
	}
	a, err := store.OpenAdmin(ctx, url, requireTLS)
	if err != nil {
		return err
	}
	defer func() { _ = a.Close(ctx) }()
	return cmd.run(ctx, a, args[1:], url, requireTLS, out)
}

// command is one symbolon-admin command: args lists the numbers of arguments it takes; migrate runs without an
// owner connection, run with one.
type command struct {
	args    []int
	migrate func(ctx context.Context, args []string, url string, requireTLS bool, out io.Writer) error
	run     func(ctx context.Context, a *store.Admin, args []string, url string, requireTLS bool, out io.Writer) error
}

var commands = map[string]command{
	"migrate":         {args: []int{0, 1}, migrate: migrate},
	"invite":          {args: []int{0}, run: invite},
	"status":          {args: []int{0}, run: status},
	"account":         {args: []int{2, 3}, run: account},
	"delete-account":  {args: []int{1, 2}, run: deleteAccount},
	"audit-retention": {args: []int{0, 1}, run: auditRetention},
	"idp-clear":       {args: []int{1}, run: idpClear},
	"tlog":            {args: []int{0, 1}, run: treeHead},
}

// abandonOld is the switch of migrate that accepts the loss of the accounts of version 0.1.
const abandonOld = "--abandon-0.1"

func migrate(ctx context.Context, args []string, url string, requireTLS bool, out io.Writer) error {
	if len(args) == 0 {
		if err := refuseOld(ctx, url, requireTLS); err != nil {
			return err
		}
	} else if args[0] != abandonOld {
		return ErrUsage
	}
	v, err := store.Migrate(ctx, url, requireTLS)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "schema at version %d\n", v)
	return err
}

// refuseOld returns an error if the database holds accounts or machines of version 0.1 (auth.OldBundle): nobody can use
// them after the update, and migrations only run forward, so their data has to be exported before (spec/28 CM-5). It
// changes nothing.
func refuseOld(ctx context.Context, url string, requireTLS bool) error {
	a, err := store.OpenAdmin(ctx, url, requireTLS)
	if err != nil {
		return err
	}
	defer func() { _ = a.Close(ctx) }()
	bundles, err := a.StoredBundles(ctx)
	if err != nil {
		return err
	}
	accounts, machines := map[store.ID]bool{}, 0
	for _, b := range bundles {
		if !auth.OldBundle(b.Bundle) {
			continue
		}
		if b.Machine {
			machines++
		} else {
			accounts[b.Account] = true
		}
	}
	if len(accounts)+machines == 0 {
		return nil
	}
	return fmt.Errorf(`the database holds data of version 0.1, which this version cannot read (accounts: %d, machines: %d).
Nothing was changed. What to do:
  1. go back to the server of version 0.1; it keeps working with this database
  2. export every account with the programs of version 0.1 (symbolon account export, then --open; docs/cli.md)
  3. run migrate %s, create the accounts and machines anew and import the exports
After step 3 the old accounts stay unusable until delete-account removes them`, len(accounts), machines, abandonOld)
}

func invite(ctx context.Context, a *store.Admin, _ []string, _ string, _ bool, out io.Writer) error {
	token, _ := auth.NewToken()
	expires, err := a.CreateInvite(ctx, auth.InviteHash(token), InviteTTL)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "invite token (shown once, valid until %s):\n%s\n", expires.UTC().Format(time.RFC3339), token)
	return err
}

// status prints the build of this binary (the server logs its own at start; from the same image they agree), the
// schema version and the counts.
func status(ctx context.Context, a *store.Admin, _ []string, url string, requireTLS bool, out io.Writer) error {
	v, err := store.MigrationVersion(ctx, url, requireTLS)
	if err != nil {
		return err
	}
	st, err := a.Status(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "build:           %s\nschema version:  %d\naccounts:        %d\nactive sessions: %d\nopen invites:    %d\nvaults:          %d\nlog entries:     %d\nitem blobs:      %d\n",
		version.Describe(), v, st.Accounts, st.ActiveSessions, st.OpenInvites, st.Vaults, st.LogEntries, st.ItemBlobs)
	return err
}

// account disables or enables an account (spec/05 SV-5, OI-299): "disable|enable <handle>" or "disable|enable --id
// <account id>".
func account(ctx context.Context, a *store.Admin, args []string, _ string, _ bool, out io.Writer) error {
	disable, ok := map[string]bool{"disable": true, "enable": false}[args[0]]
	if !ok {
		return ErrUsage
	}
	id, err := accountArg(ctx, a, args[1:])
	if err != nil {
		return err
	}
	s, err := a.SetAccountDisabled(ctx, id, disable)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, switchText(id, disable, s))
	return err
}

// accountArg resolves "<handle>" or "--id <account id>" to the id of an account that is not deleted (the id form is
// checked by the database function).
func accountArg(ctx context.Context, a *store.Admin, args []string) (store.ID, error) {
	if len(args) == 1 {
		return a.AccountByHandle(ctx, args[0])
	}
	if args[0] != "--id" {
		return store.ID{}, ErrUsage
	}
	return parseUUID(args[1])
}

// switchText describes the outcome of account disable or enable.
func switchText(id store.ID, disable bool, s store.AccountSwitch) string {
	switch {
	case disable && s.Changed:
		return fmt.Sprintf("account %s disabled; %d sessions ended", uuidText(id), s.Ended)
	case disable:
		return fmt.Sprintf("account %s was disabled already; %d sessions ended", uuidText(id), s.Ended)
	case s.Changed:
		return fmt.Sprintf("account %s enabled; its users sign in again", uuidText(id))
	default:
		return fmt.Sprintf("account %s was not disabled", uuidText(id))
	}
}

// ErrBlocked is an account that is the only admin or owner of a shared vault or org (AD-4).
var ErrBlocked = errors.New("the account is the only admin of a shared vault or the only owner of an org with " +
	"other members; its user hands them over first")

// deleteAccount prints the preview of an account deletion and, with --yes, deletes the account (AD-7).
func deleteAccount(ctx context.Context, a *store.Admin, args []string, _ string, _ bool, out io.Writer) error {
	yes := false
	if len(args) == 2 {
		if args[1] != "--yes" {
			return ErrUsage
		}
		yes = true
	}
	p, err := a.PreviewDeletion(ctx, args[0])
	if err != nil {
		return err
	}
	for _, b := range p.Blockers {
		if _, err := fmt.Fprintf(out, "blocked: only admin or owner of %s %s (%d other members)\n", b.Kind,
			uuidText(b.ID), b.Members); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "account %s: %d vaults and %d orgs are deleted with it, it leaves %d vaults and %d orgs; "+
		"%d machines and %d active sessions end\n", uuidText(p.Account), p.VaultsGone, p.OrgsGone, p.VaultsKept, p.OrgsKept,
		p.Machines, p.ActiveTokens); err != nil {
		return err
	}
	if len(p.Blockers) > 0 {
		return ErrBlocked
	}
	if !yes {
		_, err := fmt.Fprintln(out, "nothing deleted; repeat with --yes to delete the account irreversibly")
		return err
	}
	if err := a.DeleteAccount(ctx, args[0]); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "account deleted")
	return err
}

// auditRetention prints or sets the retention of the access log (AU-3).
func auditRetention(ctx context.Context, a *store.Admin, args []string, _ string, _ bool, out io.Writer) error {
	if len(args) == 1 {
		days, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return ErrUsage
		}
		if err := a.SetAccessLogRetention(ctx, days); err != nil {
			return err
		}
	}
	days, err := a.AccessLogRetention(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "access log retention: %d days\n", days)
	return err
}

// idpClear drops the IdP mirror of an org (spec/24 IP-15).
func idpClear(ctx context.Context, a *store.Admin, args []string, _ string, _ bool, out io.Writer) error {
	org, err := parseUUID(args[0])
	if err != nil {
		return ErrUsage
	}
	found, err := a.ClearOrgIdP(ctx, org)
	if err != nil {
		return err
	}
	if !found {
		_, err = fmt.Fprintf(out, "org %s has no IdP mirror\n", uuidText(org))
		return err
	}
	_, err = fmt.Fprintf(out, "IdP mirror of org %s dropped; its members' clients still require the login until the "+
		"org's quorum drops the policy (symbolon org propose <org> policy idp=none)\n", uuidText(org))
	return err
}

// treeHead prints the head of the transparency log and, with "resume", confirms it (spec/20 LK-3b).
func treeHead(ctx context.Context, a *store.Admin, args []string, _ string, _ bool, out io.Writer) error {
	if len(args) == 1 && args[0] != "resume" {
		return ErrUsage
	}
	size, frontier, err := a.TreeHead(ctx)
	if err != nil {
		return err
	}
	head, err := translog.HeadOf("", size, frontier)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "tree size: %d\nroot:      %x\n", head.Size, head.Root); err != nil {
		return err
	}
	if len(args) == 0 {
		return nil
	}
	if err := a.ConfirmTree(ctx, size, head.Root[:]); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "confirmed; the server signs this tree within seconds if its consistency lock is missing")
	return err
}

// parseUUID parses an id in the canonical UUID form (8-4-4-4-12 hex digits).
func parseUUID(s string) (store.ID, error) {
	var id store.ID
	if len(s) != 36 {
		return id, ErrUsage
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil {
		return id, ErrUsage
	}
	if len(b) != 16 {
		return id, ErrUsage
	}
	copy(id[:], b)
	return id, nil
}

// uuidText formats a 16-byte id in the canonical UUID form.
func uuidText(b store.ID) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
