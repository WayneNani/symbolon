package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/directory"
)

// Directory suggestions (spec/24 §6, konzept 7.5): a SCIM group or a list of user names is compared with the
// validated org log; the result is printed as suggestions only. Nothing is changed: every membership change stays
// a signed entry of an admin after the safety-number check (DS-1).

const directoryUse = "org directory <org> --scim <url> --group <name> | --file <path>   " +
	"(SCIM bearer token in SYMBOLON_SCIM_TOKEN)"

// cmdOrgDirectory runs `symbolon org directory`.
func cmdOrgDirectory(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "org directory", directoryUse)
	base := fs.String("scim", "", "base URL of a SCIM 2.0 service (https)")
	group := fs.String("group", "", "display name of the SCIM group")
	file := fs.String("file", "", "file with one user name per line (LLDAP export, ldapsearch output)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("%s", directoryUse)
	}
	names, err := directoryNames(ctx, e, *base, *group, *file)
	if err != nil {
		return err
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	return x.suggestMembers(ctx, pos[0], names)
}

// directoryNames reads the user names from exactly one source.
func directoryNames(ctx context.Context, e *env, base, group, file string) ([]string, error) {
	if file != "" {
		if base != "" {
			return nil, usageErr("%s", directoryUse)
		}
		b, err := os.ReadFile(file) //nolint:gosec // G304: a file the user names
		if err != nil {
			return nil, err
		}
		return directory.ParseList(b)
	}
	if base == "" {
		return nil, usageErr("%s", directoryUse)
	}
	if group == "" {
		return nil, usageErr("%s", directoryUse)
	}
	s := directory.SCIM{Base: base, Token: e.getenv("SYMBOLON_SCIM_TOKEN"), HTTP: e.scim}
	return s.Members(ctx, group)
}

// suggestMembers prints the suggestions of DS-1 for the directory's user names against the org log.
func (x *device) suggestMembers(ctx context.Context, name string, names []string) error {
	org, o, err := x.syncedOrg(ctx, name)
	if err != nil {
		return err
	}
	redeemed := map[logs.ID]bool{}
	if invites, err := x.conn.ListOrgInvites(ctx, org); err == nil {
		for _, i := range invites {
			redeemed[i.RedeemedBy] = true
		}
	}
	seen := map[logs.ID]bool{}
	w := x.e.stdout
	for _, handle := range names {
		id, err := x.e.net.Resolve(ctx, x.f.Server, handle)
		n := oneLine(handle)
		if errors.Is(err, sync.ErrNotFound) {
			fmt.Fprintf(w, "%s: no Symbolon account with this handle (an operator invite creates one)\n", n)
			continue
		}
		if err != nil {
			return err
		}
		seen[id] = true
		switch {
		case roleOf(o, id) != logs.OrgNone:
		case redeemed[id]:
			fmt.Fprintf(w, "%s: redeemed an invitation; admit after comparing the safety number: symbolon org admit %s\n", n, name)
		default:
			fmt.Fprintf(w, "%s: not a member; invite: symbolon org invite %s\n", n, name)
		}
	}
	members := o.Members()
	slices.SortFunc(members, func(a, b *logs.OrgMemberState) int { return bytes.Compare(a.Ref.Account[:], b.Ref.Account[:]) })
	for _, m := range members {
		if m.RoleAt(o.Head().Seq) == logs.OrgNone {
			continue
		}
		if seen[m.Ref.Account] {
			continue
		}
		fmt.Fprintf(w, "%s: member of %s but not in the directory; if the person left: symbolon org offboard %s %s\n",
			x.accountName(m.Ref.Account), name, name, x.accountName(m.Ref.Account))
	}
	fmt.Fprintln(w, "Suggestions only: nothing was changed (spec/24 DS-1).")
	return nil
}
