package main

import (
	"context"
	"fmt"
	"os"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/internal/devicelayer"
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
	invites, _ := x.conn.ListOrgInvites(ctx, org) // without the list everybody who is no member is to be invited
	list, err := devicelayer.CompareDirectory(o, x.d.Log().Account(), names, invites,
		func(handle string) (logs.ID, error) { return x.e.net.Resolve(ctx, x.f.Server, handle) })
	if err != nil {
		return err
	}
	w := x.e.stdout
	for _, s := range list {
		n := oneLine(s.Handle)
		switch s.Kind {
		case devicelayer.SuggestNoAccount:
			fmt.Fprintf(w, "%s: no Symbolon account with this handle (an operator invite creates one)\n", n)
		case devicelayer.SuggestAdmit:
			fmt.Fprintf(w, "%s: redeemed an invitation; admit after comparing the safety number: symbolon org admit %s\n", n, name)
		case devicelayer.SuggestInvite:
			fmt.Fprintf(w, "%s: not a member; invite: symbolon org invite %s\n", n, name)
		case devicelayer.SuggestOffboard:
			fmt.Fprintf(w, "%s: member of %s but not in the directory; if the person left: symbolon org offboard %s %s\n",
				x.accountName(s.Account), name, name, x.accountName(s.Account))
		}
	}
	fmt.Fprintln(w, "Suggestions only: nothing was changed (spec/24 DS-1).")
	return nil
}
