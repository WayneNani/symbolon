package main

import (
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/logs"
)

// Display of org changes before they are signed (03 QU-4, 13 QR-3, QR-5). What a change does comes from logs.Review
// and logs.ComparePolicies, which know every setting; nothing here picks settings to show.

// reviewLines describes a decoded quorum change: the change on the first line, details on the following ones.
func (x *device) reviewLines(r logs.Review) []string {
	switch r.Type {
	case logs.TypeSetRole:
		return []string{fmt.Sprintf("set the role of %s from %s to %s", x.fullName(r.Member), orgRoleName(r.OldRole),
			orgRoleName(r.NewRole))}
	case logs.TypeRemoveMember:
		return []string{fmt.Sprintf("remove the %s %s", orgRoleName(r.OldRole), x.fullName(r.Member))}
	case logs.TypeAddMember:
		return []string{fmt.Sprintf("add %s as %s", x.fullName(r.Member), orgRoleName(r.NewRole)),
			"first key " + r.Genesis.String() + ", " + x.pinNote(r)}
	case logs.TypeSetThreshold:
		return []string{fmt.Sprintf("set the threshold from %d to %d", r.OldThreshold, r.NewThreshold)}
	case logs.TypeSetPolicy:
		return append([]string{"set the policy:"}, changeLines(r.Settings)...)
	}
	// resolve-fork, the last type logs.Review returns.
	return []string{fmt.Sprintf("resolve a fork of the org log: keep the server's branch and abandon entry %d %s of the "+
		"other branch", r.Abandoned.Seq, r.Abandoned.Hash)}
}

// fullName returns the name of an account with its whole id, by which it can be compared.
func (x *device) fullName(id logs.ID) string {
	if x.compared(id) {
		return x.accountName(id) + " (" + id.String() + ")"
	}
	return x.accountName(id) + " (not compared, " + id.String() + ")"
}

// orgRoleName names an org role from a log; a role this client does not know is quoted if needed.
func orgRoleName(r logs.OrgRole) string {
	if r == logs.OrgNone {
		return "no member"
	}
	return logs.Printable(string(r))
}

// pinNote compares the key an add-member binds the account to with the key this device has pinned for it (PN-1).
func (x *device) pinNote(r logs.Review) string {
	pin, ok := x.eng.Pin(r.Member)
	if !ok {
		return "an account this device does not know"
	}
	if pin.Account.Genesis != r.Genesis {
		return "NOT the key this device knows for the account"
	}
	return "the key this device knows for the account (" + pin.State + ")"
}

// settingLine shows the value a setting has, or gets by a change.
func settingLine(s logs.PolicySetting) string {
	line := s.Key + " = " + s.New.String()
	if s.Changed() {
		line += "  (was " + s.Old.String() + ")"
	}
	if !s.Known {
		line += "  (not known to this version)"
	}
	return line
}

// changeLines shows a policy change: every setting that changes with its value before and after, then the others.
func changeLines(settings []logs.PolicySetting) []string {
	var changed, same []string
	for _, s := range settings {
		if s.Changed() {
			changed = append(changed, settingLine(s))
			continue
		}
		same = append(same, settingLine(s))
	}
	if len(changed) == 0 {
		changed = []string{"no setting changes"}
	}
	return append(changed, "unchanged: "+strings.Join(same, "; "))
}

// printLines prints lines indented by a prefix.
func (x *device) printLines(prefix string, lines []string) {
	for _, l := range lines {
		fmt.Fprintf(x.e.stdout, "%s%s\n", prefix, oneLine(l))
	}
}
