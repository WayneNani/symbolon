package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Fork inspection and resolution of vault and org logs (03 FR-6…FR-10, 05 §5.1, OI-16): 'symbolon vault fork
// <vault>' and 'symbolon org fork <org>' compare the log the server serves with the copy of this device's branch in
// the client state (07 CS-16) and show both entries at the first differing seq, the heads of both branches and the
// rights the device's branch changed; 'accept' moves the device to the server's branch when it carries a
// resolution that 03 FR-8 allows and the user agrees; 'resolve' lets an admin whose device stopped on the
// abandoned branch append the resolution to the server's branch (FR-7). The device never switches on its own.

const logForkUsage = "fork <name> [show | accept | resolve]"

// cmdLogFork runs 'vault fork' and 'org fork'.
func cmdLogFork(ctx context.Context, e *env, kind logs.Kind, args []string) error {
	use := string(kind) + " " + logForkUsage
	fs := flags(e, string(kind)+" fork", "<name> [show | accept | resolve]")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usageErr("%s", use)
	}
	if len(pos) > 2 {
		return usageErr("%s", use)
	}
	sub := "show"
	if len(pos) == 2 {
		sub = pos[1]
	}
	if !oneOfStr(sub, "show", "accept", "resolve") {
		return usageErr("%s", use)
	}
	x, err := openOwn(ctx, e)
	if err != nil {
		return err
	}
	if _, err := x.eng.SyncAccount(ctx); err != nil {
		return fmt.Errorf("%w; the account log comes first ('symbolon fork')", err)
	}
	if err := x.eng.LoadIdentity(ctx, x.d); err != nil {
		return err
	}
	id, err := x.forkLogID(ctx, kind, pos[0])
	if err != nil {
		return err
	}
	switch sub {
	case "show":
		return x.logForkShow(ctx, id, pos[0])
	case "accept":
		return x.logForkAccept(ctx, id, pos[0])
	}
	return x.logForkResolve(ctx, id, pos[0])
}

func oneOfStr(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// forkLogID returns the id of a vault or org log by an id prefix of at least 8 hex digits among the logs this
// device holds a mark for, "personal" for the personal vault, or a name of the own directory (read from the
// personal vault, which is synced for it).
func (x *device) forkLogID(ctx context.Context, kind logs.Kind, name string) (logs.LogID, error) {
	if kind == logs.KindVault {
		if name == personalArg {
			return logs.LogID{Kind: kind, ID: x.personal()}, nil
		}
	}
	var found []logs.ID
	if len(name) >= 8 {
		for _, id := range marked(x.eng.State(), kind) {
			if strings.HasPrefix(id.String(), name) {
				found = append(found, id)
			}
		}
	}
	if len(found) == 1 {
		return logs.LogID{Kind: kind, ID: found[0]}, nil
	}
	if len(found) > 1 {
		return logs.LogID{}, usageErr("%q names several logs; use more of the id", name)
	}
	if _, err := x.eng.LoadKeyring(ctx, x.d); err != nil {
		return logs.LogID{}, fmt.Errorf("%w; name the log by its id", err)
	}
	if _, err := x.eng.SyncVault(ctx, x.personal()); err != nil {
		return logs.LogID{}, fmt.Errorf("%w; name the log by its id", err)
	}
	resolve := x.resolveVault
	if kind == logs.KindOrg {
		resolve = x.resolveOrg
	}
	id, err := resolve(name)
	return logs.LogID{Kind: kind, ID: id}, err
}

// marked returns the ids of the vault or org logs the state holds a mark for.
func marked(st *sync.ClientState, kind logs.Kind) []logs.ID {
	list := st.Logs.Vaults
	if kind == logs.KindOrg {
		list = st.Logs.Orgs
	}
	out := make([]logs.ID, 0, len(list))
	for _, h := range list {
		out = append(out, h.ID)
	}
	return out
}

// logForkShow shows the fork of a log (FR-6), or reports that the served log continues the device's copy.
func (x *device) logForkShow(ctx context.Context, id logs.LogID, name string) error {
	f, err := x.eng.LogForkOf(ctx, id)
	if errors.Is(err, sync.ErrInvalid) {
		fmt.Fprintf(x.e.stdout, "No fork: the server's log of %s %s continues this device's copy.\n", id.Kind, name)
		x.printLogSwitches(id)
		return nil
	}
	if err != nil {
		return x.explainLogFork(err)
	}
	x.printLogFork(f, name)
	fmt.Fprintf(x.e.stdout, "This device stopped using the log (03 FR-6). Compare the heads with the other members. "+
		"When the server's branch carries a resolution (05 §5.1), 'symbolon %s fork %s accept' checks it (03 FR-8) "+
		"and asks before it switches; an admin whose device is on this branch can resolve the fork with "+
		"'symbolon %s fork %s resolve'.\n", id.Kind, name, id.Kind, name)
	return nil
}

// explainLogFork adds what to do to the errors of the fork commands.
func (x *device) explainLogFork(err error) error {
	if errors.Is(err, sync.ErrNoCopy) {
		return fmt.Errorf("%w: this device keeps no copy of the log that reaches the fork (07 CS-16); the admins "+
			"create a new vault or org and grant again", err)
	}
	return err
}

// printLogSwitches lists the earlier switches of a log.
func (x *device) printLogSwitches(id logs.LogID) {
	for _, s := range x.eng.State().Switches {
		if s.Log == nil {
			continue
		}
		if *s.Log != id {
			continue
		}
		fmt.Fprintf(x.e.stdout, "Earlier switch: abandoned entry %d, resolved by entry %d (%s).\n", s.Abandoned.Seq,
			s.Resolve.Seq, unix(s.At))
	}
}

// printLogFork shows both entries at the fork point with their signers, every entry of the device's branch that
// the server's branch lacks, the heads and the changed rights and restrictions (FR-8).
func (x *device) printLogFork(f sync.LogFork, name string) {
	out := x.e.stdout
	fmt.Fprintf(out, "SECURITY: the log of %s %s forked at entry %d (03 FR-6).\n", f.Log.Kind, name, f.Seq)
	fmt.Fprintf(out, "  this device's branch: %-14s signed by %s\n", f.Own.Type, x.entrySigners(f.Own))
	if f.Served == nil {
		fmt.Fprintln(out, "  the server's branch:  ends before this entry")
	} else {
		fmt.Fprintf(out, "  the server's branch:  %-14s signed by %s\n", f.Served.Type, x.entrySigners(f.Served))
	}
	fmt.Fprintf(out, "  heads: this device %d %s, the server %d %s\n", f.OwnHead.Seq, f.OwnHead.Hash.String()[:16],
		f.ServedHead.Seq, f.ServedHead.Hash.String()[:16])
	fmt.Fprintf(out, "  entries only on this device's branch (%d):\n", len(f.Abandoned))
	for _, en := range f.Abandoned {
		fmt.Fprintf(out, "    %d %-14s signed by %s\n", en.Seq, en.Type, x.entrySigners(en))
	}
	for _, id := range f.Reduced {
		fmt.Fprintf(out, "  this device's branch reduced the rights of %s\n", x.personName(id))
	}
	for _, id := range f.Ended {
		fmt.Fprintf(out, "  this device's branch ended the break-glass setup of %s\n", x.personName(id))
	}
	if f.Threshold > 0 {
		fmt.Fprintf(out, "  this device's branch raised the quorum threshold to %d\n", f.Threshold)
	}
	for _, en := range f.Underquorum {
		fmt.Fprintf(out, "  the server's branch: entry %d %s is signed by %s, fewer owners or admins than %d\n",
			en.Seq, en.Type, x.entrySigners(en), f.Threshold)
	}
	if len(f.Policy) > 0 {
		fmt.Fprintf(out, "  this device's branch tightened the org policy: %s\n", strings.Join(f.Policy, ", "))
	}
	for _, g := range f.Groups {
		fmt.Fprintf(out, "  this device's branch removed from group %s: %s\n", shortID(g.Group), x.groupLoss(g))
	}
	for _, id := range f.OnlyOwn {
		fmt.Fprintf(out, "  only this device's branch gave rights to %s\n", x.personName(id))
	}
	x.printForkHeads(f)
}

// printForkHeads shows what the choice of the server's branch makes valid although this device's branch, or a rotation of
// the own account, had ruled it out (04 HD-11, 03 AN-2).
func (x *device) printForkHeads(f sync.LogFork) {
	out := x.e.stdout
	heads := func(hs []sync.ForkHead) {
		for _, h := range hs {
			fmt.Fprintf(out, "    change %d (%s) by %s\n", h.Seq, h.Hash.String()[:8], x.personName(h.Account))
		}
	}
	if len(f.Readmitted) > 0 {
		fmt.Fprintln(out, "  item changes that a removal on this device's branch ruled out and that become valid again:")
		heads(f.Readmitted)
	}
	if len(f.Stale) > 0 {
		fmt.Fprintln(out, "  SECURITY: entries of the server's branch signed with a replaced identity of your own account. A "+
			"device that you removed may have forged them; choosing the server's branch makes them valid:")
		for _, r := range f.Stale {
			fmt.Fprintf(out, "    entry %d (%s)\n", r.Seq, r.Hash.String()[:8])
		}
	}
	if len(f.StaleHeads) > 0 {
		fmt.Fprintln(out, "  SECURITY: item changes signed with a replaced identity of your own account. A device that you "+
			"removed may have forged them. They are not used, and the vault waits until another admin removes your account:")
		heads(f.StaleHeads)
	}
	if f.HeadsErr != nil {
		fmt.Fprintf(out, "  SECURITY: the item changes that the server serves do not pass the check (%v). Changes may be "+
			"missing from the lists above.\n", f.HeadsErr)
	}
}

// forkAsked returns the question of a fork command: it shows the whole fork and asks. The core asks again when the
// server's branch or its item changes grew since; the user is told so.
func (x *device) forkAsked(name, question string, more func(f sync.LogFork)) func(sync.LogFork) bool {
	again := false
	return func(f sync.LogFork) bool {
		if again {
			fmt.Fprintln(x.e.stdout, "\nSomething was added while you decided, so your answer does not count. Look at it again:")
		}
		again = true
		x.printLogFork(f, name)
		more(f)
		return yes(x.e, question)
	}
}

// groupLoss names the members and managers removed from a group.
func (x *device) groupLoss(g logs.GroupReduction) string {
	var parts []string
	for _, id := range g.Members {
		parts = append(parts, x.personName(id)+" (member)")
	}
	for _, id := range g.Managers {
		parts = append(parts, x.personName(id)+" (manager)")
	}
	return strings.Join(parts, ", ")
}

// printCarry shows what a resolution carries over to the server's branch (FR-7).
func (x *device) printCarry(c logs.CarryOver) {
	out := x.e.stdout
	for _, r := range c.Roles {
		role := r.Role
		if role == "" {
			role = "no role"
		}
		fmt.Fprintf(out, "  carried over to the server's branch: %s gets %s\n", x.personName(r.Account), role)
	}
	for _, id := range c.Ended {
		fmt.Fprintf(out, "  carried over to the server's branch: the break-glass setup of %s ends\n",
			x.personName(id))
	}
	for _, g := range c.Groups {
		fmt.Fprintf(out, "  carried over to the server's branch: group %s keeps the members %s and the managers %s\n",
			shortID(g.Group), x.personNames(g.Members), x.personNames(g.Managers))
	}
	if c.Threshold > 0 {
		fmt.Fprintf(out, "  carried over to the server's branch: quorum threshold %d\n", c.Threshold)
	}
	if c.Policy != nil {
		fmt.Fprintln(out, "  carried over to the server's branch: the tightened org policy:")
		x.printLines("    ", changeLines(c.Settings))
	}
}

// entrySigners names the accounts that signed a log entry.
func (x *device) entrySigners(en *logs.Entry) string {
	names := make([]string, 0, len(en.Signers))
	for _, s := range en.Signers {
		names = append(names, x.personName(s.Account))
	}
	return strings.Join(names, ", ")
}

// logForkAccept moves the log to the server's branch after the user compared both entries (FR-8), then loads the
// keys and syncs it again.
func (x *device) logForkAccept(ctx context.Context, id logs.LogID, name string) error {
	err := x.eng.AcceptLogResolution(ctx, id, x.forkAsked(name, "Switch this log to the server's branch? Entries of "+
		"this device's branch after the fork are dropped; the switch is checked against this device's branch (03 FR-8). "+
		"[y/N] ", func(sync.LogFork) {}))
	if errors.Is(err, sync.ErrConflict) {
		return fmt.Errorf("%w; the server's log went on while you decided. Nothing was changed: run the command again and "+
			"look at the fork once more", err)
	}
	if errors.Is(err, sync.ErrInvalid) {
		return cliError("no fork: the server's log does not diverge from this device's copy")
	}
	if errors.Is(err, logs.ErrFork) {
		return fmt.Errorf("%w; the server's branch does not resolve this fork (03 FR-8); this device keeps its "+
			"branch and stays stopped", err)
	}
	if err != nil {
		return x.explainLogFork(err)
	}
	sw := x.eng.State().Switches
	last := sw[len(sw)-1]
	fmt.Fprintf(x.e.stdout, "Switched the log of %s %s to the server's branch: entry %d of this device's branch is "+
		"abandoned, the resolution is entry %d.\n", id.Kind, name, last.Abandoned.Seq, last.Resolve.Seq)
	return x.syncSwitched(ctx, id)
}

// syncSwitched loads the keys of a switched vault, syncs it and completes what the switch left open (settleVault: the
// closing head after the resolution, 04 HD-10), or syncs a switched org log.
func (x *device) syncSwitched(ctx context.Context, id logs.LogID) error {
	if id.Kind == logs.KindOrg {
		_, err := x.eng.SyncOrg(ctx, id.ID)
		return err
	}
	if _, err := x.eng.LoadVaultKeys(ctx, x.d, id.ID); err != nil {
		return err
	}
	if _, err := x.eng.SyncVault(ctx, id.ID); err != nil {
		return err
	}
	x.settleVault(ctx, "vault "+shortID(id.ID), id.ID)
	return nil
}

// logForkResolve appends a resolution of the fork to the server's branch on the device of an admin that stopped on
// the abandoned branch (FR-7, 05 §5.1 steps 2–3), after the user confirmed the fork and the carry-over.
func (x *device) logForkResolve(ctx context.Context, id logs.LogID, name string) error {
	if err := x.writable(); err != nil {
		return err
	}
	var policy bool
	x.ask()
	q, err := x.eng.ResolveLogFork(ctx, x.d, id, x.forkAsked(name, "Keep the server's branch and abandon this device's "+
		"branch from the fork on? The resolution is signed by this account and checked against this device's branch (03 "+
		"FR-7, FR-8). [y/N] ", func(f sync.LogFork) {
		x.printCarry(f.Carry)
		policy = f.Carry.Policy != nil
	}))
	if errors.Is(err, sync.ErrBrokenHeads) { // it may match the errors below as well
		return err
	}
	if errors.Is(err, sync.ErrInvalid) {
		return cliError("no fork: the server's log does not diverge from this device's copy")
	}
	if errors.Is(err, logs.ErrFork) {
		return fmt.Errorf("%w; this account cannot resolve the fork: it must be an admin on both branches "+
			"(03 FR-8)", err)
	}
	if err != nil {
		return x.explainLogFork(err)
	}
	if !q.Appended {
		fmt.Fprintf(x.e.stdout, "Proposed the resolution (%s, %d of %d approvals); the restrictions of this device's "+
			"branch follow as separate changes. This device switches with 'symbolon %s fork %s accept' once they "+
			"are appended.\n", shortID(q.Proposal), q.Approvals, q.Threshold, id.Kind, name)
		return nil
	}
	fmt.Fprintf(x.e.stdout, "Resolved the fork of %s %s: the server's branch carries the resolution, this device "+
		"switched to it. Members on the abandoned branch run 'symbolon %s fork %s accept'.\n", id.Kind, name,
		id.Kind, name)
	if err := x.syncSwitched(ctx, id); err != nil {
		return err
	}
	if policy {
		x.idpFollowup(ctx, id.ID) // the carried policy may add, change or remove idp (24 IP-15)
	}
	return nil
}
