package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Fork inspection and acceptance of a resolution (03 FR-4, FR-5, 05 §5, OI-40): 'symbolon fork' compares the
// account log the server serves with the copy of this device's own branch in the client state (07 CS-13) and shows
// both entries at the first differing seq with their signers; 'symbolon fork accept' moves the device to the
// served branch only when the user agrees after that comparison and the branch resolves the fork under FR-5. The
// device never switches on its own.

const forkUsage = "fork [show | accept]"

func cmdFork(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "fork", "[show | accept]")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageErr(forkUsage)
	}
	sub := "show"
	if len(pos) == 1 {
		sub = pos[0]
	}
	switch sub {
	case "show":
		return forkShow(ctx, e)
	case "accept":
		return forkAccept(ctx, e)
	}
	return usageErr(forkUsage)
}

// forkShow shows the fork, or syncs the account log when there is none.
func forkShow(ctx context.Context, e *env) error {
	x, err := openOwn(ctx, e)
	if err != nil {
		return err
	}
	var shown sync.Fork
	err = x.eng.AcceptResolution(ctx, x.d, func(f sync.Fork) bool { shown = f; return false })
	if errors.Is(err, sync.ErrInvalid) {
		return x.noFork(ctx)
	}
	if !errors.Is(err, sync.ErrDeclined) {
		return err
	}
	x.printFork(shown)
	fmt.Fprintln(e.stdout, "Writes are stopped on this device (FR-4). Compare both entries with your other devices. "+
		"When the server's branch carries a resolution written with a recovery code (05 §5), 'symbolon fork accept' "+
		"checks it (03 FR-5) and asks before it switches.")
	return nil
}

// noFork syncs the account log of a device whose copy the served log continues (a rollback is still an error).
func (x *device) noFork(ctx context.Context) error {
	if _, err := x.eng.SyncAccount(ctx); err != nil {
		return err
	}
	if err := x.save(); err != nil {
		return err
	}
	fmt.Fprintf(x.e.stdout, "No fork: the server's account log continues this device's branch (%d entries).\n",
		x.d.Log().Len())
	for _, s := range x.eng.State().Switches {
		fmt.Fprintf(x.e.stdout, "Earlier switch: abandoned entry %d, resolved by entry %d (%s).\n", s.Abandoned.Seq,
			s.Resolve.Seq, unix(s.At))
	}
	return nil
}

// forkAccept moves the device to the served branch after the user compared both entries (FR-5).
func forkAccept(ctx context.Context, e *env) error {
	x, err := openOwn(ctx, e)
	if err != nil {
		return err
	}
	var serr error
	err = x.eng.AcceptResolution(ctx, x.d, func(f sync.Fork) bool {
		x.printFork(f)
		if !yes(e, "Switch this device to the server's branch? Entries of this device's branch after the fork are "+
			"dropped; the switch is checked against this device's branch (03 FR-5). [y/N] ") {
			return false
		}
		serr = x.saveDistrust()
		return serr == nil
	})
	if serr != nil {
		return serr
	}
	if errors.Is(err, sync.ErrInvalid) {
		return cliError("no fork: the server's account log does not diverge from this device's branch")
	}
	if errors.Is(err, logs.ErrFork) {
		return fmt.Errorf("%w; the server's branch does not resolve this fork (03 FR-5); this device keeps its "+
			"branch and stays stopped", err)
	}
	if err != nil {
		return err
	}
	if err := x.save(); err != nil {
		return err
	}
	if err := x.eng.AcknowledgeSwitch(ctx); err != nil {
		// TL-7a: only an alarm the fork explains is reset; anything else stays for 'symbolon transparency'.
		fmtNotice(e, "transparency log after the switch: "+describe(err))
	}
	sw := x.eng.State().Switches
	last := sw[len(sw)-1]
	fmt.Fprintf(e.stdout, "Switched to the server's branch: entry %d of this device's branch is abandoned, the "+
		"resolution is entry %d. %d removed authorities stay distrusted on this device.\n", last.Abandoned.Seq,
		last.Resolve.Seq, len(x.d.Saved().Distrust))
	err = x.refresh(ctx)
	x.printDrops()
	if err != nil {
		// A vault or org log whose abandoned entries are not only this device's own re-anchorings stays stopped
		// (03 FR-9); an admin resolves it ('symbolon vault fork', 'symbolon org fork', 05 §5.1).
		return fmt.Errorf("the account log switched, but syncing the vaults failed (a vault or org log forks as "+
			"well, 03 FR-6; see 'symbolon vault fork' and 'symbolon org fork'): %w", err)
	}
	return nil
}

// printDrops reports the own entries of the abandoned branch that the syncs after the switch dropped (03 FR-9).
func (x *device) printDrops() {
	for _, d := range x.eng.Dropped() {
		fmt.Fprintf(x.e.stdout, "Dropped %s of this device's abandoned branch from the log of %s %s (from entry %d).\n",
			plural(d.Entries, "entry", "entries"), d.Log.Kind, shortID(d.Log.ID), d.From)
	}
}

// printFork shows both entries at the fork point with their signers (FR-4).
func (x *device) printFork(f sync.Fork) {
	fmt.Fprintf(x.e.stdout, "SECURITY: the account log forked at entry %d (03 FR-4).\n", f.Seq)
	fmt.Fprintf(x.e.stdout, "  this device's branch: %-18s signed by %s\n", f.Own.Type, x.signerNames(f.OwnSigners))
	fmt.Fprintf(x.e.stdout, "  the server's branch:  %-18s signed by %s\n", f.Served.Type, x.signerNames(f.ServedSigners))
}

// signerNames names the authorities of this device's branch that signed an entry (the engine validated the served
// branch before it showed it, so its signers are authorities of the common prefix).
func (x *device) signerNames(ids []logs.ID) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		a, _ := x.d.Log().Authority(id) // Fork names authorities of this device's branch
		names = append(names, fmt.Sprintf("%s %q (%s)", a.Kind, x.authorityName(a), shortID(id)))
	}
	return strings.Join(names, ", ")
}

// saveDistrust stores, before the switch, that every authority removed on this device's branch stays distrusted
// (FR-5, 07 CS-11): Device.AcceptResolution adds exactly these kids, and a crash after the engine stored the switch
// but before the device record must not lose them. Should the switch fail afterwards, the device keeps them
// distrusted on its own branch, where they are removed anyway.
func (x *device) saveDistrust() error {
	s := x.d.Saved()
	s.Distrust = mergeKids(s.Distrust, x.d.Log().RemovedKids())
	x.f.Saved = sealSaved(x.kek, x.f.Authority, s.Encode())
	return x.h.saveDevice(x.f)
}

// mergeKids returns the union of two kid lists, sorted and without duplicates (07 CS-11).
func mergeKids(a, b []crypto.Kid) []crypto.Kid {
	out := slices.Concat(a, b)
	slices.SortFunc(out, func(p, q crypto.Kid) int { return bytes.Compare(p[:], q[:]) })
	return slices.Compact(out)
}

// plural returns "n word" with the singular for n = 1.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
