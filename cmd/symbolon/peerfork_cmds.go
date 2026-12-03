package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Forks of a contact's account log (03 FR-12, OI-189): 'symbolon contact fork <name>' compares the log the server
// serves for a pinned account with this device's copy of the pinned branch (07 CS-16) and shows both entries at the
// first differing seq, the heads, the resolution if the server's branch carries one that holds against the pinned
// branch (03 FR-5), and the safety number; 'accept' moves the pin after the user asked the contact out of band. The
// pin never moves on its own.

// contactFork runs 'contact fork <name> [show | accept]'.
func (x *device) contactFork(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageErr("%s", contactUsage)
	}
	if len(args) > 2 {
		return usageErr("%s", contactUsage)
	}
	sub := "show"
	if len(args) == 2 {
		sub = args[1]
	}
	switch sub {
	case "show":
		return x.contactForkShow(ctx, args[0])
	case "accept":
		return x.contactForkAccept(ctx, args[0])
	}
	return usageErr("%s", contactUsage)
}

// contactForkShow shows the fork of a contact's log, or reports that the served log continues the pin.
func (x *device) contactForkShow(ctx context.Context, name string) error {
	id, err := x.resolveAccount(ctx, name)
	if err != nil {
		return err
	}
	f, err := x.eng.PeerForkOf(ctx, id)
	if errors.Is(err, sync.ErrInvalid) {
		fmt.Fprintf(x.e.stdout, "No fork: the server's log of %s continues this device's pin.\n", name)
		x.printPeerSwitches(id)
		return nil
	}
	if err != nil {
		return x.explainPeerFork(ctx, id, name, err)
	}
	x.printPeerFork(f, name)
	if !f.Resolved() {
		fmt.Fprintf(x.e.stdout, "The server's branch does not resolve the fork (03 FR-12): this device keeps the pin "+
			"of %s stopped and shares nothing with %s.\n", name, name)
		return nil
	}
	fmt.Fprintf(x.e.stdout, "Ask %s in person or by a call whether they resolved a fork of their account ('symbolon "+
		"fork' shows it on their device). Only then run 'symbolon contact fork %s accept'.\n", name, name)
	return nil
}

// contactForkAccept moves the pin of a contact to the server's branch after the user saw the fork and the
// resolution and confirmed (03 FR-12), and acknowledges the switch in the transparency view (20 TL-7a).
func (x *device) contactForkAccept(ctx context.Context, name string) error {
	id, err := x.resolveAccount(ctx, name)
	if err != nil {
		return err
	}
	err = x.layer().AcceptPeerResolution(ctx, id, func(f sync.PeerFork) bool {
		x.printPeerFork(f, name)
		return yes(x.e, "Did "+name+" confirm in person or by a call that they resolved a fork of their account? "+
			"Move the pin to the server's branch (checked against this device's pinned branch, 03 FR-12)? [y/N] ")
	})
	if errors.Is(err, sync.ErrInvalid) {
		return cliError("no fork: the server's log of " + name + " continues this device's pin")
	}
	if errors.Is(err, logs.ErrFork) {
		return fmt.Errorf("%w; the server's branch does not resolve this fork (03 FR-12); the pin of %s stays "+
			"stopped", err, name)
	}
	if err != nil {
		return x.explainPeerFork(ctx, id, name, err)
	}
	p, _ := x.eng.Pin(id)
	fmt.Fprintf(x.e.stdout, "Moved the pin of %s to the server's branch (entry %d, pin %s).\n", name, p.Seen.Seq,
		p.State)
	return nil
}

// explainPeerFork adds what to do to the errors of the contact fork commands.
func (x *device) explainPeerFork(ctx context.Context, id logs.ID, name string, err error) error {
	if errors.Is(err, crypto.ErrKeyChanged) {
		return x.keyChange(ctx, id, err)
	}
	if errors.Is(err, sync.ErrNoCopy) {
		return fmt.Errorf("%w: this device keeps no copy of the log of %s that reaches the fork (07 CS-16); only "+
			"after comparing the safety number with %s: symbolon contact verify --accept-change %s <safety number> "+
			"(03 FR-12)", err, name, name, name)
	}
	return err
}

// printPeerSwitches lists the earlier moves of a contact's pin.
func (x *device) printPeerSwitches(id logs.ID) {
	log := logs.LogID{Kind: logs.KindAccount, ID: id}
	for _, s := range x.eng.State().Switches {
		if s.Log == nil {
			continue
		}
		if *s.Log != log {
			continue
		}
		fmt.Fprintf(x.e.stdout, "Earlier switch: abandoned entry %d, resolved by entry %d %s (%s).\n",
			s.Abandoned.Seq, s.Resolve.Seq, s.Resolve.Hash.String()[:16], unix(s.At))
	}
}

// printPeerFork shows the fork of a contact's log: both entries with the authorities that signed them (short ids:
// the names of another account's authorities are not readable), the heads, the resolution and the safety number.
func (x *device) printPeerFork(f sync.PeerFork, name string) {
	out := x.e.stdout
	fmt.Fprintf(out, "SECURITY: the account log of %s forked at entry %d (03 FR-12).\n", name, f.Seq)
	fmt.Fprintf(out, "  this device's pin:   %-18s signed by %s\n", f.Own.Type, shortIDs(f.OwnSigners))
	if f.Served == nil {
		fmt.Fprintln(out, "  the server's branch: ends before this entry")
	} else {
		fmt.Fprintf(out, "  the server's branch: %-18s signed by %s\n", f.Served.Type, shortIDs(f.ServedSigners))
	}
	fmt.Fprintf(out, "  heads: this device %d %s, the server %d %s\n", f.OwnHead.Seq, f.OwnHead.Hash.String()[:16],
		f.ServedHead.Seq, f.ServedHead.Hash.String()[:16])
	if f.Resolved() {
		fmt.Fprintf(out, "  resolution: entry %d %s, signed by recovery authority %s\n", f.Resolve.Seq,
			f.Resolve.Hash.String()[:16], shortIDs(f.ResolveSigners))
	} else {
		fmt.Fprintln(out, "  resolution: none that holds against this device's pin")
	}
	fmt.Fprintf(out, "  safety number: %s\n", f.SafetyNumber)
}

// shortIDs joins the short forms of ids.
func shortIDs(ids []logs.ID) string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, shortID(id))
	}
	return strings.Join(out, ", ")
}
