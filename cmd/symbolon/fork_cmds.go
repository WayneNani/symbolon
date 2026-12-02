package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// Fork inspection and acceptance of a resolution (03 FR-4, FR-5, 05 §5, OI-40): 'symbolon fork' compares the
// account log the server serves with the copy of this device's own branch in the client state (07 CS-13) and shows
// both entries at the first differing seq with their signers; 'symbolon fork accept' moves the device to the
// served branch only when the user agrees after that comparison and the branch resolves the fork under FR-5. The
// device never switches on its own.

const forkUsage = "fork [show | accept | resolve [--abandoned FILE] | export --out FILE]"

func cmdFork(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "fork", "[show | accept | resolve [--abandoned FILE] | export --out FILE]")
	abandoned := fs.String("abandoned", "", "resolve: the abandoned branch another device wrote with 'fork export'")
	out := fs.String("out", "", "export: file for this device's branch (created, never overwritten)")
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
	if *abandoned != "" && sub != "resolve" || *out != "" && sub != "export" {
		return usageErr(forkUsage)
	}
	switch sub {
	case "show":
		return forkShow(ctx, e)
	case "accept":
		return forkAccept(ctx, e)
	case "resolve":
		return forkResolve(ctx, e, *abandoned)
	case "export":
		return forkExport(ctx, e, *out)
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

// forkExport writes this device's branch of the account log (its acknowledged copy, 07 CS-13) to a new file, for a
// device on the served branch that resolves the fork (05 §5, 'fork resolve --abandoned'). The entries are the
// account log as the server stored it on this branch: signed, without secrets.
func forkExport(ctx context.Context, e *env, out string) error {
	if out == "" {
		return usageErr("fork export --out FILE")
	}
	x, err := openOwn(ctx, e)
	if err != nil {
		return err
	}
	entries := make([][]byte, 0, x.d.Log().Len())
	for _, en := range x.d.Log().Entries() {
		entries = append(entries, en.Encode())
	}
	b, err := cbor.Marshal(entries)
	invariant(err) // a list of byte strings always encodes
	if err := writeNew(out, b); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Wrote this device's branch (%s) to %s.\n", plural(len(entries), "entry", "entries"), out)
	return nil
}

// readBranch reads an account-log branch written by 'fork export'.
func readBranch(path string) ([]*logs.Entry, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file the user names
	if err != nil {
		return nil, err
	}
	var raw [][]byte
	if err := cbor.Unmarshal(b, &raw); err != nil {
		return nil, cliError("the file is not a branch written by 'symbolon fork export'")
	}
	return decodeEntries(raw)
}

// forkResolve resolves an account-log fork with a recovery code (05 §5 steps 2–4, OI-66). The branch the server
// serves is kept (the only one the server can continue). On a device that stopped on the abandoned branch the
// abandoned branch is its own copy and the device switches; a device on the served branch resolves a fork another
// device reported and needs that device's branch (--abandoned, from 'fork export'). The client shows both entries
// at the fork point, asks for each authority that signed entries of the abandoned branch whether to remove it,
// asks for a recovery code active on the kept branch and at the fork point (AL-9), and uploads the resolution with
// the rotation (reason "fork"); removals of the abandoned branch are carried over (F3).
func forkResolve(ctx context.Context, e *env, file string) error {
	var branch []*logs.Entry
	if file != "" {
		var err error
		if branch, err = readBranch(file); err != nil {
			return err
		}
	}
	// With another device's branch this device stands on the served branch: it opens as for any command (synced,
	// vault keys and shared vaults loaded for the re-anchoring); otherwise on the copy of its own branch.
	open := openOwn
	if branch != nil {
		open = openDevice
	}
	x, err := open(ctx, e)
	if err != nil {
		return err
	}
	if x.d.Status() != account.StatusConfirmed {
		return x.writable()
	}
	r, err := x.eng.PrepareResolution(ctx, x.d, branch)
	if errors.Is(err, sync.ErrInvalid) {
		return cliError("no fork to resolve: the server's account log continues this device's branch (and the " +
			"branch given with --abandoned, if any); for a fork another device reported, pass its branch with " +
			"--abandoned (written there by 'symbolon fork export')")
	}
	if err != nil {
		return err
	}
	keep, _ := logs.ReplayAccount(x.d.Log().Account(), r.Keep) // validated by PrepareResolution
	x.printResolution(r, keep)
	var remove []logs.ID
	for _, id := range r.Remove {
		if yes(e, fmt.Sprintf("Remove %s, which signed entries of the abandoned branch? [y/N] ", x.nameIn(keep, id))) {
			remove = append(remove, id)
		}
	}
	if !yes(e, "Keep the server's branch and resolve the fork with a recovery code? [y/N] ") {
		return sync.ErrDeclined
	}
	code, err := e.secret("Recovery code: ")
	if err != nil {
		return err
	}
	if r.Switch {
		if err := x.saveDistrust(); err != nil {
			return err
		}
	}
	out, err := x.d.ResolveFork(r.Params(code, remove))
	if err != nil {
		return err
	}
	var removed []logs.ID
	for _, a := range x.d.Log().Authorities() {
		if a.Removed && a.RemovedAt >= uint64(len(r.Keep)) {
			removed = append(removed, a.ID)
		}
	}
	if err := x.layer().ResolveUpload(ctx, r, out, removed...); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Resolved the fork at entry %d: kept the server's branch, removed %s and rotated the "+
		"account keys (epoch %d).\n", r.Seq, plural(len(removed), "authority", "authorities"), x.d.AKEpoch())
	if !r.Switch {
		fmt.Fprintln(e.stdout, "Devices on the abandoned branch switch with 'symbolon fork accept'.")
	}
	// The resolution rotated the account: re-anchor every vault and org log (AN-2). The syncs on the way drop this
	// device's own entries of the abandoned branch (03 FR-9).
	err = x.afterResolution(ctx, r.Switch)
	x.printDrops()
	if err != nil {
		return fmt.Errorf("the fork is resolved, but re-anchoring the vaults failed (a vault or org log forks as "+
			"well, 03 FR-6; see 'symbolon vault fork' and 'symbolon org fork'): %w", err)
	}
	return nil
}

// afterResolution re-anchors after the resolution's rotation (AN-2). A device that switched was opened on its own
// copy: it loads the personal vault's keys and heads first (the switch dropped its head state, FR-10) and the vaults
// shared with the account. Heads that reached the server after PrepareResolution validated the kept branch are not
// anchored by this device (05 §5, 03 AN-2: possible forgeries by a removed authority); the personal vault then waits
// for a write of a device that stayed on the kept branch, and this device says so.
func (x *device) afterResolution(ctx context.Context, switched bool) error {
	if switched {
		switch err := x.layer().SyncVault(ctx, x.personal()); {
		case errors.Is(err, logs.ErrAnchorPending):
			fmtNotice(x.e, "the personal vault has heads that reached the server after this device checked the "+
				"server's branch; this device does not anchor them (03 AN-2: they may be forgeries by a removed "+
				"authority) and writes there once a device that stayed on the server's branch has written")
		case err != nil:
			return err
		}
		if err := x.refreshShared(ctx); err != nil {
			return err
		}
	}
	return x.reanchor(ctx)
}

// printResolution shows both entries at the fork point with their signers, named on the kept branch (FR-4).
func (x *device) printResolution(r sync.Resolution, keep *logs.AccountLog) {
	fmt.Fprintf(x.e.stdout, "SECURITY: the account log forked at entry %d (03 FR-4).\n", r.Seq)
	label := "another device's branch"
	if r.Switch {
		label = "this device's branch"
	}
	fmt.Fprintf(x.e.stdout, "  abandoned (%s): %-18s signed by %s\n", label, r.Own.Type, x.namesIn(keep, r.OwnSigners))
	fmt.Fprintf(x.e.stdout, "  kept (the server's branch): %-18s signed by %s\n", r.Served.Type,
		x.namesIn(keep, r.ServedSigners))
}

// namesIn names authorities of l.
func (x *device) namesIn(l *logs.AccountLog, ids []logs.ID) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, x.nameIn(l, id))
	}
	return strings.Join(names, ", ")
}

// nameIn names an authority of l with its kind and name, or by its id when l does not know it.
func (x *device) nameIn(l *logs.AccountLog, id logs.ID) string {
	a, ok := l.Authority(id)
	if !ok {
		return "authority " + shortID(id)
	}
	return fmt.Sprintf("%s %q (%s)", a.Kind, x.authorityName(a), shortID(id))
}
