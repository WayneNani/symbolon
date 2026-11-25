package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/sync"
)

// Transparency log (spec/20): every run brings the view up to date after the account and vault sync (TL-3…TL-6);
// 'symbolon transparency' shows it, verifies the own log, configures witnesses and acknowledges an alarm.

const transparencyUsage = "transparency status | verify | accept | witnesses [--threshold K] [KID...]"

// transparency syncs the tree on every run. An alarm or a failure is reported, not fatal: reading stays possible,
// and the key gate refuses to send key material while an alarm is set (TL-8).
func (x *device) transparency(ctx context.Context) {
	x.scanned = true
	_, err := x.eng.SyncTransparency(ctx)
	if errors.Is(err, sync.ErrTransparency) {
		fmtNotice(x.e, "TRANSPARENCY ALARM: "+describe(err)+"; no key material is sent to other accounts until "+
			"you check it ('symbolon transparency status') and acknowledge it ('symbolon transparency accept')")
		return
	}
	if err != nil {
		fmtNotice(x.e, "transparency log: "+describe(err))
	}
}

// rescan syncs the transparency log unless the refresh of this command did (TL-3b: status and verify always scan).
func (x *device) rescan(ctx context.Context) {
	if !x.scanned {
		x.transparency(ctx)
	}
}

func cmdTransparency(ctx context.Context, e *env, args []string) error {
	fs := flags(e, "transparency", "status | verify | accept | witnesses [--threshold K] [KID...]")
	threshold := fs.Int("threshold", -1, "witnesses required (witnesses; default: all listed)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usageErr(transparencyUsage)
	}
	switch pos[0] {
	case "status":
		x, err := openDevice(ctx, e)
		if err != nil {
			return err
		}
		x.rescan(ctx)
		x.printTransparency()
		return nil
	case "verify":
		return transparencyVerify(ctx, e)
	case "accept":
		return transparencyAccept(ctx, e)
	case "witnesses":
		return transparencyWitnesses(ctx, e, pos[1:], *threshold)
	}
	return usageErr(transparencyUsage)
}

// printTransparency prints the status of the view (spec/20 §5).
func (x *device) printTransparency() {
	st := x.eng.Transparency()
	out := x.e.stdout
	fmt.Fprintf(out, "Tree size:           %d\n", st.Size)
	if st.Threshold > 0 {
		fmt.Fprintf(out, "Witnessed size:      %d (%d of %d witnesses required)\n", st.Witnessed, st.Threshold,
			len(st.Witnesses))
	} else {
		fmt.Fprintln(out, "Witnesses:           none required")
	}
	for _, w := range st.Witnesses {
		mark := ""
		if w.Stale {
			mark = "  STALE (no co-signature for 24 hours)"
		}
		fmt.Fprintf(out, "  witness %s  size %d%s\n", w.Kid, w.Size, mark)
	}
	if st.OwnStale {
		fmt.Fprintln(out, "Warning: this account's newest entry has not been witnessed for 24 hours (TL-9).")
	}
	for _, c := range st.Conflicts {
		ack := ""
		if c.Acknowledged {
			ack = " (acknowledged)"
		}
		fmt.Fprintf(out, "Conflict: leaf %d, account tag %x…, position %d%s\n", c.Index, c.Tag[:4], c.Seq, ack)
	}
	if st.Alarm != nil {
		fmt.Fprintf(out, "ALARM: %s at tree size %d (other size %d)%s\n", st.Alarm.Kind, st.Alarm.Size, st.Alarm.Other,
			alarmTag(st.Alarm))
		return
	}
	fmt.Fprintln(out, "No alarm.")
}

// alarmTag names the account tag an alarm concerns ("" for one about the tree).
func alarmTag(a *sync.Alarm) string {
	if a.Tag == nil {
		return ""
	}
	return fmt.Sprintf(", account tag %x…", a.Tag[:4])
}

// transparencyVerify checks the own log against the tree (TL-10, CF-7): logged exactly and, with witnesses, under
// fresh co-signatures. It fails when it is not.
func transparencyVerify(ctx context.Context, e *env) error {
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	x.rescan(ctx)
	x.printTransparency()
	if err := x.eng.CheckOwn(); err != nil {
		return fmt.Errorf("this account's log is not confirmed by the transparency log: %w", err)
	}
	fmt.Fprintln(e.stdout, "This account's log is exactly the logged one"+witnessedNote(x.eng.Transparency())+".")
	return nil
}

func witnessedNote(st sync.TransparencyStatus) string {
	if st.Threshold == 0 {
		return " (no witnesses configured: compared with the server's own tree only)"
	}
	return fmt.Sprintf(", covered by %d fresh witness co-signature(s)", st.Threshold)
}

// transparencyAccept acknowledges an alarm after showing it (TL-7).
func transparencyAccept(ctx context.Context, e *env) error {
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	x.printTransparency()
	if x.eng.Transparency().Alarm == nil {
		return nil
	}
	fmt.Fprintln(e.stdout, "Acknowledge only after you found the cause (a server restore from a backup, a fork you")
	fmt.Fprintln(e.stdout, "resolved, safety numbers compared again). The view is dropped and the tree scanned again.")
	if !yes(e, "Acknowledge the alarm? [y/N] ") {
		return sync.ErrDeclined
	}
	if err := x.eng.AcceptTransparency(ctx); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "Acknowledged; no alarm after the new scan.")
	return nil
}

// transparencyWitnesses sets the witnesses this device requires (TL-5): kids of 64 hex digits, the threshold
// (default: all). No kid switches witnesses off.
func transparencyWitnesses(ctx context.Context, e *env, args []string, threshold int) error {
	kids := make([]crypto.Kid, 0, len(args))
	for _, a := range args {
		b, err := hex.DecodeString(a)
		if err != nil {
			return usageErr("witnesses: each witness is a kid of 64 hex digits")
		}
		if len(b) != crypto.KidSize {
			return usageErr("witnesses: each witness is a kid of 64 hex digits")
		}
		kids = append(kids, crypto.Kid(b))
	}
	k := len(kids)
	if threshold >= 0 {
		k = threshold
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	if err := x.eng.SetWitnesses(kids, uint64(k)); err != nil { //nolint:gosec // G115: k >= 0
		return fmt.Errorf("%w: at most 8 distinct witnesses and a threshold between 1 and their number", err)
	}
	fmt.Fprintln(e.stdout, "Witnesses: "+strconv.Itoa(len(kids))+", required: "+strconv.Itoa(k)+".")
	return nil
}

// transparencyVerdict shows the transparency verdict of the presented own log before a confirmation by history
// (spec/20 TL-10, 05 CF-7): an alarm or an own log the tree does not hold exactly blocks the confirmation; a log not
// covered by fresh witness co-signatures is reported (the user decides, CF-5).
func (x *device) transparencyVerdict() error {
	err := x.eng.CheckOwn()
	if errors.Is(err, sync.ErrUnwitnessed) {
		fmt.Fprintln(x.e.stdout, "Transparency: the presented log is logged, but NOT covered by fresh co-signatures "+
			"of the witnesses you configured; a fork the server keeps from them cannot be ruled out.")
		return nil
	}
	if err != nil {
		return fmt.Errorf("the transparency log contradicts the presented account log (spec/20 TL-10): %w; "+
			"do not confirm this device", err)
	}
	fmt.Fprintln(x.e.stdout, "Transparency: the presented log is exactly the logged one"+witnessedNote(x.eng.Transparency())+".")
	return nil
}
