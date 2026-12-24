package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Transparency log (spec/20): every run brings the view up to date after the account and vault sync (TL-3…TL-6);
// 'symbolon transparency' shows it, verifies the own log, configures witnesses, acknowledges an alarm and prints its
// evidence, and confirms a new generation of the tree.

const (
	transparencyArgs = "status | verify | accept | evidence | generation N | " +
		"witness add NAME VKEY... | witness remove NAME | witness require K [--pq-min N]"
	transparencyUsage = "transparency " + transparencyArgs
)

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
	if errors.Is(err, sync.ErrGeneration) {
		fmtNotice(x.e, "transparency log: "+describe(err)+"; the tree is not checked until you confirm the generation that "+
			"the operator announced to you ('symbolon transparency generation N')")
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
	fs := flags(e, "transparency", transparencyArgs)
	pqMin := fs.Int("pq-min", -1, "post-quantum capable witnesses among the required (witness require; default: 1 if there is one)")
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
	case "evidence":
		return transparencyEvidence(ctx, e)
	case "generation":
		return transparencyGeneration(ctx, e, pos[1:])
	case "witness":
		return transparencyWitness(ctx, e, pos[1:], *pqMin)
	}
	return usageErr(transparencyUsage)
}

// printTransparency prints the status of the view (spec/20 §5).
func (x *device) printTransparency() {
	st := x.eng.Transparency()
	out := x.e.stdout
	fmt.Fprintf(out, "Tree size:           %d (generation %d)\n", st.Size, st.Generation)
	fmt.Fprintf(out, "Tree root:           %x\n", st.Root)
	if st.Threshold > 0 {
		fmt.Fprintf(out, "Witnessed size:      %d (%s)\n", st.Witnessed, required(st))
	} else {
		fmt.Fprintln(out, "Witnesses:           none required")
	}
	for _, w := range st.Witnesses {
		mark := ""
		if w.Stale {
			mark = "  STALE (no co-signature for 24 hours)"
		}
		if w.Problem != nil {
			mark += "  the served co-signature does not count: " + describe(w.Problem)
		}
		kind := "classical only"
		if w.PostQuantum() {
			kind = "post-quantum"
		}
		fmt.Fprintf(out, "  witness %s  %s  size %d%s\n", w.Name(), kind, w.Size, mark)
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

// required says what the status requires of the witnesses, with a warning below the default (20 CO-6).
func required(st sync.TransparencyStatus) string {
	s := fmt.Sprintf("%d of %d witnesses required, %d of them post-quantum", st.Threshold, len(st.Witnesses), st.PQMin)
	if st.PQMin < st.PQDefault {
		s += "; WARNING: below the default, a future quantum computer could forge what is required"
	}
	return s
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

// transparencyWitness changes the witnesses this device requires (TL-5, 20 CL-2): 'add' takes a name and its verifier
// keys (again: replaces them), 'remove' a name, 'require' the threshold and the post-quantum minimum. While all are
// required, adding and removing keeps it so.
func transparencyWitness(ctx context.Context, e *env, args []string, pqMin int) error {
	if len(args) < 2 {
		return usageErr(transparencyUsage)
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	st := x.eng.Transparency()
	k := st.Threshold
	var pq *uint64
	if st.PQSet {
		pq = new(uint64(st.PQMin)) //nolint:gosec // G115: a count of witnesses
	}
	var kept []tlog.Cosigner
	for _, w := range st.Witnesses {
		if args[0] == "require" || w.Name() != args[1] {
			kept = append(kept, w.Cosigner)
		}
	}
	switch args[0] {
	case "add":
		c, err := tlog.NewCosigner(args[1], args[2:])
		if err != nil {
			return usageErr("witness add: NAME and one or two verifier keys of it (NAME+…), one of each type")
		}
		kept = append(kept, c)
	case "remove":
		if len(kept) == len(st.Witnesses) {
			return fmt.Errorf("%w: no witness %q", sync.ErrInvalid, args[1])
		}
	case "require":
		if k, err = strconv.Atoi(args[1]); err != nil || k < 0 {
			return usageErr("witness require: K is a number")
		}
		if pq = nil; pqMin >= 0 {
			pq = new(uint64(pqMin))
		}
	default:
		return usageErr(transparencyUsage)
	}
	if args[0] != "require" && k == len(st.Witnesses) {
		k = len(kept)
	}
	if err := x.eng.SetWitnesses(kept, uint64(k), pq); err != nil {
		return fmt.Errorf("%w: at most 8 witnesses without a common key, a threshold between 1 and their number (0 for none), "+
			"and no more post-quantum ones than there are ('witness require')", err)
	}
	fmt.Fprintf(e.stdout, "%s.\n", required(x.eng.Transparency()))
	return nil
}

// transparencyGeneration confirms a new generation of the tree (20 CL-1).
func transparencyGeneration(ctx context.Context, e *env, args []string) error {
	if len(args) != 1 {
		return usageErr(transparencyUsage)
	}
	n, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		return usageErr("generation: N is a number")
	}
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "This device is on generation %d. Confirm a new one only if the operator announced it to you on\n"+
		"another channel than this server; otherwise the server may be showing you a tree of your own.\n", x.eng.Transparency().Generation)
	if !yes(e, fmt.Sprintf("Did the operator announce generation %d? [y/N] ", n)) {
		return sync.ErrDeclined
	}
	if err := x.eng.ConfirmGeneration(ctx, n); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Generation %d; the tree holds the entries this device knew.\n", n)
	return nil
}

// transparencyEvidence prints the evidence of an alarm for third parties as JSON (20 CL-5).
func transparencyEvidence(ctx context.Context, e *env) error {
	x, err := openDevice(ctx, e)
	if err != nil {
		return err
	}
	x.rescan(ctx)
	a := x.eng.Transparency().Alarm
	if a == nil || a.Evidence == nil {
		return errors.New("no evidence: there is no alarm about two checkpoints that the server signed")
	}
	v := a.Evidence
	proof := [][]byte{}
	for _, h := range v.Proof {
		proof = append(proof, slices.Clone(h[:]))
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		LogKey string   `json:"log_key"`       // the verifier key of both checkpoints
		Small  string   `json:"small"`         // the smaller checkpoint
		Large  string   `json:"large"`         // the larger one (or of the same size)
		Root   []byte   `json:"root_in_large"` // what the larger tree has at the smaller size, unlike the smaller one
		Proof  [][]byte `json:"consistency_proof"`
	}{v.LogKey, string(v.Small), string(v.Large), v.Root[:], proof})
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
