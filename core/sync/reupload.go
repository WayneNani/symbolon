package sync

import (
	"context"

	"github.com/WayneNani/symbolon/core/logs"
)

// Re-upload after a server restore (28 W-B, RU-1…RU-7, OI-283): a server restored from an older backup serves logs
// that end below the client's high-water marks, and every sync stops with ErrRollback (03 FR-2). Reupload appends the
// entries the client still holds in its validated copies (07 CS-13, CS-16) to the logs the server serves as a strict
// prefix of them, through the normal append. It uploads nothing the server did not hold before (RU-1), uploads only
// after a fork check against the copy (RU-2), and changes no high-water mark, copy or pin (RU-4): only the next
// ordinary sync, which validates everything again, moves the client forward.

// Reuploaded is the outcome of Reupload for one log. Without an error, From is the length of the served log (the
// first seq uploaded) and Uploaded the number of entries appended; a served log that already reaches the copy's end
// gives Uploaded 0. Err stops the log: ErrFork when the served log is not a prefix of the copy (From is then the
// first seq that differs), ErrHeadsLost when the next entry names a head that is not the last one at the server, ErrGap when the copy does not reach back to the served log's end (From is the seq of the
// entry the copy starts after), a decoding error for a malformed served log, or the transport's error of the fetch or of the append of
// entry From + Uploaded.
type Reuploaded struct {
	Log      logs.LogID
	From     uint64
	Uploaded int
	Err      error
}

// Reupload re-uploads the own account log from the CS-13 copy, then every org and vault log from its CS-16 copy
// (RU-1…RU-3), and returns one result per log, in that order. Before entries of the own account log are uploaded,
// the authorities they remove are staged for the server-side revocation (RU-3, 05 RV-5), which RevokeRemoved
// performs. A state without the CS-13 copy reports the account log with ErrGap. The error is not nil only when the
// copy or the staging fails; per-log failures are in the results and do not stop the other logs.
func (e *Engine) Reupload(ctx context.Context) ([]Reuploaded, error) {
	own, err := e.st.AccountCopy()
	if err != nil {
		return nil, err
	}
	out := []Reuploaded{{Log: accountLog(e.st.Account.Account), Err: ErrGap}}
	if own != nil {
		entries := own.Entries()
		r, todo := e.plan(ctx, out[0].Log, entries)
		if err := e.StageRevocations(removedFrom(own, todo)); err != nil {
			return nil, err
		}
		out[0] = e.reupload(ctx, r, todo)
	}
	for _, c := range e.st.Copies {
		if c.Log.Kind == logs.KindAccount {
			continue // the logs of pinned accounts belong to those accounts (RU-1)
		}
		entries, _ := logs.DecodeEntries(c.Entries) // decoded and chained when the state was opened (CS-16)
		r, todo := e.plan(ctx, c.Log, entries)
		out = append(out, e.reupload(ctx, r, todo))
	}
	return out, nil
}

// plan compares the served log with a validated copy (RU-2) and returns the entries to upload: the copy's entries
// after the served log's end, when the served log holds the entry the copy starts after (the copy names it by its
// hash, prev) and every served entry up to the copy's end equals the copy's entry at its seq. The copy is not empty.
func (e *Engine) plan(ctx context.Context, id logs.LogID, entries []*logs.Entry) (Reuploaded, []*logs.Entry) {
	first, from := entries[0].Seq, entries[0].Seq
	want := make([]Hash, 0, len(entries)+1) // the hashes the served log must have from seq from on
	if first > 0 {
		from--
		want = append(want, *entries[0].Prev)
	}
	for _, en := range entries {
		want = append(want, en.Hash())
	}
	r := Reuploaded{Log: id, From: from}
	raw, err := e.cfg.Transport.GetLog(ctx, id, from)
	if err != nil {
		r.Err = err
		return r, nil
	}
	served, err := logs.DecodeEntries(raw)
	if err != nil {
		r.Err = err
		return r, nil
	}
	n := min(len(served), len(want))
	for i := range n {
		if served[i].Hash() != want[i] {
			r.From, r.Err = from+uint64(i), ErrFork
			return r, nil
		}
	}
	if n < len(want)-len(entries) {
		r.Err = ErrGap // the served log ends before the entry the copy starts after
		return r, nil
	}
	r.From = from + uint64(n)
	return r, entries[r.From-first:]
}

// reupload appends the planned entries in order through the normal append (RU-3) and stops at the first refusal.
func (e *Engine) reupload(ctx context.Context, r Reuploaded, todo []*logs.Entry) Reuploaded {
	for _, en := range todo {
		a := appendOf(en)
		if err := e.holdsEnd(ctx, r.Log.ID, a.Head); err != nil {
			r.Err = err
			return r
		}
		if err := e.cfg.Transport.AppendLog(ctx, r.Log, a); err != nil {
			r.Err = err
			return r
		}
		r.Uploaded++
	}
	return r
}

// holdsEnd checks that the head chain of a vault ends at the server where an entry says (SY-10, 28 RU-3): an entry
// without head needs nothing. A server that does not compare them would store an entry that no chain can satisfy.
func (e *Engine) holdsEnd(ctx context.Context, vault ID, head logs.HeadBinding) error {
	if head.IsZero() {
		return nil
	}
	ref, _ := head.Head() // from the first head for the empty chain
	page, err := e.cfg.Transport.GetHeads(ctx, vault, ref.Seq)
	if err != nil {
		return err
	}
	if err := page.binds(); err != nil {
		return err
	}
	if page.end() != head {
		return ErrHeadsLost
	}
	return nil
}

// removedFrom returns the authorities that an entry of todo removes in the validated copy l (RU-3): the restored
// server may still let them sign in.
func removedFrom(l *logs.AccountLog, todo []*logs.Entry) []ID {
	if len(todo) == 0 {
		return nil
	}
	var out []ID
	for _, a := range l.Authorities() {
		if a.Removed && a.RemovedAt >= todo[0].Seq {
			out = append(out, a.ID)
		}
	}
	return out
}
