package sync

import (
	"slices"

	"github.com/WayneNani/symbolon/core/logs"
)

// Copies of org, vault and pinned account logs (07 CS-16, 03 FR-6, FR-12): the client state keeps, per org and vault
// log with a mark and per pinned account (its mark is the pin's seen position), the last validated entries up to the
// mark, so that a fork can be shown and compared with a resolution (FR-8, FR-12) and the abandoned entries can be
// told apart after a switch (FR-9).
const (
	// CopyTail is the number of last entries kept per log.
	CopyTail = 64
	// MaxLogCopies bounds the encoded entries of all copies together; beyond it the largest copies lose their oldest
	// entries first (fitCopies).
	MaxLogCopies = 4 << 20
)

// logCopyLimit is MaxLogCopies; tests lower it to reach the bound without megabytes of entries.
var logCopyLimit = MaxLogCopies

// LogCopy is the copy of one org, vault or pinned account log in the client state: its last entries up to the mark,
// encoded.
type LogCopy struct {
	Log     logs.LogID `cbor:"log"`
	Entries [][]byte   `cbor:"entries"`
}

func copyKey(c LogCopy) []byte { return append([]byte(c.Log.Kind), c.Log.ID[:]...) }

// setCopy records the copy of a log whose mark the caller set to the last of entries (a validated copy from
// genesis), keeping its last CopyTail entries, and fits all copies into logCopyLimit.
func setCopy(w *ClientState, id logs.LogID, entries []*logs.Entry) {
	tail := entries[max(len(entries), CopyTail)-CopyTail:]
	enc := make([][]byte, 0, len(tail))
	for _, e := range tail {
		enc = append(enc, e.Encode())
	}
	w.Copies = upsert(w.Copies, LogCopy{Log: id, Entries: enc}, copyKey)
	w.Copies = fitCopies(w.Copies)
}

// fitCopies removes the oldest entry of the largest copy until all copies together stay within logCopyLimit; copies that
// end up empty are removed. A log with large entries thus shortens its own copy, not those of the other logs.
func fitCopies(cs []LogCopy) []LogCopy {
	sizes := make([]int, len(cs))
	for i, c := range cs {
		sizes[i] = copySizeOf(c)
	}
	for total := copiesSize(cs); total > logCopyLimit; {
		i := slices.Index(sizes, slices.Max(sizes))
		n := len(cs[i].Entries[0])
		cs[i].Entries = cs[i].Entries[1:]
		sizes[i] -= n
		total -= n
	}
	return slices.DeleteFunc(cs, func(c LogCopy) bool { return len(c.Entries) == 0 })
}

// copiesSize returns the size of the entries of all copies together.
func copiesSize(cs []LogCopy) int {
	size := 0
	for _, c := range cs {
		size += copySizeOf(c)
	}
	return size
}

func copySizeOf(c LogCopy) int {
	size := 0
	for _, b := range c.Entries {
		size += len(b)
	}
	return size
}

// copyOf returns// copyOf returns the decoded copy of a log, or nil (checked when the state was decoded: checkCopies).
func copyOf(w *ClientState, id logs.LogID) []*logs.Entry {
	c, ok := lookup(w.Copies, copyKey(LogCopy{Log: id}), copyKey)
	if !ok {
		return nil
	}
	out, _ := decodeEntries(c.Entries) // checked by checkCopies or written by setCopy
	return out
}

// markOf returns the high-water mark of an org or vault log, or the seen position of a pinned account (zero if there
// is none).
func markOf(w *ClientState, id logs.LogID) LogRef {
	if id.Kind == logs.KindAccount {
		p, _ := lookup(w.Peers, id.ID[:], pinKey)
		return p.Seen
	}
	list := w.Logs.Vaults
	if id.Kind == logs.KindOrg {
		list = w.Logs.Orgs
	}
	h, _ := lookup(list, id.ID[:], hwmKey)
	return h.HWM
}

// setMark sets the high-water mark of an org or vault log.
func setMark(w *ClientState, id logs.LogID, ref LogRef) {
	if id.Kind == logs.KindOrg {
		w.Logs.Orgs = upsert(w.Logs.Orgs, LogHWM{ID: id.ID, HWM: ref}, hwmKey)
		return
	}
	w.Logs.Vaults = upsert(w.Logs.Vaults, LogHWM{ID: id.ID, HWM: ref}, hwmKey)
}

// keepCopies removes every copy that does not end at its log's mark: a mark raised by a handover or gossip (HO-1,
// XC-2, a pin merged by HO-2) without entries. Called before each state write, so that a stored copy always ends at its mark (CS-16).
func keepCopies(w *ClientState) {
	w.Copies = slices.DeleteFunc(w.Copies, func(c LogCopy) bool {
		last, _ := logs.Decode(c.Entries[len(c.Entries)-1]) // written by setCopy or checked by checkCopies
		return last.Ref() != markOf(w, c.Log)
	})
}

// checkCopies validates the copies of a decoded state (CS-16): sorted by kind and id, each log once, of an org or
// vault log with a mark or of a pinned account (ending at the pin's seen position; logs.Decode refuses other kinds); entries that decode, belong to the log, have consecutive seqs, chain (prev = hash of the
// entry before) and end at the mark; at most CopyTail entries per log and logCopyLimit bytes together.
func checkCopies(s *ClientState) error {
	if !ascending(s.Copies, copyKey) {
		return ErrState
	}
	if copiesSize(s.Copies) > logCopyLimit {
		return ErrState
	}
	for _, c := range s.Copies {
		if err := checkCopy(s, c); err != nil {
			return err
		}
	}
	return nil
}

func checkCopy(s *ClientState, c LogCopy) error {
	if len(c.Entries) == 0 {
		return ErrState
	}
	if len(c.Entries) > CopyTail {
		return ErrState
	}
	es, err := decodeEntries(c.Entries)
	if err != nil {
		return ErrState
	}
	for _, e := range es {
		if e.Log != c.Log {
			return ErrState
		}
	}
	for i, e := range es[1:] {
		if err := follows(es[i], e); err != nil {
			return err
		}
	}
	if es[len(es)-1].Ref() != markOf(s, c.Log) {
		return ErrState
	}
	return nil
}

// follows checks that e is the entry after prev (LV-2).
func follows(prev, e *logs.Entry) error {
	if e.Seq != prev.Seq+1 {
		return ErrState
	}
	if e.Prev == nil {
		return ErrState
	}
	if *e.Prev != prev.Hash() {
		return ErrState
	}
	return nil
}
