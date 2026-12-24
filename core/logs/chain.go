package logs

import (
	"slices"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/text"
)

// chain holds the validated entries of one log and implements the rules every log kind shares: LV-1 (log id),
// LV-2 (seq and prev), LV-4 (signature order) and the freshness comparison FR-2.
type chain struct {
	id      LogID
	entries []*Entry
	hashes  []Hash
	byHash  map[Hash]uint64
}

func newChain(id LogID) chain { return chain{id: id, byHash: map[Hash]uint64{}} }

// ID returns the log's id.
func (c *chain) ID() LogID { return c.id }

// Len returns the number of validated entries.
func (c *chain) Len() uint64 { return uint64(len(c.entries)) }

// Head returns the position of the last validated entry; the zero LogRef if the log is empty.
func (c *chain) Head() LogRef {
	n := len(c.entries)
	if n == 0 {
		return LogRef{}
	}
	return LogRef{Seq: uint64(n - 1), Hash: c.hashes[n-1]} //nolint:gosec // G115: n > 0
}

// Entry returns the validated entry at seq.
func (c *chain) Entry(seq uint64) (*Entry, bool) {
	if seq >= c.Len() {
		return nil, false
	}
	return c.entries[seq], true
}

// Entries returns the validated entries (shared, do not modify).
func (c *chain) Entries() []*Entry { return slices.Clip(c.entries) }

// Find returns the seq of the validated entry with hash h.
func (c *chain) Find(h Hash) (uint64, bool) {
	s, ok := c.byHash[h]
	return s, ok
}

// Contains reports whether ref is a position of the validated log: ErrRollback if it lies beyond the log, ErrFork
// if the hash differs (FR-2, SR-2).
func (c *chain) Contains(ref LogRef) error {
	if ref.Seq >= c.Len() {
		return fail("FR-2", ref.Seq, ErrRollback)
	}
	if c.hashes[ref.Seq] != ref.Hash {
		return fail("FR-2", ref.Seq, ErrFork)
	}
	return nil
}

// holds is Contains for a position that a signed object names: a position beyond the log has a BeyondError as its
// cause.
func (c *chain) holds(ref LogRef) error {
	if ref.Seq >= c.Len() {
		return &RuleError{Rule: "FR-2", Seq: ref.Seq, Err: ErrRollback, Cause: &BeyondError{Log: c.id, Ref: ref}}
	}
	return c.Contains(ref)
}

// admit checks the rules every log kind applies to the next entry before its type-specific rules: LV-1 (log id),
// LV-2 (seq, prev), LV-4 (signature order), LV-7 (text in NFC), EV-2 (format version) and the generation (LV-1).
func (c *chain) admit(e *Entry) error {
	if err := c.link(e); err != nil {
		return err
	}
	if err := checkSigOrder(e); err != nil {
		return err
	}
	body, err := checkText(e)
	if err != nil {
		return err
	}
	if err := checkVersion(e, body); err != nil {
		return err
	}
	return checkGeneration(e.G, e.Seq)
}

// checkText checks LV-7 (EN-4) with core/text: the entry type and every text string of the body, map keys
// included, are valid UTF-8 in NFC. The body is decoded generically for this (strict CBOR, LV-3) and returned; its
// schema is checked by the type-specific rules. Identifiers and hashes are byte strings and not affected.
func checkText(e *Entry) (any, error) {
	if err := text.CheckNFC(e.Type); err != nil {
		return nil, &RuleError{Rule: "LV-7", Seq: e.Seq, Err: ErrMalformed, Cause: err}
	}
	var body any
	if err := cbor.Unmarshal(e.Body, &body); err != nil {
		return nil, &RuleError{Rule: "LV-3", Seq: e.Seq, Err: ErrMalformed, Cause: err}
	}
	if err := walkText(body); err != nil {
		return nil, &RuleError{Rule: "LV-7", Seq: e.Seq, Err: ErrMalformed, Cause: err}
	}
	return body, nil
}

// walkText checks every text string in a generically decoded CBOR value (nesting is bounded by the decoder).
func walkText(v any) error {
	switch x := v.(type) {
	case string:
		return text.CheckNFC(x)
	case []any:
		for _, el := range x {
			if err := walkText(el); err != nil {
				return err
			}
		}
	case map[any]any:
		for k, el := range x {
			if err := walkText(k); err != nil {
				return err
			}
			if err := walkText(el); err != nil {
				return err
			}
		}
	}
	return nil
}

// link checks LV-1 (log id) and LV-2 (seq, prev) for the next entry.
func (c *chain) link(e *Entry) error {
	if e.Log != c.id {
		return fail("LV-1", e.Seq, ErrMalformed)
	}
	next := c.Len()
	if e.Seq != next {
		return fail("LV-2", e.Seq, ErrChain)
	}
	if next == 0 {
		return checkGenesisPrev(e)
	}
	if e.Prev == nil {
		return fail("LV-2", e.Seq, ErrChain)
	}
	if *e.Prev != c.hashes[next-1] {
		return fail("LV-2", e.Seq, ErrChain)
	}
	return nil
}

func checkGenesisPrev(e *Entry) error {
	if e.Prev != nil {
		return fail("LV-2", e.Seq, ErrChain)
	}
	return nil
}

// push appends a validated entry.
func (c *chain) push(e *Entry, h Hash) {
	c.byHash[h] = uint64(len(c.entries))
	c.entries = append(c.entries, e)
	c.hashes = append(c.hashes, h)
}

// noFork marks the absence of a fork in compare.
const noFork = -1

// compare checks served entries against the validated copy (FR-2). served must be consecutive and start at a seq
// not beyond the copy. It returns the entries that extend the copy, or the seq of the first served entry that
// differs from the copy (fork), or ErrRollback if the served log ends below the copy's head.
func (c *chain) compare(served []*Entry) ([]*Entry, int64, error) {
	if len(served) == 0 {
		return nil, noFork, c.checkNotBelow(0, false)
	}
	start := served[0].Seq
	if start > c.Len() {
		return nil, noFork, fail("LV-2", start, ErrChain)
	}
	for i, e := range served {
		seq := start + uint64(i)
		if e.Seq != seq {
			return nil, noFork, fail("LV-2", e.Seq, ErrChain)
		}
		if seq >= c.Len() {
			break
		}
		if e.Hash() != c.hashes[seq] {
			return nil, int64(seq), nil //nolint:gosec // G115: seq < len(entries)
		}
	}
	last := start + uint64(len(served)) - 1
	if err := c.checkNotBelow(last, true); err != nil {
		return nil, noFork, err
	}
	return served[c.Len()-start:], noFork, nil
}

// checkNotBelow returns ErrRollback if a served log whose last seq is last (or that is empty, has == false) ends
// below the copy's head.
func (c *chain) checkNotBelow(last uint64, has bool) error {
	if c.Len() == 0 {
		return nil
	}
	if !has {
		return fail("FR-2", 0, ErrRollback)
	}
	if last < c.Len()-1 {
		return fail("FR-2", last, ErrRollback)
	}
	return nil
}

// checkSigOrder checks LV-4: at least one signature, strictly ascending by kid (no duplicates).
func checkSigOrder(e *Entry) error {
	if len(e.Sigs) == 0 {
		return fail("LV-4", e.Seq, ErrUnauthorised)
	}
	for i := 1; i < len(e.Sigs); i++ {
		if !kidLess(e.Sigs[i-1].Kid, e.Sigs[i].Kid) {
			return fail("LV-4", e.Seq, ErrUnauthorised)
		}
	}
	return nil
}

// verifySig checks LV-5 for one signature under the bundle its kid resolved to.
func verifySig(e *Entry, core []byte, s SignerSig, b *crypto.Bundle) error {
	return verifyLabel(e, SignatureLabel(e.Log.Kind), core, s, b)
}

// verifyLabel checks one signature under an explicit label (quorum signatures use "quorum").
func verifyLabel(e *Entry, label string, msg []byte, s SignerSig, b *crypto.Bundle) error {
	if s.Sig.S == nil {
		return fail("LV-5", e.Seq, ErrSignature)
	}
	if err := crypto.Verify(b, label, msg, s.Sig.S); err != nil {
		return &RuleError{Rule: "LV-5", Seq: e.Seq, Err: ErrSignature, Cause: err}
	}
	return nil
}

// history records a value per seq; at returns the value in force after a seq.
type history[T any] []struct {
	seq uint64
	v   T
}

func (h *history[T]) set(seq uint64, v T) {
	*h = append(*h, struct {
		seq uint64
		v   T
	}{seq, v})
}

// at returns the last value set at a seq ≤ s.
func (h history[T]) at(s uint64) (T, bool) {
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].seq <= s {
			return h[i].v, true
		}
	}
	var zero T
	return zero, false
}
