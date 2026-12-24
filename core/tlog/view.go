package tlog

import (
	"bytes"
	"cmp"
	"math"
	"slices"
)

// Limits of a client view (spec 20 §7).
const (
	// MaxViewLeaves bounds the leaves of a view (TL-3); an instance beyond it needs an index (OI-202).
	MaxViewLeaves = 1 << 17
	// MaxViewTags bounds the account tags of a view (TL-3): the longest list a client state can hold and read again.
	MaxViewTags = 1 << 16
	// MaxConflicts bounds the conflicts a view keeps as evidence (TL-3a).
	MaxConflicts = 64
)

// View is a client's verified view of the tree (spec 20 §5.1): the newest verified head, the compact range of its
// tree, per account tag the logged entry hashes, and the conflicts found so far.
type View struct {
	Size      uint64     `cbor:"size"`
	Root      Hash       `cbor:"root"`
	Frontier  []Hash     `cbor:"frontier"`
	Tags      []TagLog   `cbor:"tags"`      // sorted by tag, each tag once
	Conflicts []Conflict `cbor:"conflicts"` // evidence in leaf order, at most MaxConflicts
}

// TagLog is the logged sequence of one account (TL-3a).
type TagLog struct {
	Tag      Hash   `cbor:"tag"`
	Last     uint64 `cbor:"last"`     // leaf index of the tag's newest leaf
	Entries  []byte `cbor:"entries"`  // the logged entry hashes in order, 32 bytes each
	Checked  uint64 `cbor:"checked"`  // how many of them were compared with a validated copy (TL-4)
	Conflict uint64 `cbor:"conflict"` // 1 + leaf index of the tag's newest conflict, 0 for none
	// Positions WaiveFrom ≤ seq < WaiveTo are not compared with a validated copy: the user accepted a fork
	// resolution of this account (TL-7a) and the tree holds both branches there, in the order the server logged them.
	WaiveFrom uint64 `cbor:"waive_from,omitempty"`
	WaiveTo   uint64 `cbor:"waive_to,omitempty"`
	// Conflicts of this tag below this leaf index are acknowledged (TL-7a: a fork resolution of this account that the
	// user accepted); conflicts of other tags are not.
	Baseline uint64 `cbor:"baseline,omitempty"`
}

// Conflict is a leaf that broke its tag's sequence (TL-3a): its index, tag and seq.
type Conflict struct {
	Index uint64 `cbor:"index"`
	Tag   Hash   `cbor:"tag"`
	Seq   uint64 `cbor:"seq"`
}

// NewView returns the empty view.
func NewView() View {
	return View{Root: EmptyRoot(), Frontier: []Hash{}, Tags: []TagLog{}, Conflicts: []Conflict{}}
}

// Check validates a view read from client state: the frontier matches the size and the root, the tags are sorted
// and unique with whole entry hashes, positions and counters within the tree, the conflicts in order and bounded.
// Any failure is ErrMalformed.
func (v *View) Check() error {
	if v.Size > MaxViewLeaves {
		return ErrMalformed
	}
	if len(v.Tags) > MaxViewTags {
		return ErrMalformed
	}
	f, err := NewFrontier(v.Size, v.Frontier)
	if err != nil {
		return err
	}
	if f.Root() != v.Root {
		return ErrMalformed
	}
	var total uint64
	for i := range v.Tags {
		n, err := v.checkTag(i)
		if err != nil {
			return err
		}
		total += n
	}
	if total > v.Size {
		return ErrMalformed
	}
	return v.checkConflicts()
}

// checkTag validates one tag and returns its number of entries.
func (v *View) checkTag(i int) (uint64, error) {
	t := &v.Tags[i]
	if i > 0 {
		if bytes.Compare(v.Tags[i-1].Tag[:], t.Tag[:]) >= 0 {
			return 0, ErrMalformed
		}
	}
	if len(t.Entries)%len(Hash{}) != 0 {
		return 0, ErrMalformed
	}
	if t.Last >= v.Size {
		return 0, ErrMalformed
	}
	n := uint64(len(t.Entries) / len(Hash{}))
	if t.Checked > n {
		return 0, ErrMalformed
	}
	if t.Conflict > v.Size {
		return 0, ErrMalformed
	}
	if t.WaiveTo > n {
		return 0, ErrMalformed
	}
	if t.WaiveFrom > t.WaiveTo {
		return 0, ErrMalformed
	}
	if t.Baseline > v.Size {
		return 0, ErrMalformed
	}
	return n, nil
}

func (v *View) checkConflicts() error {
	if len(v.Conflicts) > MaxConflicts {
		return ErrMalformed
	}
	for i, c := range v.Conflicts {
		if c.Index >= v.Size {
			return ErrMalformed
		}
		if i == 0 {
			continue
		}
		if v.Conflicts[i-1].Index >= c.Index {
			return ErrMalformed
		}
	}
	return nil
}

// Extend returns the view after the leaves from v.Size to head.Size (TL-3, TL-3a). A smaller head is ErrRollback;
// the same size with another root, or leaves that do not produce the head's root, ErrSplit; a number of leaves that
// does not fill the gap or a leaf that does not decode ErrMalformed; a head beyond MaxViewLeaves or more than
// MaxViewTags account tags ErrTooLarge. v is not changed.
func (v *View) Extend(head Checkpoint, leaves [][]byte) (View, error) {
	if head.Size < v.Size {
		return View{}, ErrRollback
	}
	if head.Size > MaxViewLeaves {
		return View{}, ErrTooLarge
	}
	if uint64(len(leaves)) != head.Size-v.Size {
		return View{}, ErrMalformed
	}
	f, _ := NewFrontier(v.Size, v.Frontier) // checked by Check or built by Extend
	out := v.clone()
	for _, b := range leaves {
		l, err := DecodeLeaf(b)
		if err != nil {
			return View{}, err
		}
		out.add(f.Size(), l)
		f.Append(l.Hash())
	}
	if f.Root() != head.Root {
		return View{}, ErrSplit
	}
	if len(out.Tags) > MaxViewTags { // after the comparison with the head: a split is reported as one
		return View{}, ErrTooLarge
	}
	out.Size, out.Root, out.Frontier = f.Size(), head.Root, f.Nodes()
	return out, nil
}

// clone returns a copy whose lists and entry slices can be changed independently.
func (v *View) clone() View {
	c := *v // Extend replaces the frontier
	c.Tags = slices.Clone(v.Tags)
	for i := range c.Tags {
		c.Tags[i].Entries = slices.Clone(c.Tags[i].Entries)
	}
	c.Conflicts = slices.Clone(v.Conflicts)
	return c
}

// add appends the leaf at index to its tag's sequence: the next seq extends it; any other seq is a conflict, kept as
// evidence. A conflict at a position the tag holds replaces that position's hash and keeps the later ones (so that the
// sequence follows the branch logged last at every position, whatever the order in which two branches were logged); a
// gap is not filled (the leaf is dropped from the sequence).
func (v *View) add(index uint64, l Leaf) {
	t := v.tag(l.Account, index)
	t.Last = index
	n := uint64(len(t.Entries) / len(Hash{}))
	if l.Seq == n {
		t.Entries = append(t.Entries, l.Entry[:]...)
		return
	}
	t.Conflict = index + 1
	if len(v.Conflicts) < MaxConflicts {
		v.Conflicts = append(v.Conflicts, Conflict{Index: index, Tag: l.Account, Seq: l.Seq})
	}
	if l.Seq > n {
		return
	}
	copy(t.Entries[l.Seq*uint64(len(Hash{})):], l.Entry[:])
	t.Checked = min(t.Checked, l.Seq)
}

// tag returns the tag's sequence, inserting an empty one.
func (v *View) tag(tag Hash, index uint64) *TagLog {
	i, found := v.find(tag)
	if !found {
		v.Tags = slices.Insert(v.Tags, i, TagLog{Tag: tag, Last: index})
	}
	return &v.Tags[i]
}

func (v *View) find(tag Hash) (int, bool) {
	return slices.BinarySearchFunc(v.Tags, tag, func(t TagLog, k Hash) int { return bytes.Compare(t.Tag[:], k[:]) })
}

// Logged returns the logged entry hashes of an account tag and the leaf index of its newest leaf (ok false for a tag
// without leaves).
func (v *View) Logged(tag Hash) (entries []Hash, last uint64, ok bool) {
	i, found := v.find(tag)
	if !found {
		return nil, 0, false
	}
	t := v.Tags[i]
	out := make([]Hash, len(t.Entries)/len(Hash{}))
	for j := range out {
		copy(out[j][:], t.Entries[j*len(Hash{}):])
	}
	return out, t.Last, true
}

// Monitor compares the logged sequence of an account tag with a validated copy (TL-4a, TL-4b): at least before
// entries (those validated before the head was fetched) must be logged (ErrUnlogged) and both must agree as far as
// both reach (ErrMismatch). It returns the number of logged entries; more than the copy holds means that the
// caller must fetch and validate up to it (TL-4c).
func (v *View) Monitor(tag Hash, before uint64, validated []Hash) (uint64, error) {
	logged, _, _ := v.Logged(tag)
	n := uint64(len(logged))
	if n < before {
		return n, ErrUnlogged
	}
	return n, v.agree(tag, logged, validated)
}

// agree requires the common prefix of the logged sequence of a tag and a validated copy to be equal, outside the
// tag's waived positions (TL-7a).
func (v *View) agree(tag Hash, logged, validated []Hash) error {
	from, to := v.Waived(tag)
	for i := range uint64(min(len(logged), len(validated))) {
		if waivedAt(i, from, to) {
			continue
		}
		if logged[i] != validated[i] {
			return ErrMismatch
		}
	}
	return nil
}

func waivedAt(i, from, to uint64) bool {
	if i < from {
		return false
	}
	return i < to
}

// Waived returns the waived positions from ≤ seq < to of a tag (none for an unknown tag).
func (v *View) Waived(tag Hash) (from, to uint64) {
	i, found := v.find(tag)
	if !found {
		return 0, 0
	}
	return v.Tags[i].WaiveFrom, v.Tags[i].WaiveTo
}

// Waive stops comparing the positions from seq on that the tag holds now (TL-7a): after the user accepted a fork
// resolution of the account at seq, the tree holds the abandoned and the accepted branch there in the order the
// server logged them. Positions logged later are compared again, and a conflict above the baseline stays an alarm.
func (v *View) Waive(tag Hash, seq uint64) { v.WaiveRange(tag, seq, math.MaxUint64) }

// WaiveRange stops comparing the positions from ≤ seq < to of a tag, clipped to the positions it holds (a waiver
// carried over to a view scanned again, TL-7). It replaces an earlier waiver of the tag.
func (v *View) WaiveRange(tag Hash, from, to uint64) {
	i, found := v.find(tag)
	if !found {
		return
	}
	t := &v.Tags[i]
	to = min(to, uint64(len(t.Entries)/len(Hash{})))
	t.WaiveFrom, t.WaiveTo = min(from, to), to
}

// Checked returns how many logged entries of a tag were compared with a validated copy, and how many are logged.
func (v *View) Checked(tag Hash) (checked, logged uint64) {
	i, found := v.find(tag)
	if !found {
		return 0, 0
	}
	return v.Tags[i].Checked, uint64(len(v.Tags[i].Entries) / len(Hash{}))
}

// SetChecked records that the first n logged entries of a tag were compared (at most the logged number).
func (v *View) SetChecked(tag Hash, n uint64) {
	i, found := v.find(tag)
	if !found {
		return
	}
	v.Tags[i].Checked = min(n, uint64(len(v.Tags[i].Entries)/len(Hash{})))
}

// Acknowledge acknowledges the conflicts the tag has so far (TL-7a): its baseline becomes the view's size. Other tags
// keep theirs.
func (v *View) Acknowledge(tag Hash) {
	i, found := v.find(tag)
	if !found {
		return
	}
	v.Tags[i].Baseline = v.Size
}

// Conflicted reports whether a tag has a conflict at a leaf index at or above baseline and the tag's own baseline
// (TL-4d).
func (v *View) Conflicted(tag Hash, baseline uint64) bool {
	i, found := v.find(tag)
	if !found {
		return false
	}
	return v.Tags[i].Conflict > max(baseline, v.Tags[i].Baseline)
}

// Acknowledged reports whether a conflict lies below the baseline or below its tag's own baseline (TL-7, TL-7a).
func (v *View) Acknowledged(c Conflict, baseline uint64) bool {
	i, found := v.find(c.Tag)
	if found {
		baseline = max(baseline, v.Tags[i].Baseline)
	}
	return c.Index < baseline
}

// Covers is the key gate's check of one account (TL-8b, TL-8c): its validated copy must be exactly the logged
// sequence (a longer copy is ErrUnlogged, a shorter one ErrRollback, another entry ErrMismatch) and, with k ≥ 1, the
// tag's newest leaf must lie below the witnessed size (ErrUnwitnessed).
func (v *View) Covers(tag Hash, validated []Hash, witnessed, k uint64) error {
	logged, last, _ := v.Logged(tag)
	if len(validated) > len(logged) {
		return ErrUnlogged
	}
	if len(validated) < len(logged) {
		return ErrRollback
	}
	if err := v.agree(tag, logged, validated); err != nil {
		return err
	}
	if k == 0 {
		return nil
	}
	if last >= witnessed {
		return ErrUnwitnessed
	}
	return nil
}

// Witnessed returns the k-th largest of the co-signed sizes (TL-5), 0 with fewer than k sizes or k = 0.
func Witnessed(sizes []uint64, k uint64) uint64 {
	if k == 0 {
		return 0
	}
	if uint64(len(sizes)) < k {
		return 0
	}
	s := slices.Clone(sizes)
	slices.SortFunc(s, func(a, b uint64) int { return cmp.Compare(b, a) })
	return s[k-1]
}
