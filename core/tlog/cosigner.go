package tlog

import (
	"bytes"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
)

// MaxCosignSpread is how far the times of one co-signer's lines may lie apart (CO-2), in seconds.
const MaxCosignSpread = 300

// Cosigner is a witness as clients and servers know it (CO-1): a name and one verifier key of type 0x04, 0x06 or both.
type Cosigner struct {
	name string
	keys []VerifierKey
}

// NewCosigner returns the co-signer of a name and its verifier keys (CO-1). ErrMalformed without a key, for a key that
// does not parse, has another name or is no co-signature key, and for two keys of one type.
func NewCosigner(name string, vkeys []string) (Cosigner, error) {
	if len(vkeys) == 0 {
		return Cosigner{}, ErrMalformed
	}
	c := Cosigner{name: name}
	for _, s := range vkeys {
		k, err := ParseVerifierKey(s)
		if err != nil {
			return Cosigner{}, err
		}
		if k.key.Name() != name || k.key.Type() == crypto.NoteEd25519 || c.has(k.key.Type()) {
			return Cosigner{}, ErrMalformed
		}
		c.keys = append(c.keys, k)
	}
	return c, nil
}

// Name returns the co-signer's name.
func (c Cosigner) Name() string { return c.name }

// Keys returns the text forms of the verifier keys, as NewCosigner takes them.
func (c Cosigner) Keys() []string {
	out := make([]string, len(c.keys))
	for i, k := range c.keys {
		out[i] = k.String()
	}
	return out
}

// PostQuantum reports whether the co-signer has an ML-DSA-44 key (CO-1, CO-6).
func (c Cosigner) PostQuantum() bool { return c.has(crypto.NoteCosignMLDSA44) }

func (c Cosigner) has(t crypto.NoteKeyType) bool {
	return slices.ContainsFunc(c.keys, func(k VerifierKey) bool { return k.key.Type() == t })
}

// overlaps reports whether two co-signers share their name or a public key.
func (c Cosigner) overlaps(d Cosigner) bool {
	return c.name == d.name || slices.ContainsFunc(c.keys, func(k VerifierKey) bool {
		return slices.ContainsFunc(d.keys, func(l VerifierKey) bool { return bytes.Equal(k.key.Bytes(), l.key.Bytes()) })
	})
}

// CheckCosigners checks the co-signers of one configuration (CO-1, CL-2): at most MaxWitnesses, which differ in name and
// in every key (the Ed25519 co-signature does not sign the name). ErrMalformed otherwise.
func CheckCosigners(cs []Cosigner) error {
	if len(cs) > MaxWitnesses {
		return ErrMalformed
	}
	for i, c := range cs {
		if slices.ContainsFunc(cs[:i], c.overlaps) {
			return ErrMalformed
		}
	}
	return nil
}

// Cosigned evaluates a co-signer's lines over the note's checkpoint at now, the verifier's clock in seconds since 1970
// (CO-1, CO-2, CO-4). It counts only if every one of its keys gave a valid line, and then Cosigned returns its time, the
// smallest of its lines. Otherwise the error says why it does not count: ErrSignature for an invalid line (a warning,
// the note stays usable for others), ErrUncosigned for a missing one, ErrAhead for a time more than MaxAhead after now
// (TL-15) and ErrSpread for times more than MaxCosignSpread apart. With ErrAhead and ErrSpread every line is valid: a
// client still compares the checkpoint with its view (TL-5a).
func (n Note) Cosigned(c Cosigner, now uint64) (uint64, error) {
	var times []uint64
	for _, k := range c.keys {
		l, ok := n.line(k.key.Name(), k.id)
		if !ok {
			continue
		}
		t, err := k.key.Verify(n.Checkpoint, l.Sig)
		if err != nil {
			return 0, ErrSignature
		}
		times = append(times, t)
	}
	if len(times) == 0 || len(times) != len(c.keys) {
		return 0, ErrUncosigned
	}
	first, last := slices.Min(times), slices.Max(times)
	if Ahead(last, now) {
		return 0, ErrAhead
	}
	if last-first > MaxCosignSpread {
		return 0, ErrSpread
	}
	return first, nil
}

// Ahead reports whether a co-signature's time lies more than MaxAhead after now, the verifier's clock in seconds
// since 1970 (TL-15): such a co-signature is refused. now is a clock reading, so now+MaxAhead does not overflow.
func Ahead(time, now uint64) bool { return time > now+MaxAhead }

// Record returns the note as a server stores it for a co-signer (TL-14): the checkpoint with only the lines of
// the log key and of the co-signer's keys, in the order of n.
func (n Note) Record(log VerifierKey, c Cosigner) Note {
	keys := append([]VerifierKey{log}, c.keys...)
	out := Note{Checkpoint: n.Checkpoint}
	for _, l := range n.Lines {
		if slices.ContainsFunc(keys, func(k VerifierKey) bool { return k.key.Name() == l.Name && k.id == l.KeyID }) {
			out.Lines = append(out.Lines, l)
		}
	}
	return out
}

// Quorum is what a holder requires of its co-signers: K of them (TL-5), PQ of these post-quantum capable (pq_min, CO-6).
type Quorum struct{ K, PQ uint64 }

// DefaultPQ returns the default of pq_min (CO-6): 1 with a post-quantum capable co-signer, else 0.
func DefaultPQ(cs []Cosigner) uint64 { return min(1, countPQ(cs)) }

func countPQ(cs []Cosigner) uint64 {
	var n uint64
	for _, c := range cs {
		if c.PostQuantum() {
			n++
		}
	}
	return n
}

// Check validates the quorum for a configuration of co-signers: CheckCosigners, 1 ≤ K ≤ their number (0 without any)
// and PQ ≤ min(K, number of post-quantum capable ones). ErrMalformed otherwise.
func (q Quorum) Check(cs []Cosigner) error {
	if err := CheckCosigners(cs); err != nil {
		return err
	}
	if q.K > uint64(len(cs)) || q.PQ > min(q.K, countPQ(cs)) {
		return ErrMalformed
	}
	if q.K == 0 && len(cs) > 0 {
		return ErrMalformed
	}
	return nil
}

// CosignedSize is the size of a co-signer's newest checkpoint that counts (Cosigned), 0 for none.
type CosignedSize struct {
	Size        uint64
	PostQuantum bool
}

// Witnessed returns the witnessed size (TL-5, CL-2): the smaller of the K-th largest size over all co-signers and the
// PQ-th largest over the post-quantum capable ones (without the second for PQ = 0); 0 with fewer sizes or K = 0.
func (q Quorum) Witnessed(sizes []CosignedSize) uint64 {
	var all, pq []uint64
	for _, s := range sizes {
		all = append(all, s.Size)
		if s.PostQuantum {
			pq = append(pq, s.Size)
		}
	}
	w := Witnessed(all, q.K)
	if q.PQ == 0 {
		return w
	}
	return min(w, Witnessed(pq, q.PQ))
}

// Advance is the witness's decision on a checkpoint (WI-2): it returns the checkpoint to store and then co-sign,
// given the newest one it co-signed (origin, size 0 and EmptyRoot for none) and the consistency proof between them. The
// note must carry a valid line of the log key (CheckLog; ErrSignature without one). Another origin is ErrOrigin, a
// smaller size ErrRollback, the same size with another root or a proof that does not verify ErrSplit. The same
// checkpoint again is accepted (a refresh). The caller stores the result before it co-signs.
func Advance(last Checkpoint, n Note, log VerifierKey, proof []Hash) (Checkpoint, error) {
	signed, err := n.CheckLog(log)
	if err != nil {
		return last, err
	}
	if !signed {
		return last, ErrSignature
	}
	if n.Origin != last.Origin {
		return last, ErrOrigin
	}
	if n.Size < last.Size {
		return last, ErrRollback
	}
	if err := VerifyConsistency(last.Size, n.Size, last.Root, n.Root, proof); err != nil {
		return last, ErrSplit
	}
	return n.Checkpoint, nil
}
