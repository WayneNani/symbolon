package logs

// Barriers (03 §5.1, 04 HD-11): a vault-log entry that ends a right to write, starts an epoch or releases waiting
// heads names in head the last head that counts for the positions before it. The rules here depend on the log alone;
// whether the named head exists is a question of the head chain (core/items).

// Barrier is a vault-log entry that carries head: its position and the head it names, or the empty chain.
type Barrier struct {
	Seq  uint64
	Head HeadBinding
}

// Barriers returns the barriers of the usable part of the log (up to Head), in log order. An entry that waits for an
// anchor, and what follows it, is none yet (AN-1).
func (v *VaultLog) Barriers() []Barrier {
	head := v.Head().Seq
	var out []Barrier
	for _, b := range v.barriers {
		if b.Seq <= head {
			out = append(out, b)
		}
	}
	return out
}

// bind checks VL-11 for an entry whose body is decoded, with its field head, and records the barrier. It is the last
// check of an entry: nothing after it fails.
func (v *VaultLog) bind(e *Entry, h HeadBinding) error {
	if h.IsZero() == v.namesHead(e) {
		return fail("VL-11", e.Seq, ErrMalformed)
	}
	if h.IsZero() {
		return nil
	}
	if !v.CanName(h) {
		return fail("VL-11", e.Seq, ErrMalformed)
	}
	v.barriers = append(v.barriers, Barrier{Seq: e.Seq, Head: h})
	return nil
}

// namesHead reports whether an entry of this log carries head (VL-11): those that closes names, but none of a personal
// vault, which has a single author.
func (v *VaultLog) namesHead(e *Entry) bool {
	if v.genesis.Kind == VaultPersonal {
		return false
	}
	return closes(e)
}

// CanName reports whether the next barrier may name h: the end of the head chain never goes back (VL-11). Entries that
// wait for an anchor count.
func (v *VaultLog) CanName(h HeadBinding) bool {
	return len(v.barriers) == 0 || h.follows(v.barriers[len(v.barriers)-1].Head)
}

// follows reports whether a present binding may follow the binding last of an earlier entry (VL-11): the named seq
// does not fall, the same seq has the same hash, and the empty chain follows only the empty chain.
func (h HeadBinding) follows(last HeadBinding) bool {
	before, named := last.Head()
	if !named {
		return true
	}
	r, named := h.Head()
	if !named {
		return false
	}
	if r.Seq == before.Seq {
		return r.Hash == before.Hash
	}
	return r.Seq > before.Seq
}

// BoundHead returns the field head of an entry whose body was validated (zero for an entry without it). The server
// gets it beside the entry (04 SY-10).
func BoundHead(e *Entry) HeadBinding {
	if e.Log.Kind != KindVault {
		return HeadBinding{}
	}
	switch e.Type {
	case TypeRevoke:
		return CheckedBody[RevokeBody](e.Body).Head
	case TypeRotate:
		return CheckedBody[VaultRotateBody](e.Body).Head
	case TypeSetRole:
		return CheckedBody[VaultSetRoleBody](e.Body).Head
	case TypeResolveFork:
		return CheckedBody[VaultResolveForkBody](e.Body).Head
	case TypeAnchor:
		return CheckedBody[VaultAnchorBody](e.Body).Head
	default:
		return HeadBinding{}
	}
}

// Whole returns a copy of the log in which the entries that wait for an anchor (AN-1), and what follows them, count as
// usable. It serves checks against every valid entry that accept nothing: the end of the head chain that an own entry
// names (04 HD-12), and what a release would accept (AN-4).
func (v *VaultLog) Whole() *VaultLog {
	c := v.Clone()
	c.anchors.open = nil
	return c
}
