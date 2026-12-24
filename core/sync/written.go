package sync

import (
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
)

// Own heads that are not accepted yet (07 CS-13b, 03 AN-2). A device records the hash of every head it signs before it
// uploads it. The own account may be rotated by another own device meanwhile, or the sync after the upload may fail:
// the device then meets its own head signed with a superseded identity, which waits for an anchor (AN-1) that only a
// device which knows the head may write (AN-2). It does know it: it signed the head as the successor of a chain that it
// had accepted before it learned of the rotation. The head is therefore a position it validated before the rotation, as
// if the sync after the upload had come through. Only the exact head counts, never one by the same identity alone. A
// device that writes again before such a sync signs another head for the same position; it cannot know which of them the
// server has, so all of them stay recorded until the chain reaches the position.

// noteWritten persists the own head h of a vault before its upload.
func (e *Engine) noteWritten(h HeadRef) error {
	return e.persist(func(st *ClientState) { st.Written = upsert(st.Written, h, writtenKey) })
}

// writtenKey orders the recorded own heads: by vault, then by hash.
func writtenKey(h HeadRef) []byte { return slices.Concat(h.Vault[:], h.Hash[:]) }

// signedHere reports whether the device recorded the head as its own.
func signedHere(w *ClientState, vault ID, head Hash) bool {
	_, ok := lookup(w.Written, writtenKey(HeadRef{Vault: vault, Hash: head}), writtenKey)
	return ok
}

// unwritten returns list without the entries of a vault.
func unwritten(list []HeadRef, vault ID) []HeadRef {
	return slices.DeleteFunc(list, func(h HeadRef) bool { return h.Vault == vault })
}

// settleWritten drops the recorded own heads whose position the accepted chain reached: one of them is in the chain, or
// another writer took the position.
func settleWritten(w *ClientState, vault ID, st *items.VaultState) {
	w.Written = slices.DeleteFunc(w.Written, func(h HeadRef) bool {
		if h.Vault != vault {
			return false
		}
		return !behind(st, h.Seq)
	})
}

// writtenHeads returns how many leading records end at a recorded own head of the vault (0 if they do not hold one)
// and the reader for them: against the own account log up to the position at which the device signed that head. The
// records are a chain that waits for an anchor.
func (e *Engine) writtenHeads(w *ClientState, vault ID, recs []*HeadRecord, v *logs.VaultLog) (int, *items.Reader) {
	for i, r := range recs {
		sh := must(items.DecodeSignedHead(r.Head)) // core/items walked the chain to its end
		if signedHere(w, vault, Hash(sh.HeadHash)) {
			l := e.cfg.Account.Log()
			pre, _ := logs.ReplayAccount(l.Account(), l.Entries()[:min(sh.Head.Author.Ref.Seq+1, l.Len())]) // validated
			return i + 1, e.preReader(pre, v)
		}
	}
	return 0, nil
}

// acceptServed accepts the served steps of a vault on a copy of its state. Up to a head mark of the device's own fork
// resolution, the chain was served before the resolution's rotation: it is accepted against the account log before the
// resolution (05 §5, AN-2, OI-271). A chain that waits for an anchor (AN-1) is accepted up to the own head that this
// device signed before it learned of a rotation in the same way (writtenHeads); what follows that head is not.
func (e *Engine) acceptServed(w *ClientState, id ID, v *vaultReplica, recs []*HeadRecord, steps []items.Step,
	blobs items.BlobMap) (items.VaultState, []*items.Revision, error) {
	n, pre := e.preRotationHeads(w, id, recs, v.log)
	st, revs, err := e.acceptParts(v, n, pre, steps, blobs)
	if n > 0 {
		return st, revs, err // the switch is a rotation of its own device
	}
	if !errors.Is(err, items.ErrAnchorPending) {
		return st, revs, err
	}
	n, pre = e.writtenHeads(w, id, recs, v.log) // without an own head the chain waits as before
	return e.acceptParts(v, n, pre, steps, blobs)
}

// acceptParts accepts the first n steps with the reader pre and the rest with the engine's. Only the whole chain must
// reach the heads that the log names (HD-11).
func (e *Engine) acceptParts(v *vaultReplica, n int, pre *items.Reader, steps []items.Step, blobs items.BlobMap) (
	items.VaultState, []*items.Revision, error) {
	st := *v.state
	before, err := st.AcceptPart(pre, steps[:n], blobs)
	if err != nil {
		return st, nil, err
	}
	after, err := st.AcceptChain(e.Reader(), steps[n:], blobs)
	return st, append(before, after...), err
}
