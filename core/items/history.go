package items

// History (spec 04 §6, HI-2…HI-4). The previous revisions of an item form a chain through prev (HI-1) that starts at
// an accepted revision, so a server can withhold history but cannot swap, reorder or move revisions undetected.

// HistoryDepth is the number of previous revisions clients show and verify by default (HI-3).
const HistoryDepth = 10

// History verifies up to depth previous revisions of cur, newest first (HI-2). Starting at cur it follows prev and
// accepts revision rev − 1 only from a blob whose hash is the prev of its successor, that opens under the reader
// (IT-1…IT-6 at its own vault-log position), names the same item and revision rev − 1 and whose vault-log seq is not
// above its successor's. The walk ends at revision 0, at a tombstone or after depth revisions. A blob that blobs does
// not hold is ErrMissing (HI-4, withheld); a blob that fails a check is ErrIntegrity or the error of Reader.Open. On
// error the revisions verified before the failure are returned with it.
func (r *Reader) History(cur *Revision, depth int, blobs BlobSource) ([]*Revision, error) {
	var out []*Revision
	for next := cur; len(out) < depth; next = out[len(out)-1] {
		t, ok := next.Predecessor()
		if !ok {
			break
		}
		b, ok := blobs.Blob(t.Blob)
		if !ok {
			return out, ErrMissing
		}
		rev, err := r.Open(next.Header.Vault, t, b)
		if err != nil {
			return out, err
		}
		if rev.Header.VaultLog.Seq > next.Header.VaultLog.Seq {
			return out, ErrIntegrity
		}
		out = append(out, rev)
	}
	return out, nil
}
