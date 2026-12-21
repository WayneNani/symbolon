package memserver

import (
	"bytes"
	"context"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Transparency log (spec/20) as in server/: one leaf per account-log entry, appended with the entry (TL-1, TL-11);
// the tree head, consistency proofs and co-signatures are public, leaves need a session (TL-12, TL-13); the server
// keeps the newest co-signature per allowed witness after checking signature, origin and root (TL-14). Leaves carry
// the write number of their entry, so that a Session from AsOf sees the tree as it was.

type tleaf struct {
	w    int
	enc  []byte
	hash tlog.Hash
}

type cosig struct {
	w    int
	kid  crypto.Kid
	c    tlog.ServedCosig
	time uint64
}

// SetTransparency sets the origin co-signatures must name and the witnesses whose co-signatures are kept.
func (s *Server) SetTransparency(origin string, witnesses ...crypto.Kid) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tlogOrigin = origin
	s.witnesses = append([]crypto.Kid(nil), witnesses...)
}

// appendLeaf logs an account-log entry (TL-1). The caller holds the lock and passes the entry's write number.
func (s *Server) appendLeaf(w int, account logs.ID, seq uint64, entry logs.Hash) {
	l := tlog.NewLeaf(account, seq, tlog.Hash(entry))
	s.tree = append(s.tree, tleaf{w: w, enc: l.Encode(), hash: l.Hash()})
}

// visibleTree returns the leaf hashes the session sees (a prefix: leaves are appended in write order).
func (c *Session) visibleTree() []tlog.Hash {
	var out []tlog.Hash
	for _, l := range c.s.tree {
		if !c.visible(l.w) {
			break
		}
		out = append(out, l.hash)
	}
	return out
}

// GetTreeHead returns the size, root and the stored co-signatures within the visible tree (TL-12).
func (c *Session) GetTreeHead(context.Context) (tlog.Served, error) {
	defer c.lock()()
	hs := c.visibleTree()
	out := tlog.Served{Size: uint64(len(hs)), Root: tlog.Root(hs)}
	for _, cs := range c.s.cosigs {
		if !c.visible(cs.w) {
			continue
		}
		if cs.c.Size > out.Size {
			continue
		}
		out.Cosigs = append(out.Cosigs, tlog.ServedCosig{Size: cs.c.Size, Root: cs.c.Root, Cosig: bytes.Clone(cs.c.Cosig)})
	}
	return out, nil
}

// GetTreeLeaves returns the encoded leaves with start ≤ index < end, at most tlog.LeavesPage (TL-13).
func (c *Session) GetTreeLeaves(_ context.Context, start, end uint64) ([][]byte, error) {
	defer c.lock()()
	n := uint64(len(c.visibleTree()))
	if start > end {
		return nil, sync.ErrInvalid
	}
	if end > n {
		return nil, sync.ErrInvalid
	}
	if end-start > tlog.LeavesPage {
		return nil, sync.ErrInvalid
	}
	var out [][]byte
	for _, l := range c.s.tree[start:end] {
		out = append(out, bytes.Clone(l.enc))
	}
	return out, nil
}

// GetConsistencyProof returns the proof from size from to size to, 0 < from ≤ to ≤ the visible size.
func (c *Session) GetConsistencyProof(_ context.Context, from, to uint64) ([]tlog.Hash, error) {
	defer c.lock()()
	hs := c.visibleTree()
	if from == 0 {
		return nil, sync.ErrInvalid
	}
	if to > uint64(len(hs)) {
		return nil, sync.ErrInvalid
	}
	if from > to {
		return nil, sync.ErrInvalid
	}
	return tlog.ConsistencyProof(hs[:to], from)
}

// AddCosignature stores a witness co-signature (TL-14): the witness must be allowed, the signature must verify over
// the origin, size and root, the root must be the tree's at that size, its time at most tlog.MaxAhead after the
// server's clock (TL-15); an older one than the stored is ignored.
func (c *Session) AddCosignature(_ context.Context, in tlog.ServedCosig) (bool, error) {
	defer c.lock()()
	hs := c.visibleTree()
	if in.Size == 0 {
		return false, sync.ErrInvalid
	}
	if in.Size > uint64(len(hs)) {
		return false, sync.ErrInvalid
	}
	if tlog.Root(hs[:in.Size]) != in.Root {
		return false, sync.ErrInvalid
	}
	d, err := tlog.DecodeCosig(in.Cosig)
	if err != nil {
		return false, sync.ErrInvalid
	}
	kid, err := d.Verify(tlog.NewHead(c.s.tlogOrigin, in.Size, in.Root))
	if err != nil {
		return false, sync.ErrInvalid
	}
	if !c.s.allowed(kid) {
		return false, sync.ErrInvalid
	}
	if tlog.Ahead(d.Time, c.s.now()) {
		return false, sync.ErrInvalid
	}
	old, ok := c.s.cosigs[kid]
	if ok {
		if !newer(in.Size, d.Time, old) {
			return false, nil
		}
	}
	if c.s.cosigs == nil {
		c.s.cosigs = map[crypto.Kid]cosig{}
	}
	c.s.cosigs[kid] = cosig{w: c.s.write(), kid: kid, c: tlog.ServedCosig{Size: in.Size, Root: in.Root,
		Cosig: bytes.Clone(in.Cosig)}, time: d.Time}
	return true, nil
}

// newer reports whether a co-signature of size and time replaces the stored one: a larger size, or the same size
// and a later time.
func newer(size, time uint64, old cosig) bool {
	if size != old.c.Size {
		return size > old.c.Size
	}
	return time > old.time
}

func (s *Server) allowed(kid crypto.Kid) bool {
	for _, k := range s.witnesses {
		if k == kid {
			return true
		}
	}
	return false
}

// LogLeaf appends a leaf for an entry that was never appended (direct manipulation of the stored tree, like SetRole:
// the harness and the tests use it for a server that logs a fork or a forged entry).
func (s *Server) LogLeaf(account logs.ID, seq uint64, entry logs.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendLeaf(s.write(), account, seq, entry)
}
