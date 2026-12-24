package memserver

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Transparency log (spec/20) as in server/: one leaf per account-log entry, appended with the entry (TL-1, TL-11);
// the tree head, consistency proofs and co-signers' records are public, leaves need a session (TL-12, TL-13); the server
// keeps the newest record per configured co-signer after checking it (TL-14). Its signer is always up to date: the
// checkpoint is the one of the tree the session sees. Leaves carry the write number of their entry, so that a Session from
// AsOf sees the tree as it was.

type tleaf struct {
	w    int
	enc  []byte
	hash tlog.Hash
}

type treeRecord struct {
	w    int
	size uint64
	time uint64
	rec  tlog.Record
}

// SetTransparency sets the origin of the tree and the co-signers whose records are kept; records of another origin are
// dropped. Without it the origin is the first one that a client asks for.
func (s *Server) SetTransparency(origin string, cosigners ...tlog.Cosigner) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlogOrigin != origin {
		s.records = nil
	}
	s.tlogOrigin, s.cosigners = origin, slices.Clone(cosigners)
}

// LogNote returns a checkpoint of the server's origin signed with its log key, whatever its tree is (for a server that
// lies, or a thief of the key).
func (s *Server) LogNote(size uint64, root tlog.Hash) tlog.Note {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logNote(size, root)
}

func (s *Server) logNote(size uint64, root tlog.Hash) tlog.Note {
	c := tlog.Checkpoint{Origin: s.tlogOrigin, Size: size, Root: root}
	return tlog.Note{Checkpoint: c, Lines: []tlog.Line{must(tlog.Sign(signer(s.tlogOrigin, crypto.NoteEd25519), c, 0))}}
}

// signer returns the signer of a name and type; its seed is the hash of both, so every server of one origin has one key.
func signer(name string, typ crypto.NoteKeyType) *crypto.NoteSigner {
	seed := crypto.Hash([]byte{byte(typ)}, []byte(name))
	return must(crypto.NewNoteSigner(name, typ, seed[:]))
}

// Cosigner is a witness of the tests: a name with an Ed25519 key and, unless it is classical, an ML-DSA-44 key.
type Cosigner struct {
	tlog.Cosigner
	signers []*crypto.NoteSigner
}

// NewCosigner returns the co-signer of a name; its keys follow from the name.
func NewCosigner(name string, classical bool) *Cosigner {
	c := &Cosigner{signers: []*crypto.NoteSigner{signer(name, crypto.NoteCosignEd25519)}}
	if !classical {
		c.signers = append(c.signers, signer(name, crypto.NoteCosignMLDSA44))
	}
	var keys []string
	for _, s := range c.signers {
		keys = append(keys, tlog.NewVerifierKey(s.Key()).String())
	}
	c.Cosigner = must(tlog.NewCosigner(name, keys))
	return c
}

// Record co-signs a checkpoint at time: the note with the co-signer's lines added.
func (c *Cosigner) Record(n tlog.Note, time uint64) tlog.Record {
	n.Lines = slices.Clone(n.Lines)
	for _, s := range c.signers {
		n.Lines = append(n.Lines, must(tlog.Sign(s, n.Checkpoint, time)))
	}
	return tlog.Record{Name: c.Name(), Note: n.Encode()}
}

// Cosign co-signs the server's tree at time and uploads the record.
func (c *Cosigner) Cosign(s *Server, time uint64) error {
	x := s.Session(logs.ID{})
	n := s.LogNote(x.treeHead())
	stored, err := x.AddRecord(context.Background(), c.Record(n, time))
	if err == nil && !stored {
		return errors.New("memserver: the record is not newer than the stored one")
	}
	return err
}

func (c *Session) treeHead() (uint64, tlog.Hash) {
	defer c.lock()()
	hs := c.visibleTree()
	return uint64(len(hs)), tlog.Root(hs)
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

// GetTreeHead returns the size and root of the visible tree, its signed checkpoint and the stored records within it
// (TL-12); sync.ErrInvalid for another origin.
func (c *Session) GetTreeHead(_ context.Context, origin string) (tlog.Served, error) {
	defer c.lock()()
	if c.s.tlogOrigin == "" {
		c.s.tlogOrigin = origin
	}
	if origin != c.s.tlogOrigin {
		return tlog.Served{}, sync.ErrInvalid
	}
	hs := c.visibleTree()
	out := tlog.Served{Size: uint64(len(hs)), Root: tlog.Root(hs),
		LogKey: tlog.NewVerifierKey(signer(origin, crypto.NoteEd25519).Key()).String()}
	if out.Size > 0 {
		out.Checkpoint = c.s.logNote(out.Size, out.Root).Encode()
	}
	for _, r := range c.s.records {
		if c.visible(r.w) && r.size <= out.Size {
			out.Records = append(out.Records, tlog.Record{Name: r.rec.Name, Note: bytes.Clone(r.rec.Note)})
		}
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

// AddRecord stores a co-signer's record (TL-14): the checkpoint is signed by the log key and is the tree's at its
// size, the co-signer is configured and each of its keys gave a valid line (CO-1, CO-2, TL-15). sync.ErrInvalid
// otherwise; a record that is not newer than the stored one is ignored.
func (c *Session) AddRecord(_ context.Context, in tlog.Record) (bool, error) {
	defer c.lock()()
	n, err := tlog.ParseNote(in.Note, c.s.tlogOrigin)
	if err != nil {
		return false, sync.ErrInvalid
	}
	if signed, err := n.CheckLog(tlog.NewVerifierKey(signer(n.Origin, crypto.NoteEd25519).Key())); err != nil || !signed {
		return false, sync.ErrInvalid
	}
	hs := c.visibleTree()
	if n.Size == 0 || n.Size > uint64(len(hs)) || tlog.Root(hs[:n.Size]) != n.Root {
		return false, sync.ErrInvalid
	}
	i := slices.IndexFunc(c.s.cosigners, func(k tlog.Cosigner) bool { return k.Name() == in.Name })
	if i < 0 {
		return false, sync.ErrInvalid
	}
	time, err := n.Cosigned(c.s.cosigners[i], c.s.now())
	if err != nil {
		return false, sync.ErrInvalid
	}
	kept := slices.Clone(c.s.records)
	if j := slices.IndexFunc(kept, func(r treeRecord) bool { return r.rec.Name == in.Name }); j >= 0 {
		if old := kept[j]; n.Size < old.size || n.Size == old.size && time <= old.time {
			return false, nil
		}
		kept = slices.Delete(kept, j, j+1)
	}
	c.s.records = append(kept, treeRecord{w: c.s.write(), size: n.Size, time: time,
		rec: tlog.Record{Name: in.Name, Note: bytes.Clone(in.Note)}})
	return true, nil
}

// LogLeaf appends a leaf for an entry that was never appended (direct manipulation of the stored tree, like SetRole:
// the harness and the tests use it for a server that logs a fork or a forged entry).
func (s *Server) LogLeaf(account logs.ID, seq uint64, entry logs.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendLeaf(s.write(), account, seq, entry)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
