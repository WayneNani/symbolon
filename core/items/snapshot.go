package items

import (
	"bytes"
	"maps"
	"slices"
)

// AuthorSeq is the highest account-log position (author.ref.seq) seen for one author account in a vault (HD-6).
type AuthorSeq struct {
	Account ID     `cbor:"account"`
	Seq     uint64 `cbor:"seq"`
}

// Snapshot is the persistable form of a VaultState with an accepted head (spec 07 §2 heads, OI-24): the head, the
// triples of that head, every ik_kid seen in the vault (IT-5) and the highest account-log position per author
// (HD-6). Lists are sorted by their first field.
type Snapshot struct {
	Head    Head
	Triples []Triple
	IKKids  []ID
	Authors []AuthorSeq
}

// Snapshot returns the persistable form of the state, and false if no head was accepted yet.
func (s *VaultState) Snapshot() (Snapshot, bool) {
	if s.head == nil {
		return Snapshot{}, false
	}
	kids := slices.Collect(maps.Keys(s.ikKids))
	slices.SortFunc(kids, func(a, b ID) int { return bytes.Compare(a[:], b[:]) })
	authors := make([]AuthorSeq, 0, len(s.authorSeq))
	for a, seq := range s.authorSeq {
		authors = append(authors, AuthorSeq{Account: a, Seq: seq})
	}
	slices.SortFunc(authors, func(a, b AuthorSeq) int { return bytes.Compare(a.Account[:], b.Account[:]) })
	return Snapshot{Head: *s.head, Triples: s.Triples(), IKKids: kids, Authors: authors}, true
}

// RestoreVaultState rebuilds a VaultState from a snapshot that the client persisted itself (under its state key, 07
// §3). It checks that the snapshot is consistent: a v1 head, at most MaxItems triples with distinct items whose flat
// hash is the head's items hash, distinct ik_kids and distinct authors whose positions are not below the head
// author's. A violation is ErrIntegrity. Restoring does not re-verify signatures or blobs: the snapshot was accepted
// by this client before (CheckBlobs verifies blobs against a local store).
func RestoreVaultState(snap Snapshot) (*VaultState, error) {
	h := snap.Head
	if h.V != formatVersion {
		return nil, ErrIntegrity
	}
	if (h.Seq == 0) != (h.Prev == nil) {
		return nil, ErrIntegrity
	}
	if len(snap.Triples) > MaxItems {
		return nil, ErrIntegrity
	}
	s := NewVaultState(h.Vault)
	for _, t := range snap.Triples {
		if _, dup := s.triples[t.Item]; dup {
			return nil, ErrIntegrity
		}
		s.triples[t.Item] = t
	}
	if ItemsHash(snap.Triples) != h.Items {
		return nil, ErrIntegrity
	}
	for _, k := range snap.IKKids {
		if s.ikKids[k] {
			return nil, ErrIntegrity
		}
		s.ikKids[k] = true
	}
	for _, a := range snap.Authors {
		if _, dup := s.authorSeq[a.Account]; dup {
			return nil, ErrIntegrity
		}
		s.authorSeq[a.Account] = a.Seq
	}
	if s.authorSeq[h.Author.Account] < h.Author.Ref.Seq {
		return nil, ErrIntegrity
	}
	s.head = &h
	s.headHash = h.Hash()
	return s, nil
}
