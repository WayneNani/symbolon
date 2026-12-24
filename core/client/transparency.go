package client

import (
	"context"

	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/core/tlog"
)

// Transparency log (spec/20, TransparencyService). The tree head, consistency proofs and co-signatures are public
// (witnesses call them on the anonymous transport), the leaves need a session. Nothing is trusted: core/sync and the
// witness verify every root and proof; this layer only bounds and shapes the responses.

var _ sync.TransparencyTransport = (*Session)(nil)

// GetTreeHead implements sync.TransparencyTransport (public). The caller computes the origin (20 CP-1).
func (s *Session) GetTreeHead(ctx context.Context, origin string) (tlog.Served, error) {
	r, err := unary(ctx, s, s.svc.tlog.GetTreeHead, &symbolonv1.GetTreeHeadRequest{Origin: origin})
	if err != nil {
		return tlog.Served{}, err
	}
	root, err := hash32(r.GetRoot())
	if err != nil {
		return tlog.Served{}, err
	}
	if len(r.GetRecords()) > tlog.MaxWitnesses {
		return tlog.Served{}, ErrProtocol
	}
	out := tlog.Served{Size: r.GetSize(), Root: root, Checkpoint: r.GetCheckpoint(), LogKey: r.GetLogKey()}
	for _, x := range r.GetRecords() {
		out.Records = append(out.Records, tlog.Record{Name: x.GetName(), Note: x.GetNote()})
	}
	return out, nil
}

// hash32 converts a 32-byte field (ErrProtocol for any other length).
func hash32(b []byte) (tlog.Hash, error) {
	var h tlog.Hash
	if len(b) != len(h) {
		return h, ErrProtocol
	}
	copy(h[:], b)
	return h, nil
}

// GetTreeLeaves implements sync.TransparencyTransport (session). More leaves than asked for, or one larger than a
// leaf can be, is ErrProtocol.
func (s *Session) GetTreeLeaves(ctx context.Context, start, end uint64) ([][]byte, error) {
	r, err := unary(ctx, s, s.svc.tlog.GetTreeLeaves, &symbolonv1.GetTreeLeavesRequest{Start: start, End: end})
	if err != nil {
		return nil, err
	}
	if uint64(len(r.GetLeaves())) > end-start {
		return nil, ErrProtocol
	}
	for _, l := range r.GetLeaves() {
		if len(l) > tlog.MaxLeaf {
			return nil, ErrProtocol
		}
	}
	return r.GetLeaves(), nil
}

// GetConsistencyProof implements sync.TransparencyTransport (public). A proof longer than tlog.MaxProof is
// ErrProtocol.
func (s *Session) GetConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error) {
	r, err := unary(ctx, s, s.svc.tlog.GetConsistencyProof, &symbolonv1.GetConsistencyProofRequest{From: from, To: to})
	if err != nil {
		return nil, err
	}
	if len(r.GetProof()) > tlog.MaxProof {
		return nil, ErrProtocol
	}
	out := make([]tlog.Hash, 0, len(r.GetProof()))
	for _, b := range r.GetProof() {
		h, err := hash32(b)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// AddRecord uploads a co-signer's record with AddCosignature (public, used by symbolon-witness; 20 TL-14) and
// reports whether the server kept it (false: not newer than the stored one).
func (s *Session) AddRecord(ctx context.Context, rec tlog.Record) (bool, error) {
	r, err := unary(ctx, s, s.svc.tlog.AddCosignature, &symbolonv1.AddCosignatureRequest{
		Record: &symbolonv1.CosignerRecord{Name: rec.Name, Note: rec.Note}})
	if err != nil {
		return false, err
	}
	return r.GetStored(), nil
}
