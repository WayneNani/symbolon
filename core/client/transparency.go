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

// GetTreeHead implements sync.TransparencyTransport (public).
func (s *Session) GetTreeHead(ctx context.Context) (tlog.Served, error) {
	r, err := unary(ctx, s, s.svc.tlog.GetTreeHead, &symbolonv1.GetTreeHeadRequest{Origin: s.c.origin})
	if err != nil {
		return tlog.Served{}, err
	}
	root, err := hash32(r.GetRoot())
	if err != nil {
		return tlog.Served{}, err
	}
	if len(r.GetCosignatures()) > tlog.MaxWitnesses {
		return tlog.Served{}, ErrProtocol
	}
	out := tlog.Served{Size: r.GetSize(), Root: root}
	for _, c := range r.GetCosignatures() {
		sc, err := servedCosig(c)
		if err != nil {
			return tlog.Served{}, err
		}
		out.Cosigs = append(out.Cosigs, sc)
	}
	return out, nil
}

func servedCosig(c *symbolonv1.Cosignature) (tlog.ServedCosig, error) {
	root, err := hash32(c.GetRoot())
	if err != nil {
		return tlog.ServedCosig{}, err
	}
	if len(c.GetCosig()) > tlog.MaxCosig {
		return tlog.ServedCosig{}, ErrProtocol
	}
	return tlog.ServedCosig{Size: c.GetSize(), Root: root, Cosig: c.GetCosig()}, nil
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

// AddCosignature stores a witness co-signature (public, used by symbolon-witness) and reports whether the server
// kept it (false: not newer than the stored one of that witness).
func (s *Session) AddCosignature(ctx context.Context, c tlog.ServedCosig) (bool, error) {
	r, err := unary(ctx, s, s.svc.tlog.AddCosignature, &symbolonv1.AddCosignatureRequest{
		Cosignature: &symbolonv1.Cosignature{Size: c.Size, Root: c.Root[:], Cosig: c.Cosig}})
	if err != nil {
		return false, err
	}
	return r.GetStored(), nil
}
